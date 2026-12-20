/**
 * The one-line node installer's two public routes (docs/servers.md "Installing a
 * node with one line"), registered in http.ts:
 *
 *   POST /api/v1/node-enroll/exchange   the code, once, for the node role's token
 *   GET  /install/node.sh               the installer script, pinned to one role release
 *
 * Neither takes an admin or member credential: the code is the credential of the
 * first, and the second holds no secret. Both are throttled per client IP; the
 * exchange falls back to one shared bucket when the IP cannot be resolved, so a
 * proxy misconfiguration never removes the guard against guessing codes.
 * Neither ever logs the code or the token.
 */
import { ConvexError } from 'convex/values';
import type { ActionCtx } from './_generated/server';
import { internal } from './_generated/api';
import { newTokenSecret } from './apiTokens';
import { adminOrigin } from './lib/alertMessages';
import { errorJson, ipHashSubject, json, readJson, resolveClientIp } from './lib/http';
import {
  enrollPepper,
  isValidNodeEnrollCode,
  nodeEnrollCodeHash,
  normalizeNodeEnrollCode,
} from './lib/nodeEnrollCode';
import { renderNodeInstaller, usableOrigin } from './lib/nodeInstaller';
import { sha256Hex } from './lib/crypto';
import type { RateLimitPolicyKey } from './lib/rateLimitPolicy';
import { NODE_ROLE_RELEASE } from '../src/shared/nodeRoleRelease';

/** The exchange answer's shape version (`enrollContractVersion`). */
export const ENROLL_CONTRACT_VERSION = 1;

const NO_STORE = { 'cache-control': 'no-store' };

async function throttleIp(
  ctx: ActionCtx,
  req: Request,
  policyKey: RateLimitPolicyKey,
): Promise<Response | null> {
  const ip = resolveClientIp(req);
  const rl = await ctx.runMutation(internal.rateLimits.enforce, {
    policyKey,
    subject: ip ? await ipHashSubject(ip) : 'unknown-ip',
  });
  if (rl.allowed) return null;
  return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
    retryAfterMs: rl.retryAfterMs,
  });
}

/**
 * The address nodes talk to FCP at, when the deployment has one apart from the
 * member-facing origin (`FCP_NODE_API_ORIGIN`: a direct or tailnet name that
 * no CDN fronts). Null when unset or unusable (not https, loopback aside).
 */
export function nodeApiOrigin(): string | null {
  const raw = process.env.FCP_NODE_API_ORIGIN?.trim().replace(/\/+$/, '');
  return raw && usableOrigin(raw) ? raw : null;
}

/**
 * FCP's origin for a node: the node API origin, else the first
 * WEBAUTHN_ORIGIN, else the origin this request reached.
 */
export function fcpOrigin(req?: Request): string {
  return (
    nodeApiOrigin() ??
    adminOrigin(process.env.WEBAUTHN_ORIGIN) ??
    (req ? new URL(req.url).origin : '')
  );
}

/**
 * The header the node origin's own proxy site sets (and the member-facing site
 * strips, Caddyfile): with a node API origin set, the exchange and the
 * installer answer only requests that came through it, never through the CDN
 * in front of the member-facing origin, which could otherwise swap the script
 * a node runs as root or read the token the exchange hands out.
 */
export const NODE_ORIGIN_HEADER = 'x-fcp-node-origin';

function wrongOrigin(req: Request): Response | null {
  const origin = nodeApiOrigin();
  if (!origin || req.headers.get(NODE_ORIGIN_HEADER) === '1') return null;
  return errorJson(
    'node_enroll.wrong_origin',
    `Use the node address this FCP shows: ${origin}`,
    421,
  );
}

/**
 * The script a node would fetch right now and its SHA-256, so the command FCP
 * shows can check it before running it. Null when FCP has no fixed origin to
 * render it for (then the script depends on the address a request reached).
 */
export async function installerFingerprint(): Promise<{ url: string; sha256: string } | null> {
  const origin = fcpOrigin();
  if (!origin || !usableOrigin(origin)) return null;
  const script = renderNodeInstaller({ fcpUrl: origin, release: NODE_ROLE_RELEASE });
  return { url: `${origin}/install/node.sh`, sha256: await sha256Hex(script) };
}

const REFUSALS = {
  'node_enroll.unknown': [404, 'No such install code. Make a new one in FCP.'],
  'node_enroll.used': [409, 'This install code was used already. Make a new one in FCP.'],
  'node_enroll.expired': [410, 'This install code expired. Make a new one in FCP.'],
} as const;

/** `POST /api/v1/node-enroll/exchange` `{code}`: the node role's vars, its token among them. */
export async function exchangeNodeEnrollCode(ctx: ActionCtx, req: Request): Promise<Response> {
  // Every request counts, a malformed one too: this is the guessing guard.
  const limited = await throttleIp(ctx, req, 'node.enroll.exchange');
  if (limited) return limited;
  const elsewhere = wrongOrigin(req);
  if (elsewhere) return elsewhere;
  const body = await readJson<{ code?: unknown }>(req, { maxBytes: 1024 });
  if (typeof body.code !== 'string' || !body.code.trim())
    return errorJson('validation', 'Send {"code": "FSE-XXXX-XXXX"} as JSON', 400);
  const pepper = enrollPepper();
  if (!pepper)
    return errorJson('node_enroll.unavailable', 'This FCP cannot check install codes', 503);
  const code = normalizeNodeEnrollCode(body.code);
  if (!isValidNodeEnrollCode(code))
    return errorJson('node_enroll.unknown', REFUSALS['node_enroll.unknown'][1], 404);
  const codeHash = await nodeEnrollCodeHash(pepper, code);
  for (let attempt = 0; ; attempt++) {
    const secret = await newTokenSecret();
    try {
      const r = await ctx.runMutation(internal.nodeEnroll.consume, {
        codeHash,
        tokenHash: secret.tokenHash,
        tokenPrefix: secret.tokenPrefix,
      });
      if (!r.ok) {
        const [status, message] = REFUSALS[r.code];
        return errorJson(r.code, message, status);
      }
      return json(
        {
          enrollContractVersion: ENROLL_CONTRACT_VERSION,
          vars: {
            fcp_api_url: fcpOrigin(req),
            fcp_api_token: secret.plaintext,
            fcp_remnawave_panel_slug: r.backendSlug,
            node_mode: r.mode,
            node_name: r.nodeName,
            ...(r.acmeEmail ? { remnawave_caddy_email: r.acmeEmail } : {}),
            ...(r.publicAddress ? { node_public_address: r.publicAddress } : {}),
          },
        },
        200,
        NO_STORE,
      );
    } catch (err) {
      // A token hash collision (a plain Error, nothing written) is drawn again.
      if (err instanceof ConvexError || attempt === 2) {
        console.error('[node-enroll] exchange failed');
        return errorJson('error', 'The exchange failed. Try again.', 500);
      }
    }
  }
}

/** `GET /install/node.sh`: the installer, with FCP's origin and the pinned role release. */
export async function serveNodeInstaller(ctx: ActionCtx, req: Request): Promise<Response> {
  const limited = await throttleIp(ctx, req, 'node.install.fetch');
  if (limited) return limited;
  const elsewhere = wrongOrigin(req);
  if (elsewhere) return elsewhere;
  return new Response(renderNodeInstaller({ fcpUrl: fcpOrigin(req), release: NODE_ROLE_RELEASE }), {
    status: 200,
    headers: { 'content-type': 'text/x-shellscript; charset=utf-8', ...NO_STORE },
  });
}
