/**
 * Isolate-side sealing wrapper for the CDN-blinding channel. `sealed(handler)`
 * wraps a public httpAction: it opens a sealed request and/or seals the response
 * inline, in this same V8 httpAction, through ./hpkeServer.ts (no ctx.runAction:
 * the isolate has subtle HKDF since the pinned backend, docs/hpke-phase0-spike.md).
 *
 * Per-route behavior comes from SEALED_ROUTES (envelope.ts).
 *
 * Dual-mode (so this rolls out without a flag day): a request that is not sealed
 * (no envelope on a 'seal' route, no fsRespEph on a 'reveal' route) passes
 * through and the response is returned in plaintext. Error responses (non-2xx)
 * are never sealed; the client treats them as plaintext.
 *
 * Two env knobs end dual-mode, each for one caller class, both answering
 * `400 hpke.sealed_required` to an unsealed request (read via `postureKnob`,
 * which also accepts the pre-rename `FS_E2EE_*` spelling):
 * - `FS_HPKE_REQUIRED=true` — MEMBER routes (the account number must never
 *   transit in the clear). Admin routes are exempt.
 * - `FS_HPKE_ADMIN_REQUIRED=true` — ADMIN routes, for COOKIE-session callers
 *   only (the passkey-signed-in CMS, which always seals when built with the
 *   HPKE keys). An `fsv1_` token caller (IaC / Ansible) cannot seal and keeps
 *   plaintext: a bearer header when the admin cookie is absent or does not
 *   authenticate (the identity `resolveAdmin` would fall through to). A request
 *   whose cookie DOES authenticate is a cookie caller whatever bearer it adds:
 *   the handler would run with the cookie's privileges (`isBearerCaller`).
 *   The caller class is decided BEFORE the handler
 *   runs, so a sealed CMS request is opened and an unsealed one refused without
 *   touching the session. Flip it only once the deployed SPA is built with the
 *   keys.
 */
import { httpAction } from '../_generated/server';
import type { ActionCtx } from '../_generated/server';
import { openSealedRequest, sealRevealResponse } from './hpkeServer';
import { postureKnob } from './hpkePosture';

export { postureKnob };
import {
  ADMIN_COOKIE,
  errorJson,
  ipHashSubject,
  PayloadTooLargeError,
  readBodyTextCapped,
  resolveAdminCookie,
  resolveClientIp,
} from './http';
import { internal } from '../_generated/api';
import { STAMP_EVERY_MS } from '../sessionPosture';
import { parseCookies } from './cookies';
import {
  RESP_EPH_FIELD,
  hasBodyField,
  isSealedWire,
  routePolicy,
  type SealedWire,
} from '../../src/shared/crypto/envelope';

type RawHandler = (ctx: ActionCtx, req: Request) => Promise<Response>;

/**
 * A Request-like view over the transport request with a replacement parsed body.
 * We do NOT reconstruct a real Request: the Convex isolate does not let you read
 * a body back out of `new Request(url, { body })`, which silently breaks the
 * handler's readJson(). The handlers only touch `.headers`, `.json()`, `.text()`,
 * `.url`, and `.method`, so this delegating object suffices and keeps the
 * original headers (cookie, etc.).
 *
 * `__fsWireBody` carries the ORIGINAL wire body bytes (before decrypt/strip) so
 * the PoP bodyHash in lib/http.wireBodyText hashes exactly what the client
 * signed, while the handler's `.text()` sees the transformed (decrypted /
 * fsRespEph-stripped) body.
 */
function proxyReq(
  req: Request,
  bodyObj: unknown,
  rawWireBody: string,
  sealedBody = false,
): Request {
  const text = JSON.stringify(bodyObj ?? {});
  return {
    url: req.url,
    method: req.method,
    headers: req.headers,
    json: async () => JSON.parse(text),
    text: async () => text,
    __fsWireBody: rawWireBody,
    __fsSealedBody: sealedBody,
  } as unknown as Request;
}

/**
 * Did this request's BODY arrive sealed (an HPKE envelope this wrapper opened)?
 * For a route that accepts plaintext (dual-mode) but carries one field that must
 * never cross the CDN in the clear (a member's country): the handler refuses
 * that field unless this is true. False for every unwrapped or plaintext request.
 */
export function requestWasSealed(req: Request): boolean {
  return (req as unknown as { __fsSealedBody?: boolean }).__fsSealedBody === true;
}

/** A syntactically present `Authorization: Bearer <token>` header. */
export function bearerHeaderPresent(req: Request): boolean {
  return /^Bearer\s+\S+/i.test((req.headers.get('authorization') ?? '').trim());
}

/**
 * Is this an `fsv1_` API-token caller (cannot seal, keeps plaintext)?
 * Decided exactly as `resolveAdmin` decides WHO the request is: the admin
 * session cookie is tried first, and only when it does not authenticate (no
 * cookie, stale / malformed / expired, inactive admin, failed PoP) does the
 * bearer become the credential. So a passkey session cannot downgrade itself
 * by adding ANY bearer header — bogus or a real low-privilege token observed
 * elsewhere — because the handler would still run with the cookie's
 * privileges; while a valid token is never refused for a dead browser cookie
 * riding along. A bearer alone is a token caller; the handler's own scope
 * check decides whether it may act.
 */
export async function isBearerCaller(ctx: ActionCtx, req: Request): Promise<boolean> {
  if (!bearerHeaderPresent(req)) return false;
  if (!parseCookies(req.headers.get('cookie'))[ADMIN_COOKIE]) return true;
  return (await resolveAdminCookie(ctx, req)) === null;
}

// Per-isolate throttle in front of the (already coarse) stamp mutation, so a
// busy admin page costs at most one write per kind per STAMP_EVERY_MS.
const lastAdminStamp = { sealed: 0, unsealed: 0 };

/** Stamp an admin cookie call as sealed / unsealed (convex/sessionPosture.ts). Best-effort. */
async function noteAdminSealing(ctx: ActionCtx, sealedCall: boolean): Promise<void> {
  const kind = sealedCall ? 'sealed' : 'unsealed';
  const now = Date.now();
  if (now - lastAdminStamp[kind] < STAMP_EVERY_MS) return;
  lastAdminStamp[kind] = now;
  try {
    await ctx.runMutation(internal.sessionPosture.recordAdminSealing, { sealed: sealedCall });
  } catch (err) {
    console.error(
      `[hpke] admin sealing stamp failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/** The refusal of a request that had to be sealed and was not. */
export function sealedRequiredResponse(): Response {
  return errorJson(
    'hpke.sealed_required',
    'This deployment requires a client that seals requests with HPKE. Please update your app or use the official web client.',
    400,
  );
}

export function sealed(
  handler: RawHandler,
  admit?: (ctx: ActionCtx, req: Request) => Promise<Response | null>,
) {
  return httpAction(async (ctx, req): Promise<Response> => {
    try {
      const refusal = await admit?.(ctx, req);
      if (refusal) return refusal;
      return await sealedInner(ctx, req, handler);
    } catch (e) {
      // The wrapper reads the wire body itself (before the handler's readJson),
      // so the body cap surfaces here for sealed routes.
      if (e instanceof PayloadTooLargeError) {
        return errorJson('request.too_large', 'Request body too large', 413);
      }
      // Mirror guard(): an uncaught handler error must not surface runtime 500
      // text (internal detail) — generic envelope + server-side log.
      console.error(
        `[http] unhandled sealed-route error: ${e instanceof Error ? e.message : String(e)}`,
      );
      return errorJson('server.error', 'Something went wrong. Please try again later.', 500);
    }
  });
}

/**
 * Opening an envelope is the costly step of a sealed route (the epoch key's
 * seed read, a KEM keygen and a decapsulation), and it runs before the
 * handler knows who is calling. So every open counts against a per-IP budget
 * (`hpke.open`) first: junk envelopes from one address cannot tie up the
 * action pool or the seed store. Generous, because many members share an
 * address behind carrier NAT; a client with no resolvable address is not
 * counted (one shared bucket would be a lever against everyone).
 */
async function throttleOpen(ctx: ActionCtx, req: Request): Promise<Response | null> {
  const ip = resolveClientIp(req);
  if (!ip) return null;
  const rl = await ctx.runMutation(internal.rateLimits.enforce, {
    policyKey: 'hpke.open',
    subject: await ipHashSubject(ip),
  });
  if (rl.allowed) return null;
  return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
    retryAfterMs: rl.retryAfterMs,
  });
}

async function sealedInner(ctx: ActionCtx, req: Request, handler: RawHandler): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method.toUpperCase();
  const policy = routePolicy(path, method);
  if (!policy) return handler(ctx, req);

  // H1 (CDN-blinding posture): with FS_HPKE_REQUIRED=true the dual-mode rollout
  // ends for MEMBER routes — an unsealed login body (or a reveal request with no
  // response ephemeral) is REJECTED instead of passed through in plaintext, so
  // the account number can never transit TLS-terminating infrastructure in the
  // clear. Member routes only: admin SEAL_REQ routes must keep accepting
  // plaintext from `fsv1_` token / Ansible callers, which cannot seal.
  // Flip this on ONLY once the deployed SPA was built with the HPKE keys baked
  // (VITE_FS_SERVER_HPKE_PK/KID) — a dark client cannot seal and will be
  // refused. The hpke.sealed_required code makes the posture debuggable.
  //
  // FS_HPKE_ADMIN_REQUIRED=true is the admin-side counterpart: cookie-session
  // (passkey CMS) callers must seal admin credential writes / reveals; bearer
  // token callers keep plaintext because they cannot seal. Caller class = the
  // credential that would authenticate the request (see `isBearerCaller`).
  const isAdminPath = path.startsWith('/api/v1/admin/');
  const hpkeRequired =
    policy.required === true ||
    (postureKnob('FS_HPKE_REQUIRED') && !isAdminPath) ||
    (postureKnob('FS_HPKE_ADMIN_REQUIRED') && isAdminPath && !(await isBearerCaller(ctx, req)));
  const sealedRequired = sealedRequiredResponse;

  let handlerReq = req;
  let respEphPubB64: string | undefined;
  // Would FS_HPKE_ADMIN_REQUIRED (or FS_HPKE_REQUIRED) refuse this request?
  // Set at the same points the refusals below test `hpkeRequired`, so the
  // admin readiness stamp (noteAdminSealing) agrees with the real gate.
  let unsealedLike = false;

  // Order matters for a seal+reveal policy: the response ephemeral rides INSIDE
  // the sealed request body (channel.clientPrepareRequest), so open first, then
  // extract it. A request-only or reveal-only policy degrades to the old paths.
  if (policy.request === 'seal') {
    const raw = await readBodyTextCapped(req);
    let parsed: unknown;
    try {
      parsed = raw ? JSON.parse(raw) : undefined;
    } catch {
      parsed = undefined;
    }
    // Inspect the outer body even when it also contains a valid envelope. Only
    // the authenticated plaintext returned by openRequest may carry these fields.
    if (policy.requireSealWith && hasBodyField(policy.requireSealWith, parsed)) {
      return sealedRequired();
    }
    let bodyObj: Record<string, unknown>;
    const wire = isSealedWire(parsed) ? parsed : null;
    if (wire) {
      // A mandatory request envelope must not also carry cleartext application fields.
      if (policy.required && Object.keys(wire).length !== 1) return sealedRequired();
      const limited = await throttleOpen(ctx, req);
      if (limited) return limited;
      const opened = await openSealedRequest(ctx, { method, path, wireBody: wire });
      if ('unavailable' in opened) {
        return errorJson(
          'hpke.key_unavailable',
          'The server encryption key changed. Please try again shortly.',
          503,
        );
      }
      bodyObj = (opened.plaintext ?? {}) as Record<string, unknown>;
    } else {
      bodyObj = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
      // The account number rides the REQUEST on the login route. A route that
      // was reveal-only keeps an older client's plaintext shape (it carries the
      // response ephemeral; the handler refuses the sealed-only fields).
      const olderRevealShape =
        policy.plainWithReveal === true && typeof bodyObj[RESP_EPH_FIELD] === 'string';
      // A request carrying none of the optional sealed fields can pass in
      // either posture. A required response ephemeral is still checked below.
      if (!policy.requireSealWith && !olderRevealShape) unsealedLike = true;
      if (hpkeRequired && !policy.requireSealWith && !olderRevealShape) return sealedRequired();
    }
    if (policy.response === 'reveal') {
      const eph = bodyObj[RESP_EPH_FIELD];
      if (typeof eph === 'string') respEphPubB64 = eph;
      delete bodyObj[RESP_EPH_FIELD];
      if (!respEphPubB64) unsealedLike = true;
      // A sealed request with no response ephemeral would get its answer back
      // in plaintext: refused like the reveal-only routes are.
      if (!respEphPubB64 && (hpkeRequired || (wire && policy.requireSealWith))) {
        return sealedRequired();
      }
    }
    handlerReq = proxyReq(req, bodyObj, raw, wire !== null);
  } else if (policy.response === 'reveal') {
    if (method === 'GET' || method === 'HEAD') {
      respEphPubB64 = req.headers.get('x-fs-resp-eph') ?? undefined;
    } else {
      const raw = await readBodyTextCapped(req);
      let bodyObj: Record<string, unknown> = {};
      if (raw) {
        try {
          bodyObj = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          bodyObj = {};
        }
      }
      const eph = bodyObj[RESP_EPH_FIELD];
      if (typeof eph === 'string') respEphPubB64 = eph;
      delete bodyObj[RESP_EPH_FIELD];
      // PoP hashes `raw` (the wire body WITH fsRespEph, as the client signed);
      // the handler sees the stripped body.
      handlerReq = proxyReq(req, bodyObj, raw);
    }
    // The account number (account create/rotate) rides the RESPONSE on these
    // routes; with no response ephemeral it would go out in plaintext.
    if (!respEphPubB64) unsealedLike = true;
    if (hpkeRequired && !respEphPubB64) return sealedRequired();
  }

  const res = await handler(ctx, handlerReq);

  // FS_HPKE_ADMIN_REQUIRED readiness: a SUCCESSFUL admin call with no bearer
  // header was made by an admin cookie session (resolveAdmin had nothing else
  // to authenticate it with), i.e. the CMS. Unauthenticated probes never get a
  // 2xx here, so they cannot move the readiness either way.
  if (isAdminPath && !policy.required && res.ok && !bearerHeaderPresent(req)) {
    await noteAdminSealing(ctx, !unsealedLike);
  }

  if (policy.response === 'reveal' && respEphPubB64 && res.ok) {
    const ct = res.headers.get('content-type') ?? '';
    if (ct.includes('json')) {
      const responseObj = await res.json();
      const sealedWire: SealedWire = await sealRevealResponse({
        method,
        path,
        respEphPubB64,
        responseObj,
      });
      const headers = new Headers(res.headers);
      headers.set('content-type', 'application/json');
      headers.set('x-fs-sealed', '1');
      return new Response(JSON.stringify(sealedWire), { status: res.status, headers });
    }
  }
  return res;
}
