/**
 * Remnawave proxy backend, ported from src/server/providers/remnawave/* into
 * config-based functions callable from a Convex action (V8 runtime: `fetch`
 * only, no Node deps). The native client + adapter were merged here; response
 * shapes are still validated with zod.
 *
 * CONTRACT VERSIONS. Remnawave 2.x addresses a user by `uuid`; 3.0 dropped the
 * user uuid and addresses users by their per-backend numeric `id` (path params,
 * `PATCH /api/users` body `id`, hwid `userId`, bulk `userIds`). Everything else
 * FCP touches (shortUuid + the public subscription URL, internal mode groups, nodes,
 * config profiles, system stats) is unchanged. The provider speaks BOTH: the
 * contract is inferred from the shape of the RAW id it is handed (a UUID → 2.x,
 * an integer → 3.x), so a mixed fleet keeps working while backends are upgraded
 * one at a time, and a freshly issued key simply carries whichever id the backend
 * returned. Numeric ids are only unique per backend — the dispatch scopes them to
 * the instance before storing (convex/lib/backendUserId.ts); this module always
 * sees the bare id. See docs/backends.md "Remnawave API contract".
 */
import { z } from 'zod';
import { lazy } from '../lazy';
import { fetchBackendProbe } from '../urlSafety';
import { readBoundedBody } from '../readBoundedBody';
import {
  BACKEND_API_MAX_BYTES,
  ERROR_BODY_MAX_BYTES,
  SUBSCRIPTION_MAX_BYTES,
  BackendBodyTooLarge,
  backendFetch,
  backendText,
} from './backendFetch';
// The panel's User-Agent rules and FCP's rewrites of the app UAs it misreads.
import { normalizeSubscriptionUserAgent } from './remnawaveUserAgent';
import type {
  BackendDevice,
  FleetStats,
  IssueUserSpec,
  IssuedUser,
  NodeStats,
  SubscriptionContent,
  UpdateUserPatch,
  UsageSeries,
  UserState,
  BackendHost,
  BackendHostPatch,
  BackendHostCreate,
  NodeInventoryRow,
  BackendTransport,
  PanelHostCreate,
  BackendAddressFields,
  PanelNodeCreate,
  BackendNodeFields,
  PanelNodeStatus,
  PanelObservation,
  ObservedAddress,
  ObservedTransport,
  ObservedProfile,
  ObservedModeGroup,
  PanelInboundTestParams,
  PanelSubscriptionTemplate,
  PanelSubscriptionTemplateRef,
  LoggingPatchPreview,
  ProfilePatchPreview,
  ProfilePatchSendOptions,
} from './types';
import { farFutureExpiryIso, isFarFutureExpiry, SUBSCRIPTION_PASSTHROUGH_HEADERS } from './types';
import { hostMapperJson } from '../backend/hostMapper';
import {
  changeToken,
  hysteriaAuthDigest,
  realityAuthDigest,
  shapeHash,
  vlessEncryptionAuthDigest,
} from '../backend/digest';
import { applyPatchOps, type PatchOp } from '../backend/patchOps';
import { ROUTER_INBOUND_PREFIX, inboundScope } from '../backend/sniRouter';
import {
  applyEgressRoute,
  carriesEgress,
  stripEgress,
  type EgressRefusal,
  type EgressRequest,
} from '../backend/egressRoute';
import {
  applyResolverRoute,
  carriesResolver,
  stripResolver,
  type ResolverRefusal,
  type ResolverRequest,
} from '../backend/resolverRoute';
import { clientEncryption, isVlessEncrypted } from '../backend/vlessEncryption';
import { PRIVACY_XRAY_LOG } from './xrayPrivacy';
import { realityClientBoundsOf } from '../../../src/shared/contracts/realityClients';

export interface RemnawaveConfig {
  baseUrl: string;
  apiToken: string;
  timeoutMs?: number;
}

// Tolerant at the boundary: an additive backend value (a new status / reset
// period in some future Remnawave release) must never fail-parse the whole
// user — that would break issuance and the account view outright. Unknown
// statuses map to 'unknown' in toState; an unknown strategy falls back to
// NO_RESET (it only feeds the "resets in N days" hint).
const TrafficLimitStrategy = lazy(() =>
  z.enum(['NO_RESET', 'DAY', 'WEEK', 'MONTH']).catch('NO_RESET'),
);
const RemnawaveUserStatus = lazy(() => z.string());

const RemnawaveUser = lazy(() =>
  z
    .object({
      // Identity: 2.x backends return `uuid` (+ a numeric `id` nobody used); 3.x
      // backends return ONLY the numeric `id`. At least one must be present
      // (refined below) — `panelUserId()` picks the one the backend addresses by.
      uuid: z.string().uuid().optional(),
      id: z.number().int().nonnegative().optional(),
      shortUuid: z.string(),
      // The VLESS credential (present on create and get); the L7 front
      // qualification authenticates with it. Lenient: absent on exotic backends.
      vlessUuid: z.string().uuid().nullish(),
      // The Trojan credential of the same user: the L7 proof of a Trojan
      // transport authenticates with it. Lenient like the VLESS id.
      trojanPassword: z.string().min(1).nullish(),
      username: z.string(),
      status: RemnawaveUserStatus(),
      trafficLimitBytes: z.number().int().nonnegative().nullable(),
      trafficLimitStrategy: TrafficLimitStrategy(),
      // The reset anchor for the member's "resets in N days" hint. Display-only
      // string; nullish on NO_RESET tiers / older backends (kept lenient like the
      // device dates so a format change can't fail-parse the whole user).
      lastTrafficResetAt: z.string().nullish(),
      // LEGACY / CREATE-response fallback. Remnawave omits used traffic on the CREATE
      // response (a brand-new user has used nothing) → default to 0 so issuance parses.
      // Older backends also carried it here on GET. Newer backends moved it under
      // `userTraffic` (below); toState prefers that and only falls back to this.
      usedTrafficBytes: z
        .number()
        .int()
        .nonnegative()
        .nullish()
        .transform((v) => v ?? 0),
      // Remnawave 2.x nests per-user used traffic here on GET /api/users/{uuid}
      // (the flat top-level `usedTrafficBytes` no longer exists on GET). Kept lenient
      // like the device dates — a backend shape change must never fail-parse the whole
      // user (that silent-0 masking is exactly what broke the account traffic counter).
      // Extra siblings (lifetimeUsedTrafficBytes/…) are stripped by z.object.
      // `onlineAt` lives here too (2.x and 3.x both nest it under userTraffic);
      // the flat top-level `onlineAt` below is the legacy location.
      userTraffic: z
        .object({
          usedTrafficBytes: z.number().int().nonnegative().nullish(),
          onlineAt: z.string().nullish(),
        })
        .nullish(),
      // Backend-side "last seen online" stamp — the closest per-user liveness signal
      // Remnawave exposes (there is no live-connection list). Display-only string,
      // kept lenient like the device dates; surfaced on the admin Live-details
      // expander. Legacy flat location; toState prefers `userTraffic.onlineAt`.
      onlineAt: z.string().nullish(),
      expireAt: z.string().datetime().nullable(),
      hwidDeviceLimit: z.number().int().nonnegative().nullable(),
      // Plain string, matching the backend contract (z.string(), not .url()) — a
      // relative or scheme-odd subscription URL must not fail-parse the user.
      subscriptionUrl: z.string(),
    })
    .refine((u) => u.uuid != null || u.id != null, {
      message: 'user carries neither uuid (Remnawave 2.x) nor id (Remnawave 3.x)',
    }),
);
type RemnawaveUser = z.infer<ReturnType<typeof RemnawaveUser>>;

/**
 * The id this backend addresses the user by: the 2.x `uuid` when present, else
 * the 3.x numeric `id` as a decimal string. This is the RAW provider id (the
 * dispatch scopes numeric ones to the instance before persisting).
 */
function panelUserId(user: { uuid?: string | null; id?: number | null }): string {
  if (user.uuid) return user.uuid;
  if (user.id != null) return String(user.id);
  // Unreachable after the schema refine; kept as a hard failure, never a guess.
  throw new RemnawaveApiError('Remnawave user carries no id');
}

/**
 * Contract inference from the raw id: an INTEGER is a 3.x numeric id; anything
 * else (a 2.x uuid) goes out on the 2.x shapes verbatim — the backend validates
 * it, so a malformed value fails loudly there rather than being guessed here.
 */
function isNumericId(rawId: string): boolean {
  return /^\d+$/.test(rawId);
}
/** The 3.x numeric id as a JSON number (the DTOs take `z.number()`, not a string). */
function numericId(rawId: string): number {
  return Number(rawId);
}

// The device object Remnawave returns. Extra fields (userId/osVersion/
// userAgent/requestIp) are stripped by Zod — we deliberately do NOT surface the
// IP or user-agent (metadata minimization). Dates are kept as plain strings
// (display-only), so a backend date-format change can't fail-parse the whole list.
const HwidDevice = lazy(() =>
  z.object({
    hwid: z.string(),
    platform: z.string().nullish(),
    deviceModel: z.string().nullish(),
    createdAt: z.string().nullish(),
    updatedAt: z.string().nullish(),
  }),
);
const HwidDevicesResponse = lazy(() => z.object({ devices: z.array(HwidDevice()).default([]) }));

class RemnawaveApiError extends Error {
  meta?: Record<string, unknown>;
  constructor(message: string, meta?: Record<string, unknown>) {
    super(message);
    this.name = 'RemnawaveApiError';
    this.meta = meta;
  }
  static async fromResponse(
    res: Response,
    path: string,
    sensitive = false,
  ): Promise<RemnawaveApiError> {
    // A SENSITIVE call carries key material in its request or response (a
    // config profile holds the REALITY private key, short ids and the client
    // list), and a backend rejection can echo fragments of what was submitted.
    // Such an error names the status and the path and nothing else: the body is
    // not even read, so it cannot reach the message, the meta or the logs.
    if (sensitive) {
      return new RemnawaveApiError(`Remnawave ${res.status} on ${path}`, {
        status: res.status,
        path,
      });
    }
    let body: string | undefined;
    try {
      body = (await readBoundedBody(res, ERROR_BODY_MAX_BYTES)) ?? undefined;
    } catch {
      body = undefined;
    }
    // Deliberately do NOT capture the full URL (it carries the bearer token in
    // some misconfigurations); only the path + a short body slice. The body
    // slice goes in the MESSAGE too (not just meta) so it reaches the function
    // logs — it's Remnawave's own error text (e.g. validation / auth), not a
    // secret. The member still only ever sees a generic 502.
    const snippet = body?.slice(0, 200);
    return new RemnawaveApiError(
      `Remnawave ${res.status} on ${path}${snippet ? `: ${snippet}` : ''}`,
      { status: res.status, path, body: snippet },
    );
  }
}

/** True when the error is a Remnawave HTTP 404 (e.g. a HWID-gated subscription
 *  fetch made without a valid x-hwid header — the backend rejects it). Lets the
 *  fronted route pass the rejection through as 404 rather than a generic 502. */
export function isRemnawaveNotFound(err: unknown): boolean {
  return err instanceof RemnawaveApiError && err.meta?.status === 404;
}

/** Some endpoints wrap the payload in `{ response: {...} }`; tolerate both. */
function unwrap(json: unknown): unknown {
  if (json && typeof json === 'object' && 'response' in json) {
    return (json as { response: unknown }).response;
  }
  return json;
}

/**
 * Join an API path onto the instance baseUrl WITHOUT dropping a base path
 * prefix: `new URL('/api/x', 'https://host/backend/')` yields `https://host/api/x`
 * (the leading slash replaces the whole path), silently breaking backends hosted
 * under a subpath. (Review D-#11.)
 */
export function remnawaveApiUrl(baseUrl: string, path: string): string {
  const base = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
  return new URL(path.replace(/^\/+/, ''), base).toString();
}

async function call<T>(
  cfg: RemnawaveConfig,
  args: {
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    path: string;
    body?: unknown;
    schema: z.ZodType<T>;
    /**
     * The exchange carries key material (every config-profile call). Errors
     * then name status + path only: no response-body slice, and a schema
     * mismatch lists the failing PATHS without zod's messages (an enum or
     * literal mismatch message quotes the received value).
     */
    sensitive?: boolean;
    /** Per-call override of the instance's read timeout (a write that must not be cut short). */
    timeoutMs?: number;
  },
): Promise<T> {
  const url = remnawaveApiUrl(cfg.baseUrl, args.path);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), args.timeoutMs ?? cfg.timeoutMs ?? 8000);
  try {
    // Never follows a redirect: the bearer token must reach the panel and nothing else.
    const res = await backendFetch(url, {
      method: args.method,
      headers: {
        authorization: `Bearer ${cfg.apiToken}`,
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: args.body !== undefined ? JSON.stringify(args.body) : undefined,
      signal: controller.signal,
    });
    if (!res.ok) throw await RemnawaveApiError.fromResponse(res, args.path, args.sensitive);
    // 3.x answers some writes with NO body (bulk/update → 202, DELETE → 204;
    // 2.x returned `{ response: {...} }` for both). An empty 2xx parses as
    // `undefined` — the callers of those routes use `z.unknown()` — while a
    // non-empty body that is not JSON is still a hard error, never a guess.
    let text: string;
    try {
      text = await backendText(res, BACKEND_API_MAX_BYTES);
    } catch (err) {
      if (!(err instanceof BackendBodyTooLarge)) throw err;
      throw new RemnawaveApiError(`Remnawave oversized ${res.status} body on ${args.path}`, {
        status: res.status,
        path: args.path,
      });
    }
    let json: unknown = undefined;
    if (text.trim().length > 0) {
      try {
        json = JSON.parse(text);
      } catch {
        throw new RemnawaveApiError(`Remnawave non-JSON ${res.status} body on ${args.path}`, {
          status: res.status,
          path: args.path,
        });
      }
    }
    const parsed = args.schema.safeParse(unwrap(json));
    if (!parsed.success) {
      // Name the offending FIELDS (paths only, never values) so a Remnawave
      // version/shape difference is diagnosable from the logs — the most common
      // cause of a 2xx that still fails issuance.
      const issues = parsed.error.issues
        .slice(0, 6)
        .map((i) => {
          const at = i.path.join('.') || '(root)';
          return args.sensitive ? at : `${at}: ${i.message}`;
        })
        .join('; ');
      throw new RemnawaveApiError(`Remnawave schema mismatch on ${args.path} (${issues})`, {
        path: args.path,
      });
    }
    return parsed.data;
  } finally {
    clearTimeout(timer);
  }
}

// --- Config-profile logging privacy (no client-IP logging) ------------------

// The no-client-IP-logging `log` block (lib/backends/xrayPrivacy.ts).
export { PRIVACY_XRAY_LOG };

export interface RemnawaveLoggingProfile {
  uuid: string;
  name: string;
  /** True once the profile carries the no-logging posture (already, or after apply). */
  hardened: boolean;
  /** True if this run changed it (apply) or WOULD change it (dry-run). */
  changed: boolean;
  /** Set when the profile was skipped (malformed / no inbounds) — never written. */
  error?: string;
}
export interface RemnawaveLoggingReport {
  profiles: RemnawaveLoggingProfile[];
}

/**
 * Deep-merge the no-client-IP-logging posture into an Xray config: set `log` to
 * PRIVACY_XRAY_LOG and `policy.levels."0".statsUserOnline` false, PRESERVING every
 * other key (inbounds, outbounds, routing, streamSettings/Reality, dns, ...).
 * Idempotent. THROWS if the config isn't a real Xray config (no non-empty
 * `inbounds`), so a read-modify-write can NEVER PATCH a degenerate config that
 * would wipe a node's inbounds. Exported for unit testing.
 */
export function hardenXrayLoggingConfig(config: unknown): {
  config: Record<string, unknown>;
  changed: boolean;
} {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new RemnawaveApiError('refusing to harden: config-profile config is not an object');
  }
  const c = { ...(config as Record<string, unknown>) };
  if (!Array.isArray(c.inbounds) || c.inbounds.length === 0) {
    throw new RemnawaveApiError('refusing to harden: config has no inbounds (would wipe the node)');
  }
  const obj = (val: unknown): Record<string, unknown> =>
    val && typeof val === 'object' && !Array.isArray(val)
      ? { ...(val as Record<string, unknown>) }
      : {};
  // Field-by-field, NOT JSON.stringify: Remnawave stores the config in a
  // Postgres jsonb column, which rewrites object key order canonically — a
  // stringify comparison of the read-back `log` block false-negatives forever
  // (the check reported "logs IPs" right after a successful apply, and every
  // apply re-wrote the profile + restarted its nodes for nothing).
  const logBlock = obj(c.log);
  const logMatches = Object.entries(PRIVACY_XRAY_LOG).every(([k, v]) => logBlock[k] === v);
  const policy = obj(c.policy);
  const levels = obj(policy.levels);
  const level0 = obj(levels['0']);
  const statsOff = level0.statsUserOnline === false;
  if (logMatches && statsOff) return { config: c, changed: false };
  c.log = { ...PRIVACY_XRAY_LOG };
  level0.statsUserOnline = false;
  levels['0'] = level0;
  policy.levels = levels;
  c.policy = policy;
  return { config: c, changed: true };
}

/**
 * The posture FCP keeps on a profile: logging off (always), its node-resolver
 * block (lib/backend/resolverRoute.ts) when `resolver` is given (`desired:
 * false` strips it, absent leaves it alone), and its egress
 * block (lib/backend/egressRoute.ts) when `egress` is given: a desired block
 * puts it in, `desired: null` strips it, no `egress` leaves whatever is there
 * alone. One merge, so both land in ONE write (one node restart). A block
 * the profile cannot carry (`egressRefused`) leaves the config as logging
 * alone would.
 *
 * A strip still works on a profile whose `inbounds` list is EMPTY (an
 * operator removed every transport): logging refuses such a config, so only
 * FCP's own pieces are taken out and nothing else is touched. A config with
 * no `inbounds` list at all is never written. Exported for unit testing.
 */
export function profilePosture(
  config: unknown,
  egress?: EgressRequest,
  resolver?: ResolverRequest,
): {
  config: Record<string, unknown>;
  changed: boolean;
  loggingChanged: boolean;
  egressChanged: boolean;
  egressRefused?: EgressRefusal;
  egressNoTransports?: boolean;
  egressUnsniffed: string[];
  resolverChanged: boolean;
  resolverRefused?: ResolverRefusal;
} {
  let logged: { config: Record<string, unknown>; changed: boolean };
  try {
    logged = hardenXrayLoggingConfig(config);
  } catch (err) {
    const c = config as { inbounds?: unknown } | null;
    const emptied =
      !!c && typeof c === 'object' && Array.isArray(c.inbounds) && c.inbounds.length === 0;
    // Only strips FCP owns may still run on a profile whose transports are all gone.
    const egressStrip = egress?.desired === null && egress.owned;
    const resolverStrip = resolver?.desired === false && resolver.owned;
    const stripOnly =
      emptied &&
      (egressStrip || resolverStrip) &&
      (egress === undefined || egressStrip) &&
      (resolver === undefined || resolverStrip);
    if (!stripOnly) throw err;
    let out = c as Record<string, unknown>;
    let egressRemoved = false;
    let resolverRemoved = false;
    if (egressStrip) ({ config: out, removed: egressRemoved } = stripEgress(out));
    if (resolverStrip) ({ config: out, removed: resolverRemoved } = stripResolver(out));
    return {
      config: out,
      changed: egressRemoved || resolverRemoved,
      loggingChanged: false,
      egressChanged: egressRemoved,
      egressUnsniffed: [],
      resolverChanged: resolverRemoved,
    };
  }
  let out = logged.config;
  let egressPart: {
    changed: boolean;
    refused?: EgressRefusal;
    noTransports?: boolean;
    unsniffed: string[];
  } = { changed: false, unsniffed: [] };
  if (egress !== undefined) {
    const routed = applyEgressRoute(out, egress.desired, { owned: egress.owned });
    egressPart = routed;
    // A block the profile cannot carry leaves the config as the rest would.
    if (!routed.refused) out = routed.config;
  }
  let resolverPart: { changed: boolean; refused?: ResolverRefusal } = { changed: false };
  if (resolver !== undefined) {
    const r = applyResolverRoute(out, resolver.desired, { owned: resolver.owned });
    resolverPart = r;
    if (!r.refused) out = r.config;
  }
  return {
    config: out,
    changed: logged.changed || egressPart.changed || resolverPart.changed,
    loggingChanged: logged.changed,
    egressChanged: egressPart.changed,
    ...(egressPart.refused ? { egressRefused: egressPart.refused } : {}),
    ...(egressPart.noTransports ? { egressNoTransports: true } : {}),
    egressUnsniffed: egressPart.unsniffed,
    resolverChanged: resolverPart.changed,
    ...(resolverPart.refused ? { resolverRefused: resolverPart.refused } : {}),
  };
}

const ConfigProfileRow = lazy(() =>
  z.object({ uuid: z.string(), name: z.string(), config: z.unknown() }),
);
// The list endpoint wraps in { response: ... }; after `call` unwraps, tolerate
// both { configProfiles: [...] } and a bare array.
const ConfigProfilesList = lazy(() =>
  z.union([z.object({ configProfiles: z.array(ConfigProfileRow()) }), z.array(ConfigProfileRow())]),
);

/**
 * Enforce the no-client-IP-logging posture on EVERY Remnawave config profile
 * (docs/privacy.md §5) via a SAFE read-modify-write: GET the full config, merge
 * ONLY `log` + `policy.levels."0".statsUserOnline`, then PATCH the whole config
 * back — Remnawave replaces the config wholesale + re-derives inbounds, so the
 * complete object must be sent, and everything else is preserved verbatim.
 * Idempotent: an already-hardened profile is skipped (no needless node restart).
 * `dryRun` reports what WOULD change without writing. A malformed profile is
 * reported + skipped, never written. Remnawave 2.x only (Config Profiles API).
 */
export async function remnawaveHardenLogging(
  cfg: RemnawaveConfig,
  opts: {
    dryRun: boolean;
    /**
     * With `beforeWrite`: the token each profile will have once written
     * (`changeToken` under this key) is handed to `beforeWrite` BEFORE its PATCH;
     * `false` skips that profile (nothing is sent for it).
     */
    digestKey?: string;
    beforeWrite?: (profileUuid: string, expectedToken: string) => Promise<boolean>;
  },
): Promise<RemnawaveLoggingReport> {
  const listed = await call(cfg, {
    method: 'GET',
    path: '/api/config-profiles',
    schema: ConfigProfilesList(),
    sensitive: true,
  });
  const rows = Array.isArray(listed) ? listed : listed.configProfiles;
  const report: RemnawaveLoggingReport = { profiles: [] };
  for (const p of rows) {
    try {
      // Read the FULL config per profile before writing: the PATCH replaces
      // the config WHOLESALE, so writing from a possibly-partial LIST row
      // would wipe any keys the list omits (a future backend version). Never
      // PATCH from the list representation. (Review D-#14.)
      const full = await call(cfg, {
        method: 'GET',
        path: `/api/config-profiles/${p.uuid}`,
        schema: ConfigProfileRow(),
        sensitive: true,
      });
      const merged = hardenXrayLoggingConfig(full.config);
      if (merged.changed && !opts.dryRun) {
        if (
          opts.beforeWrite &&
          opts.digestKey &&
          !(await opts.beforeWrite(p.uuid, await changeToken(merged.config, opts.digestKey)))
        )
          throw new RemnawaveApiError('the write could not be recorded first; not sent');
        await call(cfg, {
          method: 'PATCH',
          path: '/api/config-profiles',
          body: { uuid: p.uuid, config: merged.config },
          schema: z.unknown(),
          sensitive: true,
        });
      }
      report.profiles.push({
        uuid: p.uuid,
        name: p.name,
        hardened: opts.dryRun ? !merged.changed : true,
        changed: merged.changed,
      });
    } catch (err) {
      report.profiles.push({
        uuid: p.uuid,
        name: p.name,
        hardened: false,
        changed: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
  return report;
}

function toState(user: RemnawaveUser, devices: BackendDevice[]): UserState {
  const status =
    user.status === 'ACTIVE'
      ? 'active'
      : user.status === 'DISABLED'
        ? 'disabled'
        : user.status === 'LIMITED'
          ? 'limited'
          : user.status === 'EXPIRED'
            ? 'expired'
            : 'unknown';
  return {
    // 0 is the backend's UNLIMITED sentinel (the update path coerces FCP's null →
    // 0 on send); map it back to null on read so member/admin surfaces render
    // "Unlimited" instead of "… / 0 B".
    trafficLimitBytes: user.trafficLimitBytes || null,
    // Prefer the nested (2.x) location; fall back to the flat legacy field (a real
    // value on older backends, 0 on the CREATE response). Fixes the counter that sat
    // at "0 B" once the backend moved this under `userTraffic`.
    usedTrafficBytes: user.userTraffic?.usedTrafficBytes ?? user.usedTrafficBytes,
    trafficLimitStrategy: user.trafficLimitStrategy,
    lastTrafficResetAt: user.lastTrafficResetAt ?? undefined,
    onlineAt: user.userTraffic?.onlineAt ?? user.onlineAt ?? undefined,
    // The far-future write sentinel reads back as "no expiry" — free keys carry
    // it (they never expire on the backend's clock), and members shouldn't see a
    // 10-year countdown.
    expireAt: user.expireAt && !isFarFutureExpiry(user.expireAt) ? user.expireAt : null,
    status,
    devices,
  };
}

const DAY_MS = 86_400_000;

/**
 * Remnawave REQUIRES `expireAt` on create. Our model treats `expireAt: null` as
 * "no backend-enforced expiry — FCP's lifecycle (grace → disable → delete) is the
 * source of truth", so we send a far-future date as that sentinel rather than let
 * Remnawave expire the key on its own clock.
 */
function expiryOrFarFuture(expireAt: string | null): string {
  return expireAt ?? farFutureExpiryIso();
}

/**
 * Remnawave tags accept only `[A-Z0-9_]`. Coerce our slug-style tag (e.g.
 * "member" → "MEMBER"); return undefined when nothing usable remains, so the
 * field is omitted (Remnawave allows that) rather than sent invalid.
 */
function toRemnawaveTag(tag: string | undefined): string | undefined {
  if (!tag) return undefined;
  const t = tag
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, '_')
    .slice(0, 16);
  return t.length > 0 ? t : undefined;
}

/**
 * Best-effort cleanup of a just-created backend user after an AMBIGUOUS create
 * failure (schema mismatch / timeout / 5xx): the backend may have persisted the
 * user while we lost the response, and the issuance saga never learns the uuid.
 * Issuance usernames are unique per attempt (`freesocks-<slug>-<16hex>`), so a
 * username match can only be the user this attempt created. A definitive 4xx
 * (validation/auth/conflict) means nothing was created by us — no cleanup.
 */
async function cleanupAmbiguousCreate(cfg: RemnawaveConfig, username: string): Promise<void> {
  try {
    const found = await call(cfg, {
      method: 'GET',
      path: `/api/users/by-username/${encodeURIComponent(username)}`,
      schema: z.object({ uuid: z.string().uuid().optional(), id: z.number().int().optional() }),
    });
    await remnawaveDeleteUser(cfg, panelUserId(found));
    console.warn(`[remnawave] cleaned up user after ambiguous create failure (${username})`);
  } catch (cleanupErr) {
    console.warn(
      `[remnawave] orphan-cleanup failed after ambiguous create failure (${username}): ${
        cleanupErr instanceof Error ? cleanupErr.message : 'unknown'
      }`,
    );
  }
}

/**
 * The backend-reported `subscriptionUrl` is trusted ONLY on the backend's own
 * origin. FCP later fetches it (unauthenticated) and re-serves the body
 * publicly at /api/v1/sub/<token> + uploads it to S3 mirrors — an off-origin
 * URL would, after a backend-token compromise, make the control plane fetch and
 * republish an attacker-chosen internal address (confused deputy, Review
 * D-#4). Off-origin or malformed → the conventional /api/sub/<shortUuid> on
 * the backend origin.
 */
function pinnedSubscriptionUrl(cfg: RemnawaveConfig, url: string, shortUuid: string): string {
  try {
    if (new URL(url).origin === new URL(cfg.baseUrl).origin) return url;
  } catch {
    /* malformed — fall through */
  }
  return remnawaveApiUrl(cfg.baseUrl, `/api/sub/${shortUuid}`);
}

export async function remnawaveIssueUser(
  cfg: RemnawaveConfig,
  spec: IssueUserSpec,
): Promise<IssuedUser> {
  let user: RemnawaveUser;
  try {
    user = await call(cfg, {
      method: 'POST',
      path: '/api/users',
      body: {
        username: spec.username,
        trafficLimitBytes: spec.trafficLimitBytes ?? undefined,
        trafficLimitStrategy: spec.trafficLimitStrategy ?? 'MONTH',
        // Required by Remnawave; null spec => far-future sentinel (FCP owns expiry).
        expireAt: expiryOrFarFuture(spec.expireAt),
        hwidDeviceLimit: spec.hwidDeviceLimit ?? undefined,
        // Remnawave restricts tags to [A-Z0-9_]; coerce our lowercase slug.
        tag: toRemnawaveTag(spec.tag),
        description: spec.description,
        // The opaque placement handle IS the internal-mode group UUID for Remnawave.
        activeInternalSquads: spec.placement
          ? [...new Set([spec.placement, ...(spec.extraPlacements ?? [])])]
          : undefined,
      },
      schema: RemnawaveUser(),
    });
  } catch (err) {
    const status = err instanceof RemnawaveApiError ? err.meta?.status : undefined;
    if (typeof status !== 'number' || status >= 500)
      await cleanupAmbiguousCreate(cfg, spec.username);
    throw err;
  }
  return {
    // uuid on a 2.x backend, the numeric id on 3.x — see the header note.
    backendUserId: panelUserId(user),
    backendShortId: user.shortUuid,
    subscriptionUrl: pinnedSubscriptionUrl(cfg, user.subscriptionUrl, user.shortUuid),
    raw: user,
    protocolUuid: user.vlessUuid ?? undefined,
    trojanPassword: user.trojanPassword ?? undefined,
  };
}

/**
 * Re-find a user FCP created, by username (`GET /api/users/by-username/{u}`:
 * the same path on 2.x and 3.x, the one the health probe already relies on).
 * Returns the issued shape (the raw provider id, the short uuid, the pinned
 * subscription URL, the VLESS uuid) or null on a 404. Anything else throws:
 * an unreachable backend is not "no such user".
 */
export async function remnawaveFindUserByUsername(
  cfg: RemnawaveConfig,
  username: string,
): Promise<IssuedUser | null> {
  let user: RemnawaveUser;
  try {
    user = await call(cfg, {
      method: 'GET',
      path: `/api/users/by-username/${encodeURIComponent(username)}`,
      schema: RemnawaveUser(),
    });
  } catch (err) {
    if (isRemnawaveNotFound(err)) return null;
    throw err;
  }
  return {
    backendUserId: panelUserId(user),
    backendShortId: user.shortUuid,
    subscriptionUrl: pinnedSubscriptionUrl(cfg, user.subscriptionUrl, user.shortUuid),
    raw: user,
    protocolUuid: user.vlessUuid ?? undefined,
    trojanPassword: user.trojanPassword ?? undefined,
  };
}

async function listDevices(cfg: RemnawaveConfig, backendUserId: string): Promise<BackendDevice[]> {
  try {
    const result = await call(cfg, {
      method: 'GET',
      // Remnawave HWID controller is `/api/hwid`; a user's devices live at
      // `devices/{user}` (path param, NOT a query) — the uuid on 2.x, the
      // numeric id on 3.x; the path template is the same. See docs/backends.md.
      path: `/api/hwid/devices/${encodeURIComponent(backendUserId)}`,
      schema: HwidDevicesResponse(),
    });
    return result.devices.map((d) => ({
      hwid: d.hwid,
      platform: d.platform ?? undefined,
      deviceModel: d.deviceModel ?? undefined,
      firstSeenAt: d.createdAt ?? undefined,
      lastSeenAt: d.updatedAt ?? undefined,
    }));
  } catch {
    // Some backend versions don't expose this endpoint; degrade to "no devices".
    return [];
  }
}

/**
 * Revoke one HWID device from a user, freeing a slot under the tier's device
 * cap without the nuclear full-key regenerate. Unlike listDevices (which
 * degrades to "no devices" on backends without the endpoint), a failed delete
 * THROWS — the member asked for a specific effect and must not be told it
 * succeeded when it didn't. The response body is version-dependent (some
 * backends echo the remaining device list), so it is deliberately not parsed.
 */
export async function remnawaveDeleteDevice(
  cfg: RemnawaveConfig,
  backendUserId: string,
  hwid: string,
): Promise<void> {
  await call(cfg, {
    method: 'POST',
    // `/api/hwid/devices/delete` (the HWID controller is `/api/hwid`); the body
    // carries the ids — `userUuid` on 2.x, numeric `userId` on 3.x. Response
    // echoes the remaining list, deliberately unparsed.
    path: '/api/hwid/devices/delete',
    body: isNumericId(backendUserId)
      ? { userId: numericId(backendUserId), hwid }
      : { userUuid: backendUserId, hwid },
    schema: z.unknown(),
  });
}

export async function remnawaveGetUser(
  cfg: RemnawaveConfig,
  backendUserId: string,
): Promise<UserState> {
  const user = await call(cfg, {
    method: 'GET',
    path: `/api/users/${backendUserId}`,
    schema: RemnawaveUser(),
  });
  return toState(user, await listDevices(cfg, backendUserId));
}

/**
 * Aggregate traffic-usage series for the member "usage trend" (last `days` days).
 * `GET /api/bandwidth-stats/users/{uuid}?start&end`. The response also carries a
 * per-node / per-country breakdown (`series` / `topNodes`) which we DELIBERATELY
 * DROP — only the aggregate sparkline reaches the member (metadata minimization).
 */
const UserUsageResponse = lazy(() =>
  z.object({
    categories: z.array(z.string()).default([]),
    sparklineData: z.array(z.number()).default([]),
  }),
);

export async function remnawaveGetUserUsage(
  cfg: RemnawaveConfig,
  backendUserId: string,
  days: number,
): Promise<UsageSeries> {
  const end = new Date();
  const start = new Date(Date.now() - Math.max(1, days) * DAY_MS);
  const ymd = (d: Date) => d.toISOString().slice(0, 10);
  const result = await call(cfg, {
    method: 'GET',
    path: `/api/bandwidth-stats/users/${encodeURIComponent(backendUserId)}?start=${ymd(start)}&end=${ymd(end)}&topNodesLimit=1`,
    schema: UserUsageResponse(),
  });
  return {
    points: result.sparklineData,
    labels: result.categories,
    total: result.sparklineData.reduce((a, b) => a + b, 0),
  };
}

// Fleet observability from two backend endpoints (both admin, read-only). Schemas
// pick only what the dashboard shows; unknown fields are stripped. Traffic totals
// arrive as bigint strings, so parse to Number for display (beta-scale safe).
// `/api/system/stats` also has `nodes.totalOnline`: that is the number of PEOPLE
// connected across the nodes, never a number of nodes, so it is not read here.
const SystemStatsResponse = lazy(() =>
  z.object({
    onlineStats: z.object({ onlineNow: z.number() }),
  }),
);
const RecapResponse = lazy(() =>
  z.object({
    thisMonth: z.object({ traffic: z.string() }),
    total: z.object({ nodes: z.number(), traffic: z.string(), distinctCountries: z.number() }),
    version: z.string(),
  }),
);

export async function remnawaveFleetStats(cfg: RemnawaveConfig): Promise<FleetStats> {
  const [sys, recap] = await Promise.all([
    call(cfg, { method: 'GET', path: '/api/system/stats', schema: SystemStatsResponse() }),
    call(cfg, { method: 'GET', path: '/api/system/stats/recap', schema: RecapResponse() }),
  ]);
  const toNum = (s: string) => {
    const n = Number(s);
    return Number.isFinite(n) ? n : 0;
  };
  return {
    onlineNow: sys.onlineStats.onlineNow,
    nodesTotal: recap.total.nodes,
    distinctCountries: recap.total.distinctCountries,
    monthTrafficBytes: toNum(recap.thisMonth.traffic),
    lifetimeTrafficBytes: toNum(recap.total.traffic),
    panelVersion: recap.version,
  };
}

// --- Hosts (client-facing connection entries) --------------------------------
// The origin-edge flip repoints the ADDRESS of a slot's template Host. Hosts are
// uuid-addressed on 2.x and 3.x alike (the 3.x numeric-id change touched users
// only). Lenient schema: only the fields the origin layer reads.
const HostRow = lazy(() =>
  z.object({
    uuid: z.string(),
    remark: z.string(),
    address: z.string(),
    port: z.number().int(),
    sni: z.string().nullish(),
    host: z.string().nullish(),
    isDisabled: z.boolean().nullish(),
    inbound: z
      .object({ configProfileUuid: z.string(), configProfileInboundUuid: z.string() })
      .nullish(),
  }),
);
// (unwrapped) either a bare array or { hosts: [...] } depending on backend version.
const HostsResponse = lazy(() =>
  z.union([z.array(HostRow()), z.object({ hosts: z.array(HostRow()) })]),
);

function toBackendHost(h: z.infer<ReturnType<typeof HostRow>>): BackendHost {
  return {
    uuid: h.uuid,
    remark: h.remark,
    address: h.address,
    port: h.port,
    // The backend returns an unset field as `null` on some versions and `''` on
    // others; both mean "the Host carries none", so they read back the same.
    sni: h.sni ? h.sni : null,
    host: h.host ? h.host : null,
    isDisabled: h.isDisabled ?? false,
    inbound: h.inbound ?? null,
  };
}

/** GET /api/hosts — every Host on the backend (small, operator-managed list). */
export async function remnawaveListHosts(cfg: RemnawaveConfig): Promise<BackendHost[]> {
  const res = await call(cfg, { method: 'GET', path: '/api/hosts', schema: HostsResponse() });
  const rows = Array.isArray(res) ? res : res.hosts;
  return rows.map(toBackendHost);
}

/**
 * PATCH /api/hosts { uuid, address, port, sni?, host? } repoints one Host. The
 * uuid travels in the BODY (the backend's update contract). Fields the patch
 * leaves `undefined` are OMITTED, so the Host's inbound/fingerprint/path and any
 * name the caller did not ask about are untouched. The caller confirms by
 * re-listing (observe-then-write); the echoed row is not trusted as proof.
 *
 * Clearing sends `''`, not `null`: the backend's update DTO validates these
 * fields as optional STRINGS (the same shape as the user DTO documented at
 * `remnawaveUpdateUser`), so a null would 400 and reject the whole PATCH,
 * losing the address move with it. `''` and `null` read back alike
 * (`toBackendHost`), so a cleared field compares equal either way.
 */
export async function remnawaveUpdateHost(
  cfg: RemnawaveConfig,
  patch: BackendHostPatch,
): Promise<void> {
  const body: Record<string, unknown> = {
    uuid: patch.uuid,
    address: patch.address,
    port: patch.port,
  };
  if (patch.sni !== undefined) body.sni = patch.sni ?? '';
  if (patch.host !== undefined) body.host = patch.host ?? '';
  if (patch.securityLayer !== undefined) body.securityLayer = patch.securityLayer;
  await call(cfg, { method: 'PATCH', path: '/api/hosts', body, schema: z.unknown() });
}

/**
 * POST /api/hosts creates one client-facing Host. Body fields verified against
 * remnawave/backend `CreateHostRequestDto` (3.x): `inbound {configProfileUuid,
 * configProfileInboundUuid}`, `remark`, `address`, `port`, optional `sni`,
 * `host`, `isDisabled`. The response echoes the row; only its uuid is read, and
 * the caller confirms by re-listing (observe-then-write). `''` clears like the
 * update contract.
 */
export async function remnawaveCreateHost(
  cfg: RemnawaveConfig,
  h: BackendHostCreate,
): Promise<{ uuid: string }> {
  const body: Record<string, unknown> = {
    inbound: {
      configProfileUuid: h.inbound.configProfileUuid,
      configProfileInboundUuid: h.inbound.configProfileInboundUuid,
    },
    remark: h.remark,
    address: h.address,
    port: h.port,
    isDisabled: false,
  };
  if (h.sni !== undefined) body.sni = h.sni ?? '';
  if (h.host !== undefined) body.host = h.host ?? '';
  // A loopback transport behind its ingress is plaintext on the node and TLS
  // to the member: the Host says so, or the backend renders `security=none`.
  if (h.securityLayer !== undefined) body.securityLayer = h.securityLayer;
  const res = await call(cfg, {
    method: 'POST',
    path: '/api/hosts',
    body,
    schema: z.union([
      z.object({ uuid: z.string() }),
      z.object({ response: z.object({ uuid: z.string() }) }),
    ]),
  });
  return { uuid: 'uuid' in res ? res.uuid : res.response.uuid };
}

/**
 * PATCH /api/hosts { uuid, isDisabled } flips ONE Host's disabled bit and
 * nothing else: the backend's update DTO omits every field the body leaves out
 * (see `remnawaveUpdateHost`), so the address, port, names, inbound and
 * fingerprint are untouched. The caller confirms by re-listing and reading
 * `isDisabled` back (observe-then-write); the echoed row is not trusted.
 */
export async function remnawaveSetHostDisabled(
  cfg: RemnawaveConfig,
  uuid: string,
  disabled: boolean,
): Promise<void> {
  await call(cfg, {
    method: 'PATCH',
    path: '/api/hosts',
    body: { uuid, isDisabled: disabled },
    schema: z.unknown(),
  });
}

/** DELETE /api/hosts/{uuid}; a 404 is success (idempotent). The caller confirms by re-listing. */
export async function remnawaveDeleteHost(cfg: RemnawaveConfig, uuid: string): Promise<void> {
  try {
    await call(cfg, {
      method: 'DELETE',
      path: `/api/hosts/${encodeURIComponent(uuid)}`,
      schema: z.unknown(),
    });
  } catch (err) {
    if (
      err instanceof RemnawaveApiError &&
      (err.meta as { status?: number } | undefined)?.status === 404
    )
      return;
    throw err;
  }
}

/**
 * Bytes per node so far today (UTC), from `GET /api/bandwidth-stats/nodes`
 * with today as both start and end. The same route and shape on the 2.x
 * (from 2.4) and 3.x lines: `series[]` of `{uuid, total}` (numbers), one entry
 * per node that moved bytes in the range (a node with none is left out, so it
 * reads 0). Days are UTC, inclusive. Read loosely: anything unexpected means
 * "no traffic figure this cycle", never a failed node list.
 */
const NodesUsageResponse = lazy(() =>
  z.object({
    series: z.array(z.object({ uuid: z.string(), total: z.coerce.number() }).passthrough()),
  }),
);

export function utcDay(at: number): string {
  return new Date(at).toISOString().slice(0, 10);
}

export async function remnawaveNodesTrafficToday(
  cfg: RemnawaveConfig,
  now: number = Date.now(),
): Promise<Map<string, number> | null> {
  const day = utcDay(now);
  try {
    const res = await call(cfg, {
      method: 'GET',
      path: `/api/bandwidth-stats/nodes?start=${day}&end=${day}&topNodesLimit=1`,
      schema: NodesUsageResponse(),
    });
    const out = new Map<string, number>();
    for (const sr of res.series)
      if (Number.isFinite(sr.total) && sr.total >= 0) out.set(sr.uuid, sr.total);
    return out;
  } catch {
    return null;
  }
}

/** GET /api/nodes → one row per backend node (name, users online, connected). */
export async function remnawaveGetNodeInventory(cfg: RemnawaveConfig): Promise<NodeInventoryRow[]> {
  const now = Date.now();
  const [nodes, traffic] = await Promise.all([
    call(cfg, { method: 'GET', path: '/api/nodes', schema: NodesResponse() }),
    remnawaveNodesTrafficToday(cfg, now),
  ]);
  return nodes.map((n) => ({
    nodeUuid: n.uuid,
    name: n.name ?? n.uuid,
    usersOnline: n.usersOnline ?? 0,
    online: (n.isConnected ?? false) && !(n.isDisabled ?? false),
    disabled: n.isDisabled ?? false,
    address: n.address ?? undefined,
    port: n.port ?? undefined,
    countryCode: n.countryCode ?? undefined,
    xrayVersion: nodeXrayVersion(n) ?? undefined,
    ...(nodeCpu(n.system) ?? {}),
    ...(traffic ? { trafficToday: { bytes: traffic.get(n.uuid) ?? 0, day: utcDay(now) } } : {}),
  }));
}

// --- Node-load placement telemetry ------------------------------------------
// FCP homes a new key to the least-loaded NODE. A key is assigned to an internal
// SQUAD (activeInternalSquads), and a mode group maps to one or more nodes; the mode group's
// load is aggregated from those nodes. We therefore fetch: the mode group list, the
// per-mode group node membership (accessible-nodes), and the per-node load (/api/nodes)
// + best-effort realtime bandwidth. All schemas are LENIENT (strip unknowns,
// nullish) so a backend-version field drift degrades gracefully rather than failing
// the whole cron. Field names verified against remnawave/backend `main` (nodes.schema,
// internal-mode groups accessible-nodes command) — re-confirm on a backend upgrade.

const InternalSquadsResponse = lazy(() =>
  z.object({
    internalSquads: z.array(
      z.object({
        uuid: z.string(),
        name: z.string(),
        // The transports a member of the group gets. Only the uuid is read.
        inbounds: z.array(z.object({ uuid: z.string() })).nullish(),
      }),
    ),
  }),
);

// What decides whether a Host reaches a member of a mode group: its inbound,
// its two off switches, and its own list of groups (3.x `internalSquads`).
const HostReachResponse = lazy(() => {
  const row = z.object({
    isDisabled: z.boolean().nullish(),
    isHidden: z.boolean().nullish(),
    inbound: z.object({ configProfileInboundUuid: z.string().nullish() }).nullish(),
    internalSquads: z.object({ mode: z.string(), squads: z.array(z.string()) }).nullish(),
  });
  return z.union([z.array(row), z.object({ hosts: z.array(row) })]);
});
type HostReach = {
  isDisabled?: boolean | null;
  isHidden?: boolean | null;
  inbound?: { configProfileInboundUuid?: string | null } | null;
  internalSquads?: { mode: string; squads: string[] } | null;
};

/**
 * How many Hosts a member of `squad` receives, by the panel's own rule
 * (remnawave/backend 3.4.11 `HostsRepository.findActiveHostsByUserId`): the
 * Host's inbound is in the group, the Host is neither disabled nor hidden, and
 * its own group list lets this one through (`ALLOW_ONLY` = listed groups only,
 * `EXCLUDE` = every group but those listed). A mode this build does not know
 * counts the Host: only a certain zero may take a connection mode away.
 */
export function hostsReachingSquad(
  squad: { uuid: string; inbounds: readonly { uuid: string }[] },
  hosts: readonly HostReach[],
): number {
  const inbounds = new Set(squad.inbounds.map((i) => i.uuid));
  return hosts.filter((h) => {
    const inbound = h.inbound?.configProfileInboundUuid;
    if (!inbound || !inbounds.has(inbound) || h.isDisabled || h.isHidden) return false;
    const listed = h.internalSquads?.squads.includes(squad.uuid) ?? false;
    if (h.internalSquads?.mode === 'ALLOW_ONLY') return listed;
    if (h.internalSquads?.mode === 'EXCLUDE') return !listed;
    return true;
  }).length;
}

// A config-profile inbound row as the backend derives it from the profile's
// Xray config (`ConfigProfileInboundsSchema` in remnawave/backend): the same
// shape appears under a node's `configProfile.activeInbounds` and under a
// profile's `inbounds`. Only `uuid` + `tag` are read; the row's `rawInbound`
// (the complete inbound JSON, private key included) is DELIBERATELY not in
// the schema, so zod strips it at the boundary.
const ConfigProfileInboundRef = lazy(() => z.object({ uuid: z.string(), tag: z.string() }));

// The node's Xray version: 3.x reports `versions.xray` (null while the node has
// not answered), 2.x a top-level `xrayVersion`. Which clients a REALITY
// transport admits depends on it (src/shared/contracts/realityClients.ts).
const NodeXrayVersionFields = {
  versions: z.object({ xray: z.string().nullish() }).nullish(),
  xrayVersion: z.string().nullish(),
};
function nodeXrayVersion(n: {
  versions?: { xray?: string | null } | null;
  xrayVersion?: string | null;
}): string | null {
  return n.versions?.xray?.trim() || n.xrayVersion?.trim() || null;
}

/** The node's CPU as `/api/nodes` reports it (`system.info.cpus` +
 *  `system.stats.loadAvg`, 1/5/15 minutes; contract
 *  `libs/contract/models/node-system.schema.ts`). Read loosely on purpose:
 *  `system` is null while a node is disconnected and its shape is newer than
 *  the rest of the node, so anything unexpected means "no CPU report" and
 *  never fails the whole node list. */
const NodeCpuReport = lazy(() =>
  z.object({
    info: z.object({ cpus: z.number().int().positive() }),
    stats: z.object({ loadAvg: z.array(z.number().nonnegative()).min(1) }),
  }),
);
export function nodeCpu(system: unknown): { cpuLoad5: number; cpuCores: number } | null {
  const r = NodeCpuReport().safeParse(system);
  if (!r.success) return null;
  const avg = r.data.stats.loadAvg;
  // [1, 5, 15] minutes: the 5-minute figure, so a short spike doesn't count.
  return { cpuLoad5: avg[1] ?? avg[0]!, cpuCores: r.data.info.cpus };
}

// /api/nodes → (unwrapped) an array of nodes. The load-relevant fields, plus
// the node's active config profile for inbound discovery. Verified against
// remnawave/backend `libs/contract/models/nodes.schema.ts`
// (`configProfile.activeConfigProfileUuid` + `activeInbounds[]`); the
// `configProfileUuid` spelling is accepted as a tolerance for older backends.
const NodesResponse = lazy(() =>
  z.array(
    z.object({
      uuid: z.string(),
      name: z.string().nullish(),
      address: z.string().nullish(),
      port: z.number().nullish(),
      countryCode: z.string().nullish(),
      isConnected: z.boolean().nullish(),
      isDisabled: z.boolean().nullish(),
      usersOnline: z.number().nullish(),
      trafficUsedBytes: z.number().nullish(),
      ...NodeXrayVersionFields,
      /** Parsed by nodeCpu() alone, never validated here (see there). */
      system: z.unknown().optional(),
      configProfile: z
        .object({
          activeConfigProfileUuid: z.string().nullish(),
          configProfileUuid: z.string().nullish(),
          activeInbounds: z.array(ConfigProfileInboundRef()).nullish(),
        })
        .nullish(),
    }),
  ),
);

// --- Node inbound discovery --------------------------------------------------

/** A config profile with its derived inbound rows (`GET /api/config-profiles/{uuid}`). */
const ConfigProfileWithInbounds = lazy(() =>
  z.object({
    uuid: z.string(),
    name: z.string(),
    config: z.unknown(),
    inbounds: z.array(ConfigProfileInboundRef()).nullish(),
  }),
);

function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}
function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/** One plain port (`443`, `"443"`); a range or list (`"1000-2000"`, `"443,8443"`) is null. */
function plainPort(v: unknown): number | null {
  if (typeof v === 'number') return Number.isInteger(v) && v >= 1 && v <= 65535 ? v : null;
  if (typeof v === 'string' && /^\d{1,5}$/.test(v.trim())) return plainPort(Number(v.trim()));
  return null;
}

/**
 * Project one raw Xray inbound (a `config.inbounds[]` entry) onto the
 * allowlisted `BackendTransport` shape. ONLY these paths are read: `tag`,
 * `protocol`, `port`, `streamSettings.network`, `.security`,
 * `.realitySettings.{dest,target,serverNames}`, `.tlsSettings.serverName`,
 * `.wsSettings.{path,host,headers.Host}`, `.httpupgradeSettings.{path,host}`
 * and `.grpcSettings.serviceName`. `settings` (the clients), the REALITY
 * `privateKey` / `shortIds`, `tlsSettings.certificates` and every other key
 * are never touched. Pure; exported for the redaction test. Returns null when
 * the entry has no usable tag.
 */
export function projectXrayTransport(
  raw: unknown,
  binding: { configProfileUuid: string; configProfileInboundUuid: string; active: boolean },
): BackendTransport | null {
  const ib = obj(raw);
  if (!ib) return null;
  const tag = str(ib.tag);
  if (!tag) return null;
  const stream = obj(ib.streamSettings) ?? {};
  const network = (str(stream.network) ?? 'tcp').toLowerCase();
  const security = (str(stream.security) ?? 'none').toLowerCase();
  const out: BackendTransport = {
    tag,
    configProfileUuid: binding.configProfileUuid,
    configProfileInboundUuid: binding.configProfileInboundUuid,
    protocol: (str(ib.protocol) ?? '').toLowerCase(),
    port: plainPort(ib.port),
    network,
    security,
    active: binding.active,
  };
  const listen = str(ib.listen);
  if (listen) out.listen = listen;
  if (security === 'reality') {
    const rs = obj(stream.realitySettings) ?? {};
    const names = Array.isArray(rs.serverNames)
      ? rs.serverNames.map(str).filter((n): n is string => n !== null)
      : [];
    // Xray renamed `dest` to `target` (both still accepted by the core).
    out.reality = { target: str(rs.target) ?? str(rs.dest), serverNames: names };
  } else if (security === 'tls') {
    const ts = obj(stream.tlsSettings) ?? {};
    out.tls = { serverName: str(ts.serverName) };
  }
  if (network === 'ws' || network === 'websocket') {
    const ws = obj(stream.wsSettings) ?? {};
    const headers = obj(ws.headers) ?? {};
    out.ws = { path: str(ws.path), host: str(ws.host) ?? str(headers.Host) ?? str(headers.host) };
  } else if (network === 'httpupgrade') {
    const hu = obj(stream.httpupgradeSettings) ?? {};
    out.httpupgrade = { path: str(hu.path), host: str(hu.host) };
  } else if (network === 'grpc' || network === 'gun') {
    const g = obj(stream.grpcSettings) ?? {};
    out.grpc = { serviceName: str(g.serviceName) };
  } else if (network === 'xhttp' || network === 'splithttp') {
    // `splithttp` was XHTTP's name before Xray 1.8.24; the settings key follows.
    const x = obj(stream.xhttpSettings) ?? obj(stream.splithttpSettings) ?? {};
    out.xhttp = { path: str(x.path), host: str(x.host), mode: str(x.mode) };
  }
  return out;
}

/**
 * The inbounds one backend node serves, for origin listener discovery:
 * `GET /api/nodes` finds the node's active config profile (+ which of its
 * inbounds the node has active), `GET /api/config-profiles/{uuid}` supplies
 * the profile's Xray `config.inbounds[]` and the derived inbound rows; the two
 * are joined BY TAG (the inbound uuid a Host binds to lives only on the derived
 * row; the stream settings only in the raw config). Every entry goes through
 * `projectXrayTransport`, so nothing beyond the allowlist leaves this function.
 * A node without an active profile answers `[]`; an unknown node uuid throws.
 */
export async function remnawaveListNodeInbounds(
  cfg: RemnawaveConfig,
  nodeUuid: string,
): Promise<BackendTransport[]> {
  const nodes = await call(cfg, { method: 'GET', path: '/api/nodes', schema: NodesResponse() });
  const node = nodes.find((n) => n.uuid === nodeUuid);
  if (!node) throw new RemnawaveApiError('Remnawave node not found on /api/nodes', { status: 404 });
  const profileUuid =
    node.configProfile?.activeConfigProfileUuid ?? node.configProfile?.configProfileUuid ?? null;
  if (!profileUuid) return [];
  const activeUuids = new Set((node.configProfile?.activeInbounds ?? []).map((i) => i.uuid));
  const activeTags = new Set((node.configProfile?.activeInbounds ?? []).map((i) => i.tag));
  const profile = await call(cfg, {
    method: 'GET',
    path: `/api/config-profiles/${encodeURIComponent(profileUuid)}`,
    schema: ConfigProfileWithInbounds(),
    sensitive: true,
  });
  const uuidByTag = new Map((profile.inbounds ?? []).map((i) => [i.tag, i.uuid]));
  const config = obj(profile.config);
  const rawInbounds = Array.isArray(config?.inbounds) ? config.inbounds : [];
  const out: BackendTransport[] = [];
  for (const raw of rawInbounds) {
    const tag = str(obj(raw)?.tag);
    if (!tag || tag.startsWith(ROUTER_INBOUND_PREFIX)) continue;
    const inboundUuid = uuidByTag.get(tag);
    // No derived row = the backend has not indexed this inbound; a Host cannot
    // bind to it, so there is nothing a listener could map to.
    if (!inboundUuid) continue;
    const projected = projectXrayTransport(raw, {
      configProfileUuid: profile.uuid,
      configProfileInboundUuid: inboundUuid,
      active: activeUuids.has(inboundUuid) || activeTags.has(tag),
    });
    if (projected) out.push(projected);
  }
  return out;
}

// /api/internal-mode groups/{uuid}/accessible-nodes → (unwrapped) { accessibleNodes: [{ uuid, … }] }.
const AccessibleNodesResponse = lazy(() =>
  z.object({
    accessibleNodes: z.array(z.object({ uuid: z.string() })),
  }),
);

// /api/bandwidth-stats/nodes/realtime — best-effort; shape is version-sensitive,
// so parse VERY loosely: an array of { nodeUuid?/uuid?, ...bytes-ish }. We only
// use it as a secondary tiebreak and skip it silently if it doesn't parse.
const RealtimeNodesResponse = lazy(() =>
  z
    .array(
      z
        .object({
          nodeUuid: z.string().nullish(),
          uuid: z.string().nullish(),
          totalBytes: z.number().nullish(),
          bytes: z.number().nullish(),
        })
        .passthrough(),
    )
    .nullish(),
);

/**
 * Per-placement (per-mode group) load snapshot for node placement. Aggregates each
 * mode group's node load from /api/nodes over the mode group's accessible-nodes. The
 * per-mode group accessible-nodes calls fan out IN PARALLEL (was N+1 sequential 8s
 * timeouts — slow at fleet mode group counts); the cron runs it every 10 min
 * best-effort.
 */
/**
 * The nodes that serve one mode group (placement): the backend's
 * `accessible-nodes` read for that group. The revocation watch uses it to find
 * the node(s) to restart when a revoked key's open connection keeps moving
 * bytes (docs/backends.md "Revoking a key with an open Hysteria connection").
 */
export async function remnawavePlacementNodes(
  cfg: RemnawaveConfig,
  placement: string,
): Promise<string[]> {
  const res = await call(cfg, {
    method: 'GET',
    path: `/api/internal-squads/${encodeURIComponent(placement)}/accessible-nodes`,
    schema: AccessibleNodesResponse(),
  });
  return res.accessibleNodes.map((n) => n.uuid);
}

export async function remnawaveGetNodeStats(cfg: RemnawaveConfig): Promise<NodeStats[]> {
  const squads = await call(cfg, {
    method: 'GET',
    path: '/api/internal-squads',
    schema: InternalSquadsResponse(),
  });
  const nodes = await call(cfg, { method: 'GET', path: '/api/nodes', schema: NodesResponse() });
  const nodeById = new Map(nodes.map((n) => [n.uuid, n]));

  // Secondary signal: realtime per-node bytes. Best-effort — never fail the pull.
  const realtimeById = new Map<string, number>();
  try {
    const rt = await call(cfg, {
      method: 'GET',
      path: '/api/bandwidth-stats/nodes/realtime',
      schema: RealtimeNodesResponse(),
    });
    for (const r of rt ?? []) {
      const id = r.nodeUuid ?? r.uuid;
      const bytes = r.totalBytes ?? r.bytes;
      if (id && typeof bytes === 'number') realtimeById.set(id, bytes);
    }
  } catch {
    /* realtime unavailable this cycle → usersOnline-only scoring */
  }

  // The Hosts, for how many entries a key in each group gets. Best-effort: a
  // failed read leaves the counts out, so the cache keeps what it knew.
  let hosts: HostReach[] | null = null;
  try {
    const res = await call(cfg, { method: 'GET', path: '/api/hosts', schema: HostReachResponse() });
    hosts = Array.isArray(res) ? res : res.hosts;
  } catch {
    /* hosts unavailable this cycle */
  }

  const out = await Promise.all(
    squads.internalSquads.map(async (squad): Promise<NodeStats> => {
      const entries =
        hosts && squad.inbounds
          ? {
              hostCount: hostsReachingSquad({ uuid: squad.uuid, inbounds: squad.inbounds }, hosts),
            }
          : {};
      let accessible: z.infer<ReturnType<typeof AccessibleNodesResponse>>;
      try {
        accessible = await call(cfg, {
          method: 'GET',
          path: `/api/internal-squads/${encodeURIComponent(squad.uuid)}/accessible-nodes`,
          schema: AccessibleNodesResponse(),
        });
      } catch {
        // A mode group whose node membership can't be read is emitted as unroutable
        // (offline → the picker deprioritizes/skips it), never dropped silently.
        // Its count is unknown, not zero: the cache keeps the last one.
        return {
          placement: squad.uuid,
          label: squad.name,
          usersOnline: 0,
          online: false,
          nodeCount: 0,
          nodeCountUnknown: true,
          ...entries,
        };
      }
      let usersOnline = 0;
      let realtime = 0;
      let online = false;
      let mapped = 0;
      for (const { uuid } of accessible.accessibleNodes) {
        const n = nodeById.get(uuid);
        if (!n) continue; // node not in /api/nodes (deleted mid-cycle) — skip
        mapped++;
        usersOnline += n.usersOnline ?? 0;
        realtime += realtimeById.get(uuid) ?? 0;
        if (n.isConnected && !n.isDisabled) online = true;
      }
      return {
        placement: squad.uuid,
        label: squad.name,
        usersOnline,
        ...(realtimeById.size > 0 ? { trafficBytesRealtime: realtime } : {}),
        online,
        nodeCount: mapped,
        ...entries,
      };
    }),
  );
  return out;
}

export async function remnawaveUpdateUser(
  cfg: RemnawaveConfig,
  backendUserId: string,
  patch: UpdateUserPatch,
): Promise<void> {
  // Remnawave's update is `PATCH /api/users` with the target IN THE BODY (the
  // route has no path param; the DTO requires an id or username): `uuid` on a
  // 2.x backend, the numeric `id` on 3.x. Seed it here.
  const body: Record<string, unknown> = isNumericId(backendUserId)
    ? { id: numericId(backendUserId) }
    : { uuid: backendUserId };
  // The backend's UPDATE DTO takes `.optional()` NOT `.nullable()` here: a null
  // 400s and the WHOLE PATCH is rejected (re-enable + expiry + placement +
  // limits all lost). null means unlimited in FCP (resolveTrafficLimitBytes),
  // and 0 is Remnawave's documented unlimited sentinel — coerce. (CREATE
  // already omits via `?? undefined`.)
  if (patch.trafficLimitBytes !== undefined) body.trafficLimitBytes = patch.trafficLimitBytes ?? 0;
  if (patch.trafficLimitStrategy !== undefined)
    body.trafficLimitStrategy = patch.trafficLimitStrategy;
  if (patch.expireAt != null) {
    // Same DTO refuses null AND past dates ("cannot be in the past") — either
    // rejects the whole PATCH. A past entitlement expiry (e.g. an admin
    // re-tiering a lapsed member) is clamped to a near-future floor: FCP's
    // grace sweep, not the backend's date, governs actual disablement. A null
    // expireAt is simply omitted (Remnawave requires a date; there is no
    // "clear" semantics on update).
    const t = Date.parse(patch.expireAt);
    body.expireAt =
      Number.isFinite(t) && t <= Date.now()
        ? new Date(Date.now() + 5 * 60_000).toISOString()
        : patch.expireAt;
  }
  // The DTO is `.optional()` NOT `.nullable()` here too: a null 400s the WHOLE
  // PATCH (the same failure class as trafficLimitBytes/expireAt above). There
  // is no documented clear sentinel, so a null (FCP enforcement toggled off)
  // OMITS the field — pushes simply stop managing it rather than 400ing every
  // tier push on the fleet.
  if (patch.hwidDeviceLimit !== undefined && patch.hwidDeviceLimit !== null)
    body.hwidDeviceLimit = patch.hwidDeviceLimit;
  if (patch.description !== undefined) body.description = patch.description;
  if (patch.tag !== undefined) body.tag = toRemnawaveTag(patch.tag);
  if (patch.placementSet !== undefined) {
    // The placement handles ARE mode group UUIDs: the key's whole membership,
    // its mode's group first. A null primary clears every group.
    const { primary, extras } = patch.placementSet;
    body.activeInternalSquads = primary ? [...new Set([primary, ...extras])] : [];
  }
  await call(cfg, {
    method: 'PATCH',
    path: '/api/users',
    body,
    schema: RemnawaveUser(),
  });
}

/**
 * Bulk-set `trafficLimitBytes` on many users in ONE call — Remnawave
 * `POST /api/users/bulk/update` (`{ uuids, fields }` on 2.x, `{ userIds, fields }`
 * with JSON numbers on 3.x; 500 ids per call max, backend-side). Used by the
 * donation free-bandwidth bonus to re-cap the whole free fleet efficiently
 * instead of a PATCH per user. The caller chunks to ≤500 Remnawave ids of ONE
 * instance; mid-migration a chunk can still mix uuid- and id-shaped keys, so the
 * two shapes go out as two calls (each ≤ the chunk size).
 */
export async function remnawaveBulkUpdateTrafficLimit(
  cfg: RemnawaveConfig,
  backendUserIds: string[],
  trafficLimitBytes: number,
): Promise<void> {
  const uuids = backendUserIds.filter((id) => !isNumericId(id));
  const userIds = backendUserIds.filter((id) => isNumericId(id)).map(numericId);
  for (const body of [
    uuids.length > 0 ? { uuids, fields: { trafficLimitBytes } } : null,
    userIds.length > 0 ? { userIds, fields: { trafficLimitBytes } } : null,
  ]) {
    if (!body) continue;
    await call(cfg, { method: 'POST', path: '/api/users/bulk/update', body, schema: z.unknown() });
  }
}

/**
 * Resolve the id a backend CURRENTLY addresses a user by, from the key's stable
 * `shortUuid` (`GET /api/users/by-short-uuid/{shortUuid}` — same route on 2.x
 * and 3.x). Returns the 2.x uuid on a 2.x backend and the numeric id (as a decimal
 * string) on 3.x; null when the backend no longer knows the user. This is the
 * remap primitive for the 2.x→3.x key migration (backendServers.migrateRemnawaveUserIds):
 * a 2.x-era key's uuid is GONE from the backend after the upgrade, but its
 * shortUuid survives.
 */
export async function remnawaveResolveUserIdByShortUuid(
  cfg: RemnawaveConfig,
  shortUuid: string,
): Promise<string | null> {
  try {
    const found = await call(cfg, {
      method: 'GET',
      path: `/api/users/by-short-uuid/${encodeURIComponent(shortUuid)}`,
      schema: z.object({ uuid: z.string().uuid().optional(), id: z.number().int().optional() }),
    });
    return panelUserId(found);
  } catch (err) {
    if (err instanceof RemnawaveApiError && err.meta?.status === 404) return null;
    throw err;
  }
}

/** Major version of the backend's reported semver (`3.4.2` → 3); null if unparseable. */
export function remnawaveMajorVersion(panelVersion: string): number | null {
  const m = /^v?(\d+)\./.exec(panelVersion.trim());
  return m ? Number(m[1]) : null;
}

/**
 * True when the backend rejected a status action because the user is ALREADY in
 * the requested state: the enable/disable actions are NOT idempotent backend-side
 * — enable on an ACTIVE user 400s with `A030 "User already enabled"` (disable
 * on a disabled user: `A029 "User already disabled"`). FCP wants set-semantics
 * ("make it active"), so the caller treats the no-op transition as success —
 * without this, EVERY tier push to an enabled key (e.g. a free→member upgrade)
 * threw on its unconditional re-enable and the membership never reached the
 * backend.
 */
function isAlreadyInRequestedStatus(err: unknown, active: boolean): boolean {
  if (!(err instanceof RemnawaveApiError) || err.meta?.status !== 400) return false;
  const body = typeof err.meta?.body === 'string' ? err.meta.body.toLowerCase() : '';
  return active
    ? body.includes('a030') || body.includes('already enabled')
    : body.includes('a029') || body.includes('already disabled');
}

/**
 * Enable / disable a user via Remnawave's dedicated action endpoints
 * (`POST /api/users/{uuid}/actions/{enable|disable}`) rather than folding status
 * into the field-update PATCH. More faithful to the API and decoupled from the
 * (heavier) update call. Remnawave rejects setting LIMITED/EXPIRED here (it owns
 * those), which matches our two-state active|disabled model. A400 "already
 * enabled/disabled" is swallowed: the user is in the requested state.
 */
export async function remnawaveSetStatus(
  cfg: RemnawaveConfig,
  backendUserId: string,
  active: boolean,
): Promise<void> {
  try {
    await call(cfg, {
      method: 'POST',
      path: `/api/users/${backendUserId}/actions/${active ? 'enable' : 'disable'}`,
      schema: z.unknown(),
    });
  } catch (err) {
    if (isAlreadyInRequestedStatus(err, active)) return;
    throw err;
  }
}

export async function remnawaveResetTraffic(
  cfg: RemnawaveConfig,
  backendUserId: string,
): Promise<void> {
  await call(cfg, {
    method: 'POST',
    path: `/api/users/${backendUserId}/actions/reset-traffic`,
    schema: z.unknown(),
  });
}

export async function remnawaveDeleteUser(
  cfg: RemnawaveConfig,
  backendUserId: string,
): Promise<void> {
  try {
    await call(cfg, {
      method: 'DELETE',
      path: `/api/users/${backendUserId}`,
      schema: z.unknown(),
    });
  } catch (err) {
    // Idempotent delete: an already-absent user (404) is success. This lets the
    // teardown sweep safely retry after a partial run (backend deleted, local
    // mark not yet committed) without looping forever on a 404.
    if (err instanceof RemnawaveApiError && err.meta?.status === 404) return;
    throw err;
  }
}

export async function remnawaveFetchSubscription(
  cfg: RemnawaveConfig,
  backendShortId: string,
  userAgent?: string,
  subscriptionUrl?: string,
  hwidHeaders?: Record<string, string>,
): Promise<SubscriptionContent> {
  // The raw content lives at the backend-provided PUBLIC subscription URL (the
  // shortUuid is the capability), NOT the admin API — `/api/subscriptions/...`
  // doesn't exist and 404s. Fetch that URL with NO admin Bearer (it's public).
  // Fall back to the conventional `/api/sub/<shortUuid>` only if we weren't
  // handed a URL (legacy callers); no UA → Remnawave serves the default base64
  // subscription rather than an HTML landing page. A stored URL is re-pinned
  // to the backend origin (rows stored before the pinning fix, Review D-#4).
  const url = subscriptionUrl
    ? pinnedSubscriptionUrl(cfg, subscriptionUrl, backendShortId)
    : remnawaveApiUrl(cfg.baseUrl, `/api/sub/${backendShortId}`);
  const headers: Record<string, string> = {};
  const ua = normalizeSubscriptionUserAgent(userAgent);
  if (ua) headers['user-agent'] = ua;
  // Forward the client's HWID identification headers so the backend registers the
  // device + enforces the limit (with HWID_DEVICE_LIMIT_ENABLED on, a fetch
  // without x-hwid is rejected 404 — the caller passes that through).
  if (hwidHeaders) for (const [k, val] of Object.entries(hwidHeaders)) headers[k] = val;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs ?? 8000);
  try {
    // A redirect is an error, never followed: the body this returns can reach
    // a member unchanged, so it must come from the backend itself.
    const res = await backendFetch(url, { headers, signal: controller.signal });
    if (!res.ok) throw await RemnawaveApiError.fromResponse(res, 'subscription content');
    // Pass through the well-known subscription metadata headers (never a secret)
    // so the FCP-fronted URL is a faithful stand-in for the backend URL — the proxy
    // app still sees its traffic/expiry counters + update cadence. Not the
    // backend's `profile-title` (FCP names the subscription itself) nor its
    // `profile-web-page-url` (the key's raw backend URL): see the list.
    const passthrough: Record<string, string> = {};
    for (const h of SUBSCRIPTION_PASSTHROUGH_HEADERS) {
      const val = res.headers.get(h);
      if (val) passthrough[h] = val;
    }
    let content: string;
    try {
      content = await backendText(res, SUBSCRIPTION_MAX_BYTES);
    } catch (err) {
      if (!(err instanceof BackendBodyTooLarge)) throw err;
      throw new RemnawaveApiError('Remnawave oversized subscription content', {
        status: res.status,
        path: 'subscription content',
      });
    }
    return {
      content,
      contentType: res.headers.get('content-type') ?? 'text/plain',
      headers: passthrough,
    };
  } finally {
    clearTimeout(timer);
  }
}

// A well-formed but absent username: the backend answers 404 (reachable + token
// accepted) rather than 200, which is exactly what a health probe wants. The
// by-username route is the same on 2.x and 3.x, whereas `/api/users/{id}` wants
// a uuid on 2.x and an integer on 3.x (the other shape 400s — and a 400 is NOT
// "healthy"). Issuance usernames are `freesocks-<slug>-<hex>`, so this can never
// collide with a real key.
const HEALTH_PROBE_USERNAME = 'fcp-health-probe-absent';

/**
 * Reachability + auth probe for the healthcheck cron + the admin
 * test-connection button. A 2xx or 404 means the backend is up and the token was
 * accepted; 401/403 means bad credentials; anything else (or a network error)
 * is unhealthy. `keyCount` is not cheaply available from Remnawave, so it is
 * `null` — the healthcheck then LEAVES the locally-bumped estimate alone instead
 * of clobbering it to 0 every cycle (P2: that reset broke multi-instance pool
 * load-scoring). Never leaks the token or URL (RemnawaveApiError scrubs them).
 */
export async function remnawaveHealth(
  cfg: RemnawaveConfig,
  request: typeof fetchBackendProbe = backendFetch,
): Promise<{ keyCount: number | null; rttMs: number }> {
  const url = remnawaveApiUrl(cfg.baseUrl, `/api/users/by-username/${HEALTH_PROBE_USERNAME}`);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs ?? 8000);
  const started = Date.now();
  try {
    const res = await request(url, {
      headers: { authorization: `Bearer ${cfg.apiToken}`, accept: 'application/json' },
      signal: controller.signal,
    });
    const rttMs = Date.now() - started;
    if (res.ok || res.status === 404) return { keyCount: null, rttMs };
    throw new RemnawaveApiError(`Remnawave ${res.status} on /api/users/by-username/{probe}`, {
      status: res.status,
      path: '/api/users/by-username/{probe}',
    });
  } finally {
    clearTimeout(timer);
  }
}

/** Pre-save connectivity check; surfaces the HTTP status but never the secret. */
export async function remnawaveTestConnection(
  cfg: RemnawaveConfig,
): Promise<{ ok: true; keyCount: number } | { ok: false; error: string }> {
  try {
    const { keyCount } = await remnawaveHealth(cfg, fetchBackendProbe);
    return { ok: true, keyCount: keyCount ?? 0 };
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError')
      return { ok: false, error: 'Connection timed out' };
    const status = (err as { meta?: { status?: number } }).meta?.status;
    return { ok: false, error: status ? `Remnawave returned HTTP ${status}` : 'Connection failed' };
  }
}

// --- Backend observation (server management) -----------------------------------

// The observation schemas are SEPARATE from the ones above on purpose: those
// parse exactly what their feature reads, and widening them would widen what
// every existing caller accepts. All extra fields are nullish (a backend that
// lacks one degrades to "unknown", never to a parse failure).
const ObservedHostRow = lazy(() =>
  z.object({
    uuid: z.string(),
    remark: z.string(),
    address: z.string(),
    port: z.number().int(),
    sni: z.string().nullish(),
    host: z.string().nullish(),
    path: z.string().nullish(),
    alpn: z.string().nullish(),
    fingerprint: z.string().nullish(),
    securityLayer: z.string().nullish(),
    isDisabled: z.boolean().nullish(),
    isHidden: z.boolean().nullish(),
    tag: z.string().nullish(),
    viewPosition: z.number().nullish(),
    inbound: z
      .object({
        configProfileUuid: z.string().nullish(),
        configProfileInboundUuid: z.string().nullish(),
      })
      .nullish(),
    nodes: z.array(z.string()).nullish(),
    pinnedPeerCertSha256: z.string().nullish(),
    // Remnawave 3.x: per-client rewrites. Read as data, compared as canonical JSON.
    mapper: z.unknown().nullish(),
  }),
);
const ObservedHostsResponse = lazy(() =>
  z.union([z.array(ObservedHostRow()), z.object({ hosts: z.array(ObservedHostRow()) })]),
);

const ObservedSquadsResponse = lazy(() =>
  z.object({
    internalSquads: z.array(
      z.object({
        uuid: z.string(),
        name: z.string(),
        inbounds: z.array(ConfigProfileInboundRef()).nullish(),
        info: z.object({ membersCount: z.number().nullish() }).nullish(),
      }),
    ),
  }),
);

const ObservedNodesResponse = lazy(() =>
  z.array(
    z.object({
      uuid: z.string(),
      name: z.string().nullish(),
      address: z.string().nullish(),
      port: z.number().nullish(),
      countryCode: z.string().nullish(),
      isConnected: z.boolean().nullish(),
      isDisabled: z.boolean().nullish(),
      usersOnline: z.number().nullish(),
      tags: z.array(z.string()).nullish(),
      ...NodeXrayVersionFields,
      configProfile: z
        .object({
          activeConfigProfileUuid: z.string().nullish(),
          configProfileUuid: z.string().nullish(),
          activeInbounds: z.array(ConfigProfileInboundRef()).nullish(),
        })
        .nullish(),
    }),
  ),
);

/**
 * One config profile reduced to what may be stored: the allowlisted inbound
 * projection plus the three digests. The raw config (private keys, short ids)
 * exists only inside this function's scope. Pure apart from WebCrypto;
 * exported for the redaction test.
 */
export async function observeConfigProfile(
  profile: {
    uuid: string;
    name: string;
    config: unknown;
    inbounds?: { uuid: string; tag: string }[] | null;
  },
  digestKey: string,
): Promise<ObservedProfile> {
  const uuidByTag = new Map((profile.inbounds ?? []).map((i) => [i.tag, i.uuid]));
  const config = obj(profile.config);
  const rawInbounds = Array.isArray(config?.inbounds) ? config.inbounds : [];
  const inbounds: ObservedTransport[] = [];
  for (const raw of rawInbounds) {
    const tag = str(obj(raw)?.tag);
    // A cover-site router (lib/backend/sniRouter.ts) is FCP's plumbing, never
    // a transport: it shows in its transport's `scopeToken` instead.
    if (!tag || tag.startsWith(ROUTER_INBOUND_PREFIX)) continue;
    const projected = projectXrayTransport(raw, {
      configProfileUuid: profile.uuid,
      configProfileInboundUuid: uuidByTag.get(tag) ?? '',
      active: false,
    });
    if (!projected) continue;
    const { active: _active, ...inbound } = projected;
    const out: ObservedTransport = inbound;
    if (inbound.security === 'reality') {
      const rs = obj(obj(obj(raw)?.streamSettings)?.realitySettings);
      out.realityAuth = await realityAuthDigest(rs, digestKey);
      out.realityClients = realityClientBoundsOf(rs);
      out.scopeToken = await changeToken(inboundScope(profile.config, tag), digestKey);
    }
    // Hysteria 2 (Xray's `hysteria` inbound): its certificate's pins, read back
    // from the profile, are what members verify the node by.
    if (inbound.protocol === 'hysteria' || inbound.network === 'hysteria')
      out.hysteriaAuth = await hysteriaAuthDigest(obj(raw)?.streamSettings, digestKey);
    // VLESS Encryption inside the stream: only whether and how, and a keyed
    // digest. The server string itself stays in this scope.
    if (inbound.protocol === 'vless') {
      const enc = await vlessEncryptionAuthDigest(obj(raw)?.settings, digestKey);
      if (enc) out.vlessEncryption = enc;
    }
    inbounds.push(out);
  }
  return {
    profileUuid: profile.uuid,
    name: profile.name,
    shapeHash: await shapeHash(profile.config),
    changeToken: await changeToken(profile.config, digestKey),
    inbounds,
  };
}

/**
 * Read everything server management shows: nodes, config profiles, Hosts and
 * internal mode groups. READ-ONLY. Each profile is fetched by uuid (the list row is
 * never trusted to be complete) and reduced by `observeConfigProfile` before
 * anything leaves this function. `digestKey` keys the digests; it is the
 * caller's to supply so this module stays free of environment access.
 */
export async function remnawaveObservePanel(
  cfg: RemnawaveConfig,
  digestKey: string,
): Promise<PanelObservation> {
  const [nodeRows, hostRows, squadRows, listed] = await Promise.all([
    call(cfg, { method: 'GET', path: '/api/nodes', schema: ObservedNodesResponse() }),
    call(cfg, { method: 'GET', path: '/api/hosts', schema: ObservedHostsResponse() }),
    call(cfg, { method: 'GET', path: '/api/internal-squads', schema: ObservedSquadsResponse() }),
    call(cfg, {
      method: 'GET',
      path: '/api/config-profiles',
      schema: ConfigProfilesList(),
      sensitive: true,
    }),
  ]);
  const profiles: ObservedProfile[] = [];
  for (const p of Array.isArray(listed) ? listed : listed.configProfiles) {
    const full = await call(cfg, {
      method: 'GET',
      path: `/api/config-profiles/${encodeURIComponent(p.uuid)}`,
      schema: ConfigProfileWithInbounds(),
      sensitive: true,
    });
    profiles.push(await observeConfigProfile(full, digestKey));
  }
  return {
    nodes: nodeRows.map((n) => ({
      nodeUuid: n.uuid,
      name: n.name ?? n.uuid,
      address: n.address ?? null,
      port: n.port ?? null,
      countryCode: n.countryCode ?? null,
      online: n.isConnected === true && n.isDisabled !== true,
      isDisabled: n.isDisabled === true,
      usersOnline: n.usersOnline ?? 0,
      configProfileUuid:
        n.configProfile?.activeConfigProfileUuid ?? n.configProfile?.configProfileUuid ?? null,
      activeInboundUuids: (n.configProfile?.activeInbounds ?? []).map((i) => i.uuid),
      tags: n.tags ?? [],
      xrayVersion: nodeXrayVersion(n),
    })),
    profiles,
    hosts: mapObservedHosts(hostRows),
    squads: mapObservedSquads(squadRows),
  };
}

function mapObservedHosts(
  rows: z.infer<ReturnType<typeof ObservedHostsResponse>>,
): ObservedAddress[] {
  return (Array.isArray(rows) ? rows : rows.hosts).map((h) => ({
    hostUuid: h.uuid,
    remark: h.remark,
    address: h.address,
    port: h.port,
    sni: h.sni || null,
    host: h.host || null,
    path: h.path || null,
    alpn: h.alpn || null,
    fingerprint: h.fingerprint || null,
    securityLayer: h.securityLayer || null,
    isDisabled: h.isDisabled === true,
    isHidden: h.isHidden === true,
    tag: h.tag || null,
    viewPosition: h.viewPosition ?? null,
    configProfileUuid: h.inbound?.configProfileUuid ?? null,
    configProfileInboundUuid: h.inbound?.configProfileInboundUuid ?? null,
    nodeUuids: h.nodes ?? [],
    pinnedPeerCertSha256: h.pinnedPeerCertSha256 || null,
    mapperJson: hostMapperJson(h.mapper),
  }));
}

/** The backend's mode groups (internal squads) with the transports each holds. Read-only. */
export async function remnawaveListModeGroups(cfg: RemnawaveConfig): Promise<ObservedModeGroup[]> {
  return mapObservedSquads(
    await call(cfg, {
      method: 'GET',
      path: '/api/internal-squads',
      schema: ObservedSquadsResponse(),
    }),
  );
}

function mapObservedSquads(
  rows: z.infer<ReturnType<typeof ObservedSquadsResponse>>,
): ObservedModeGroup[] {
  return rows.internalSquads.map((sq) => ({
    squadUuid: sq.uuid,
    name: sq.name,
    inboundUuids: (sq.inbounds ?? []).map((i) => i.uuid),
    membersCount: sq.info?.membersCount ?? null,
  }));
}

// --- Backend writes (server management) ------------------------------------------
//
// ONE outbound call each, no retry: a write whose answer is lost must be settled
// by the operations ledger LOOKING at the backend, never by sending it again (an
// identical Host create is a second Host, measured). Shapes are the ones the
// management contract probe pins against a live backend.

/** `null` clears a text field (the backend takes ''), absent leaves it. */
function hostBody(f: BackendAddressFields): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  const text = (k: 'sni' | 'host' | 'path' | 'tag') => {
    if (f[k] !== undefined) body[k] = f[k] ?? '';
  };
  if (f.remark !== undefined) body.remark = f.remark;
  if (f.address !== undefined) body.address = f.address;
  if (f.port !== undefined) body.port = f.port;
  text('sni');
  text('host');
  text('path');
  text('tag');
  // Enumerations: null is the backend's own "unset".
  if (f.alpn !== undefined) body.alpn = f.alpn;
  if (f.fingerprint !== undefined) body.fingerprint = f.fingerprint;
  if (f.securityLayer !== undefined) body.securityLayer = f.securityLayer ?? 'DEFAULT';
  if (f.isDisabled !== undefined) body.isDisabled = f.isDisabled;
  if (f.isHidden !== undefined) body.isHidden = f.isHidden;
  if (f.inbound !== undefined) body.inbound = f.inbound;
  if (f.nodeUuids !== undefined) body.nodes = f.nodeUuids;
  if (f.pinnedPeerCertSha256 !== undefined) body.pinnedPeerCertSha256 = f.pinnedPeerCertSha256;
  // An empty mapper clears it (the backend has no null for the field).
  if (f.mapper !== undefined) body.mapper = f.mapper ?? {};
  return body;
}

const CreatedUuid = lazy(() => z.object({ uuid: z.string() }));

export async function remnawaveManageCreateHost(
  cfg: RemnawaveConfig,
  spec: PanelHostCreate,
): Promise<{ hostUuid: string }> {
  const made = await call(cfg, {
    method: 'POST',
    path: '/api/hosts',
    body: hostBody(spec),
    schema: CreatedUuid(),
  });
  return { hostUuid: made.uuid };
}

export async function remnawaveManageUpdateHost(
  cfg: RemnawaveConfig,
  hostUuid: string,
  fields: BackendAddressFields,
): Promise<void> {
  await call(cfg, {
    method: 'PATCH',
    path: '/api/hosts',
    body: { uuid: hostUuid, ...hostBody(fields) },
    schema: z.unknown(),
  });
}

export async function remnawaveReorderHosts(
  cfg: RemnawaveConfig,
  order: { hostUuid: string; viewPosition: number }[],
): Promise<void> {
  await call(cfg, {
    method: 'POST',
    path: '/api/hosts/actions/reorder',
    body: { hosts: order.map((o) => ({ uuid: o.hostUuid, viewPosition: o.viewPosition })) },
    schema: z.unknown(),
  });
}

export async function remnawaveCreateSquad(
  cfg: RemnawaveConfig,
  spec: { name: string; inboundUuids: string[] },
): Promise<{ squadUuid: string }> {
  const made = await call(cfg, {
    method: 'POST',
    path: '/api/internal-squads',
    body: { name: spec.name, inbounds: spec.inboundUuids },
    schema: CreatedUuid(),
  });
  return { squadUuid: made.uuid };
}

export async function remnawaveUpdateSquad(
  cfg: RemnawaveConfig,
  squadUuid: string,
  fields: { name?: string; inboundUuids?: string[] },
): Promise<void> {
  const body: Record<string, unknown> = { uuid: squadUuid };
  if (fields.name !== undefined) body.name = fields.name;
  if (fields.inboundUuids !== undefined) body.inbounds = fields.inboundUuids;
  await call(cfg, { method: 'PATCH', path: '/api/internal-squads', body, schema: z.unknown() });
}

export async function remnawaveDeleteSquad(cfg: RemnawaveConfig, squadUuid: string): Promise<void> {
  await call(cfg, {
    method: 'DELETE',
    path: `/api/internal-squads/${encodeURIComponent(squadUuid)}`,
    schema: z.unknown(),
  });
}

export async function remnawaveReadHosts(cfg: RemnawaveConfig): Promise<ObservedAddress[]> {
  return mapObservedHosts(
    await call(cfg, { method: 'GET', path: '/api/hosts', schema: ObservedHostsResponse() }),
  );
}

export async function remnawaveReadSquads(cfg: RemnawaveConfig): Promise<ObservedModeGroup[]> {
  return mapObservedSquads(
    await call(cfg, {
      method: 'GET',
      path: '/api/internal-squads',
      schema: ObservedSquadsResponse(),
    }),
  );
}

const NodeStatusResponse = lazy(() =>
  z.array(
    z.object({
      uuid: z.string(),
      name: z.string().nullish(),
      address: z.string().nullish(),
      port: z.number().nullish(),
      countryCode: z.string().nullish(),
      isDisabled: z.boolean().nullish(),
      lastStatusChange: z.string().nullish(),
      configProfile: z
        .object({
          activeConfigProfileUuid: z.string().nullish(),
          configProfileUuid: z.string().nullish(),
          activeInbounds: z.array(ConfigProfileInboundRef()).nullish(),
        })
        .nullish(),
    }),
  ),
);

export async function remnawaveReadNodeStatus(cfg: RemnawaveConfig): Promise<PanelNodeStatus[]> {
  const rows = await call(cfg, { method: 'GET', path: '/api/nodes', schema: NodeStatusResponse() });
  return rows.map((n) => ({
    nodeUuid: n.uuid,
    name: n.name ?? n.uuid,
    address: n.address ?? null,
    port: n.port ?? null,
    countryCode: n.countryCode ?? null,
    lastStatusChange: n.lastStatusChange ?? null,
    isDisabled: n.isDisabled === true,
    configProfileUuid:
      n.configProfile?.activeConfigProfileUuid ?? n.configProfile?.configProfileUuid ?? null,
    activeInboundUuids: (n.configProfile?.activeInbounds ?? []).map((i) => i.uuid),
  }));
}

// --- node writes ---------------------------------------------------------------------------------
//
// FCP creates and changes the PANEL ROW of a node. It never asks the backend for
// the node's own secret (`/api/keygen`): installing a node and giving it that
// secret is the node role's job, done against the backend directly.

function nodeBody(f: BackendNodeFields): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (f.name !== undefined) body.name = f.name;
  if (f.address !== undefined) body.address = f.address;
  if (f.port !== undefined) body.port = f.port;
  if (f.countryCode !== undefined) body.countryCode = f.countryCode;
  if (f.profile !== undefined)
    body.configProfile = {
      activeConfigProfileUuid: f.profile.configProfileUuid,
      activeInbounds: f.profile.activeInboundUuids,
    };
  return body;
}

export async function remnawaveCreateNode(
  cfg: RemnawaveConfig,
  spec: PanelNodeCreate,
): Promise<{ nodeUuid: string }> {
  const made = await call(cfg, {
    method: 'POST',
    path: '/api/nodes',
    body: nodeBody({
      name: spec.name,
      address: spec.address,
      port: spec.port,
      countryCode: spec.countryCode,
      profile: {
        configProfileUuid: spec.configProfileUuid,
        activeInboundUuids: spec.activeInboundUuids,
      },
    }),
    schema: CreatedUuid(),
  });
  return { nodeUuid: made.uuid };
}

export async function remnawaveUpdateNode(
  cfg: RemnawaveConfig,
  nodeUuid: string,
  fields: BackendNodeFields,
): Promise<void> {
  await call(cfg, {
    method: 'PATCH',
    path: '/api/nodes',
    body: { uuid: nodeUuid, ...nodeBody(fields) },
    schema: z.unknown(),
  });
}

export async function remnawaveSetNodeEnabled(
  cfg: RemnawaveConfig,
  nodeUuid: string,
  enabled: boolean,
): Promise<void> {
  await call(cfg, {
    method: 'POST',
    path: `/api/nodes/${encodeURIComponent(nodeUuid)}/actions/${enabled ? 'enable' : 'disable'}`,
    schema: z.unknown(),
  });
}

export async function remnawaveRestartNode(cfg: RemnawaveConfig, nodeUuid: string): Promise<void> {
  await call(cfg, {
    method: 'POST',
    path: `/api/nodes/${encodeURIComponent(nodeUuid)}/actions/restart`,
    // A node skips the restart when its config hashes are unchanged; an
    // operator who pressed Restart means it.
    body: { forceRestart: true },
    schema: z.unknown(),
  });
}

export async function remnawaveDeleteNode(cfg: RemnawaveConfig, nodeUuid: string): Promise<void> {
  await call(cfg, {
    method: 'DELETE',
    path: `/api/nodes/${encodeURIComponent(nodeUuid)}`,
    schema: z.unknown(),
  });
}

// --- Guarded config-profile edit (server management) ---------------------------------------
//
// The backend replaces a profile's config WHOLESALE and offers no conditional
// update (measured: stale preconditions are ignored). So: read the full config,
// refuse unless it is still the one the operator previewed, apply a CLOSED set
// of typed edits (lib/backend/patchOps.ts), send once. The config, key material
// included, exists only inside these functions; what leaves them is digests and
// the non-secret before/after.

async function readFullProfile(cfg: RemnawaveConfig, profileUuid: string) {
  return call(cfg, {
    method: 'GET',
    path: `/api/config-profiles/${encodeURIComponent(profileUuid)}`,
    schema: ConfigProfileWithInbounds(),
    sensitive: true,
  });
}

export async function remnawavePreviewProfilePatch(
  cfg: RemnawaveConfig,
  profileUuid: string,
  ops: readonly PatchOp[],
  digestKey: string,
): Promise<ProfilePatchPreview> {
  const full = await readFullProfile(cfg, profileUuid);
  const out = applyPatchOps(full.config, ops);
  const baseToken = await changeToken(full.config, digestKey);
  return {
    profileName: full.name,
    baseToken,
    // A new REALITY transport's key is made in the attempt: no token predicts it.
    expectedToken: out.needsMaterial
      ? null
      : out.changed
        ? await changeToken(out.config, digestKey)
        : baseToken,
    changed: out.changed,
    changes: out.changes,
    touchedTags: out.touchedTags,
    inboundUuids: Object.fromEntries((full.inbounds ?? []).map((i) => [i.tag, i.uuid])),
    ...(out.needsMaterial
      ? {}
      : {
          expectedScopes: Object.fromEntries(
            await Promise.all(
              out.touchedTags.map(
                async (t) =>
                  [t, await changeToken(inboundScope(out.config, t), digestKey)] as const,
              ),
            ),
          ),
        }),
  };
}

export async function remnawaveApplyProfilePatch(
  cfg: RemnawaveConfig,
  profileUuid: string,
  ops: readonly PatchOp[],
  baseToken: string,
  digestKey: string,
  opts: ProfilePatchSendOptions = {},
): Promise<
  { sent: true } | { sent: false; reason: 'profile_changed' | 'nothing_to_change' | 'not_admitted' }
> {
  // Read again, as late as possible: the window in which another writer can
  // slip in is this function, and nothing the backend offers can close it.
  const full = await readFullProfile(cfg, profileUuid);
  if ((await changeToken(full.config, digestKey)) !== baseToken)
    return { sent: false, reason: 'profile_changed' };
  const out = applyPatchOps(full.config, ops, opts.material);
  if (!out.changed) return { sent: false, reason: 'nothing_to_change' };
  // A placeholder key never leaves: the material is the attempt's to make.
  if (out.needsMaterial) return { sent: false, reason: 'not_admitted' };
  if (opts.beforeSend && !(await opts.beforeSend(await changeToken(out.config, digestKey))))
    return { sent: false, reason: 'not_admitted' };
  await call(cfg, {
    method: 'PATCH',
    path: '/api/config-profiles',
    body: { uuid: profileUuid, config: out.config },
    schema: z.unknown(),
    sensitive: true,
    // A profile with hundreds of names and several nodes answers in tens of
    // milliseconds (measured), but the write must not be cut short by the
    // default read timeout: an abort while the backend commits is an `uncertain`
    // outcome that fences the profile, its nodes and its origins until settled.
    timeoutMs: Math.max(cfg.timeoutMs ?? 8000, PROFILE_WRITE_TIMEOUT_MS),
  });
  return { sent: true };
}

/** How long a profile PATCH may take before it is given up on (never below the instance's own). */
const PROFILE_WRITE_TIMEOUT_MS = 30_000;

/**
 * What turning logging off on one profile WOULD do, from a fresh read: the
 * token of the config as it is and the token it would have afterwards (the
 * same field-by-field merge as `hardenXrayLoggingConfig`). Writes nothing.
 * The logging-privacy cron conditions its ledger op on these tokens.
 */
export async function remnawavePreviewLoggingPatch(
  cfg: RemnawaveConfig,
  profileUuid: string,
  digestKey: string,
  egress?: EgressRequest,
  resolver?: ResolverRequest,
): Promise<LoggingPatchPreview> {
  const full = await readFullProfile(cfg, profileUuid);
  const merged = profilePosture(full.config, egress, resolver);
  const baseToken = await changeToken(full.config, digestKey);
  return {
    profileName: full.name,
    baseToken,
    expectedToken: merged.changed ? await changeToken(merged.config, digestKey) : baseToken,
    changed: merged.changed,
    loggingChanged: merged.loggingChanged,
    egressChanged: merged.egressChanged,
    ...(merged.egressRefused ? { egressRefused: merged.egressRefused } : {}),
    ...(merged.egressNoTransports ? { egressNoTransports: true } : {}),
    egressUnsniffed: merged.egressUnsniffed,
    egressCarried: carriesEgress(merged.config),
    resolverChanged: merged.resolverChanged,
    ...(merged.resolverRefused ? { resolverRefused: merged.resolverRefused } : {}),
    resolverCarried: carriesResolver(merged.config),
    inboundUuids: Object.fromEntries((full.inbounds ?? []).map((i) => [i.tag, i.uuid])),
  };
}

/**
 * Turn logging off on one profile, guarded like a typed edit: re-read as late as
 * possible, refuse unless the config still has `baseToken` (someone else changed
 * it: nothing is sent), merge ONLY the logging keys, let `beforeSend` record the
 * token the profile will have, then send ONCE.
 */
export async function remnawaveApplyLoggingPatch(
  cfg: RemnawaveConfig,
  profileUuid: string,
  baseToken: string,
  digestKey: string,
  opts: Pick<ProfilePatchSendOptions, 'beforeSend'> & {
    egress?: EgressRequest;
    resolver?: ResolverRequest;
  } = {},
): Promise<
  { sent: true } | { sent: false; reason: 'profile_changed' | 'nothing_to_change' | 'not_admitted' }
> {
  const full = await readFullProfile(cfg, profileUuid);
  if ((await changeToken(full.config, digestKey)) !== baseToken)
    return { sent: false, reason: 'profile_changed' };
  const merged = profilePosture(full.config, opts.egress, opts.resolver);
  // A block the profile cannot carry is never half-written.
  if (merged.egressRefused || merged.resolverRefused)
    return { sent: false, reason: 'not_admitted' };
  if (!merged.changed) return { sent: false, reason: 'nothing_to_change' };
  if (opts.beforeSend && !(await opts.beforeSend(await changeToken(merged.config, digestKey))))
    return { sent: false, reason: 'not_admitted' };
  await call(cfg, {
    method: 'PATCH',
    path: '/api/config-profiles',
    body: { uuid: profileUuid, config: merged.config },
    schema: z.unknown(),
    sensitive: true,
    timeoutMs: Math.max(cfg.timeoutMs ?? 8000, PROFILE_WRITE_TIMEOUT_MS),
  });
  return { sent: true };
}

// --- Backend setup (bootstrap contract v2) -------------------------------------------------------
//
// What "Set up this backend" and the node role's bootstrap need beyond the
// management writes: creating the profile, the node secret, the subscription
// templates, and the live parameters of one REALITY inbound for an isolated
// test link. Every call is `sensitive`: key material or a credential travels
// on at least one leg, and none of it may reach an error message.

export async function remnawaveCreateProfile(
  cfg: RemnawaveConfig,
  spec: { name: string; config: unknown },
): Promise<{ profileUuid: string }> {
  const made = await call(cfg, {
    method: 'POST',
    path: '/api/config-profiles',
    body: { name: spec.name, config: spec.config },
    schema: CreatedUuid(),
    sensitive: true,
    timeoutMs: Math.max(cfg.timeoutMs ?? 8000, PROFILE_WRITE_TIMEOUT_MS),
  });
  return { profileUuid: made.uuid };
}

/** `GET /api/keygen` answers `{ pubKey }`: the field name is legacy, the value is the node `SECRET_KEY`. */
const KeygenResponse = lazy(() => z.object({ pubKey: z.string().min(1) }));

export async function remnawaveNodeSecret(cfg: RemnawaveConfig): Promise<string> {
  const out = await call(cfg, {
    method: 'GET',
    path: '/api/keygen',
    schema: KeygenResponse(),
    sensitive: true,
  });
  return out.pubKey;
}

const SubscriptionTemplateRef = lazy(() =>
  z.object({ uuid: z.string(), templateType: z.string() }),
);
const SubscriptionTemplatesList = lazy(() =>
  z.union([
    z.array(SubscriptionTemplateRef()),
    z.object({ templates: z.array(SubscriptionTemplateRef()) }),
  ]),
);
const SubscriptionTemplateFull = SubscriptionTemplateRef().extend({
  templateJson: z.unknown().nullish(),
  encodedTemplateYaml: z.string().nullish(),
});

export async function remnawaveListSubscriptionTemplates(
  cfg: RemnawaveConfig,
): Promise<PanelSubscriptionTemplateRef[]> {
  const rows = await call(cfg, {
    method: 'GET',
    path: '/api/subscription-templates',
    schema: SubscriptionTemplatesList(),
    sensitive: true,
  });
  return (Array.isArray(rows) ? rows : rows.templates).map((r) => ({
    uuid: r.uuid,
    templateType: r.templateType,
  }));
}

export async function remnawaveReadSubscriptionTemplate(
  cfg: RemnawaveConfig,
  uuid: string,
): Promise<PanelSubscriptionTemplate> {
  const row = await call(cfg, {
    method: 'GET',
    path: `/api/subscription-templates/${encodeURIComponent(uuid)}`,
    schema: SubscriptionTemplateFull,
    sensitive: true,
  });
  return {
    uuid: row.uuid,
    templateType: row.templateType,
    templateJson: row.templateJson ?? null,
    encodedTemplateYaml: row.encodedTemplateYaml ?? null,
  };
}

export async function remnawaveUpdateSubscriptionTemplate(
  cfg: RemnawaveConfig,
  uuid: string,
  body: { templateJson?: unknown; encodedTemplateYaml?: string },
): Promise<void> {
  await call(cfg, {
    method: 'PATCH',
    path: '/api/subscription-templates',
    body: { uuid, ...body },
    schema: z.unknown(),
    sensitive: true,
  });
}

/**
 * The live parameters an isolated REALITY test link is built from. The raw
 * inbound (private key included) exists only inside this function; what
 * leaves is the derived public key, ONE short id, names, target, digests and
 * the public `encryption` its entries carry.
 */
export async function remnawaveReadInboundForTest(
  cfg: RemnawaveConfig,
  profileUuid: string,
  tag: string,
  digestKey: string,
): Promise<PanelInboundTestParams | null> {
  const full = await readFullProfile(cfg, profileUuid);
  const config = obj(full.config);
  const raw = (Array.isArray(config?.inbounds) ? config.inbounds : []).find(
    (i) => str(obj(i)?.tag) === tag,
  );
  const inboundUuid = (full.inbounds ?? []).find((i) => i.tag === tag)?.uuid;
  if (!raw || !inboundUuid) return null;
  const projected = projectXrayTransport(raw, {
    configProfileUuid: full.uuid,
    configProfileInboundUuid: inboundUuid,
    active: true,
  });
  if (!projected || projected.security !== 'reality') return null;
  const rs = obj(obj(obj(raw)?.streamSettings)?.realitySettings) ?? {};
  const auth = await realityAuthDigest(rs, digestKey);
  if (!auth.publicKey) return null;
  const shortIds = (Array.isArray(rs.shortIds) ? rs.shortIds : []).filter(
    (s): s is string => typeof s === 'string',
  );
  // What a member entry says for `encryption`: the client string of an
  // encrypted transport (derived here; the server string stays in this scope).
  const decryption = obj(obj(raw)?.settings)?.decryption;
  const encryption = isVlessEncrypted(decryption) ? clientEncryption(decryption) : 'none';
  if (!encryption) return null;
  return {
    tag,
    inboundUuid,
    port: projected.port,
    publicKey: auth.publicKey,
    shortId: shortIds[0] ?? '',
    serverNames: projected.reality?.serverNames ?? [],
    target: projected.reality?.target ?? null,
    authDigest: auth.digest,
    changeToken: await changeToken(full.config, digestKey),
    clientBounds: realityClientBoundsOf(rs),
    encryption,
  };
}

export async function remnawaveUserCredential(
  cfg: RemnawaveConfig,
  backendUserId: string,
): Promise<{ protocolUuid: string | null }> {
  const user = await call(cfg, {
    method: 'GET',
    path: `/api/users/${backendUserId}`,
    schema: RemnawaveUser(),
    sensitive: true,
  });
  return { protocolUuid: user.vlessUuid ?? null };
}

export async function remnawaveReadProfile(
  cfg: RemnawaveConfig,
  profileUuid: string,
  digestKey: string,
): Promise<ObservedProfile> {
  return observeConfigProfile(await readFullProfile(cfg, profileUuid), digestKey);
}
