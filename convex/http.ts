/**
 * Public HTTP surface (P7): the httpRouter that replaces the Hono app +
 * @hono/zod-openapi routes. Served on the Convex HTTP-actions port (:3211; in
 * dev the SPA's vite proxy forwards /api → here, so it's same-origin and needs
 * no CORS). Each handler is a bare httpAction; auth + the {error:{code,message}}
 * envelope + client-IP trust come from lib/http, cookie signing from lib/cookies.
 *
 * Member identity = the fs_session cookie OR an fsv1_ user token; admin identity
 * = the fs_admin_session cookie OR an fsv1_ admin-scoped token. No OIDC.
 */
import { sanitizeClientGuidance } from '../src/shared/clientRecommendation';
import { httpRouter } from 'convex/server';
import { readBoundedBody } from './lib/readBoundedBody';
import { MAX_IPN_BYTES } from './lib/processors/nowpayments';
import { httpAction } from './_generated/server';
import type { ActionCtx } from './_generated/server';
import { api, internal } from './_generated/api';
import { registerEdgeRoutes } from './httpEdges';
import { appNoticeContent } from './appNotices';
import { noteSubscriptionApp } from './appsSeen';
import { countedConfigFetch, type ConfigFetchTrack } from './lib/configFetchHealth';
import { bodyIsCacheable, cacheIsServable } from './lib/edges/sni/country';
import { checkInfraUrl } from './lib/urlSafety';
import { applyProfileSettings, type ProfileSettings } from './lib/profileSettings';
import { storedCountry, suggestionCountry, type CountryFields } from './lib/memberCountry';
import { needsStoredCountry, nothingDue, planDelivery } from './lib/deliveryStamp';
import { startAccountView } from './account';
import { isOwnExit } from './lib/ownExits';
import { relayReportMarkKey } from './lib/relayReportMark';
import { registerServerRoutes } from './httpServers';
import { timingSafeEqual } from './lib/crypto';
import { sanitizeConnectionChoice, sanitizeConnectionEntry } from './edgeAttribution';
import {
  deliverBody,
  finishMemberBody,
  guardBody,
  locateMember,
  locateMemberWith,
  type DeliverySubscription,
  type RenderSnapshot,
} from './lib/subscriptionDelivery';
import { SUBSCRIPTION_PASSTHROUGH_HEADERS } from './lib/backends/types';
import {
  ifNoneMatchHits,
  publicCacheControl,
  SUBSCRIPTION_MAX_AGE_SECONDS,
  subscriptionEtag,
  subscriptionNow,
  withinValidity,
} from './lib/subscriptionEtag';
import type { Id } from './_generated/dataModel';
import { ConvexError } from 'convex/values';
import { SETTINGS_DEFAULTS } from './appSettings';
import { buildSetCookie, parseCookies, verifySignedValue } from './lib/cookies';
import { verifyCaptcha } from './lib/captcha';
import { sendUmamiEvent } from './lib/umami';
import { sanitizeGeoMode, sanitizeUmamiUrl } from './lib/analyticsConfig';
import {
  checkSiteImage,
  decodeBase64,
  MAX_SITE_IMAGE_BYTES,
  siteImageVersion,
} from './lib/siteImage';
import { detectedFromHeaders, sanitizeSubmitted } from './lib/issueTelemetry';
import { DonationPlatformId, DonationSettingsPatch } from '../src/shared/contracts/configDonations';
import { isReportIssueReason } from '../src/shared/contracts/issueReasons';
import { isReturnCounted, isReturnQuestionLocale } from '../src/shared/contracts/returnQuestion';
import { parseAccountDeleteRequest } from '../src/shared/contracts/accountDelete';
import { ADMIN_TOKEN_MAX_DAYS, tokenNeedsExpiry } from '../src/shared/contracts/scopes';
import { sha256Hex } from './lib/crypto';
import { requestWasSealed, sealed, sealedRequiredResponse } from './lib/hpke';
import { readLiveEpoch } from './lib/hpkeServer';
import {
  asPopUnboundReason,
  POP_ALG_FIELD,
  POP_PUBKEY_FIELD,
  POP_UNBOUND_FIELD,
} from '../src/shared/crypto/pop';
import { isBackendId, type BackendId } from './lib/backendIds';
import { throttleFailOpen } from './lib/throttleFailOpen';
import { subTokenOf } from './lib/subTokenRequest';
import { exchangeNodeEnrollCode, serveNodeInstaller } from './httpNodeEnroll';
import { isSwitchServerReason } from '../src/shared/contracts/switchServerReasons';
import {
  ADMIN_COOKIE,
  MEMBER_COOKIE,
  adminSessionProbe,
  errorJson,
  guard,
  hasScope,
  ipHashSubject,
  json,
  newRequestId,
  readJson,
  resolveAdmin,
  resolveAdminCookie,
  resolveClientIp,
  resolveClientIpDetailed,
  resolveCountry,
  resolveMember,
  secureCookies,
} from './lib/http';

const http = httpRouter();

/**
 * A member session was just created WITHOUT a PoP key: tally why (the client's
 * reported reason, else `unreported`) for the admin dashboard's POP_REQUIRED
 * readiness (convex/sessionPosture.ts). Aggregate only; best-effort, never
 * fails the sign-in it describes.
 */
async function noteUnboundSession(ctx: ActionCtx, body: Record<string, unknown>): Promise<void> {
  if (typeof body[POP_PUBKEY_FIELD] === 'string') return;
  try {
    await ctx.runMutation(internal.sessionPosture.recordUnboundLogin, {
      reason: asPopUnboundReason(body[POP_UNBOUND_FIELD]) ?? 'unreported',
    });
  } catch (err) {
    console.error(
      `[pop] unbound tally failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function statusFromCode(code: string): number {
  switch (code) {
    case 'auth.forbidden':
      return 403;
    case 'auth.unauthenticated':
      return 401;
    case 'rate_limit.exceeded':
      return 429;
    case 'not_found':
      return 404;
    case 'conflict':
      return 409;
    default:
      return 400;
  }
}

/** Map a ConvexError({code,message}) thrown by an internalAction to an envelope. */
function convexError(err: unknown): Response {
  if (err instanceof ConvexError) {
    const data = err.data as { code?: string; message?: string };
    const code = data.code ?? 'error';
    return errorJson(code, data.message ?? 'Request failed', statusFromCode(code));
  }
  throw err;
}

/**
 * convexError for the PUBLIC unauthenticated auth routes (passkey ceremonies,
 * bootstrap, invite registration): only whitelisted, curated codes echo their
 * message — any other error (a future internal action throwing a detailed
 * message, or a non-ConvexError) becomes a generic 400 + a server-side log,
 * never a pre-auth leak of internals.
 */
const PUBLIC_AUTH_CODES = new Set(['auth.forbidden', 'rate_limit.exceeded', 'validation']);
function publicAuthError(err: unknown): Response {
  if (err instanceof ConvexError) {
    const data = err.data as { code?: string; message?: string };
    if (typeof data.code === 'string' && PUBLIC_AUTH_CODES.has(data.code)) {
      return errorJson(data.code, data.message ?? 'Request failed', statusFromCode(data.code));
    }
  }
  console.error(`[auth] public-route error: ${err instanceof Error ? err.message : String(err)}`);
  return errorJson('auth.error', 'The request could not be completed.', 400);
}

/**
 * Map a subscription-issuance failure (account.regenerate / switch-backend) to a
 * clean envelope. A missing/empty proxy backend ("No active <backend> instances")
 * becomes a 503 the user can act on; anything else is logged server-side (the
 * backend error types already scrub URLs/secrets) and returned as a generic 502,
 * never a bare 500. Pairs with src/client/lib/api.ts's non-envelope fallback.
 */
function issuanceErrorResponse(err: unknown, requestId: string): Response {
  // A missing/empty proxy backend surfaces as a typed
  // ConvexError({code:'backend.unavailable'}) from backends.issueUser → a 503 the
  // user can act on. Match on the CODE (the message regex is only a legacy fallback
  // for any pre-typed error). (Review P3.)
  const code =
    err instanceof ConvexError && typeof (err.data as { code?: unknown })?.code === 'string'
      ? (err.data as { code: string }).code
      : null;
  const msg = err instanceof Error ? err.message : String(err);
  if (code === 'backend.unavailable' || /No active .* instances/i.test(msg)) {
    return errorJson(
      'backend.unavailable',
      'No proxy server is available right now. Please try again later or contact support.',
      503,
    );
  }
  // Multi-backend deploy whose pool mode groups aren't attributable to a backend yet:
  // issuing would mint a (mode group, wrong-backend) dead key, so issuance refuses
  // loudly (retryable — the stats cron attributes within minutes).
  if (code === 'backend.placement_unresolved') {
    return errorJson(
      'backend.placement_unresolved',
      'Node placement is still resolving. Please try again in a few minutes.',
      503,
    );
  }
  // The member's stored connection mode lost its placement pool (admin unbound
  // it) — an actionable 400, not an issuance failure: pick another mode first.
  if (code === 'mode.unavailable') {
    const message =
      err instanceof ConvexError && typeof (err.data as { message?: unknown })?.message === 'string'
        ? (err.data as { message: string }).message
        : 'Your current connection mode is no longer available.';
    return errorJson('mode.unavailable', message, 400);
  }
  console.error(`[subscription] issuance failed (req ${requestId}): ${msg}`);
  return errorJson(
    'issuance.failed',
    'Could not create a subscription right now. Please try again later.',
    502,
  );
}

const ISSUANCE_SHARED_POLICIES = ['account.reissue', 'account.reissue.day'] as const;

/**
 * Hand back the units `withIssuanceSaga` charged, for a request that was
 * refused without moving the key: a refusal mints nothing and shows no new
 * node, so it must not spend the member's allowance for the changes that do.
 */
async function releaseIssuanceUnits(
  ctx: ActionCtx,
  userId: Id<'users'>,
  policyKey: string,
): Promise<void> {
  for (const key of [policyKey, ...ISSUANCE_SHARED_POLICIES]) {
    await ctx.runMutation(internal.rateLimits.release, { policyKey: key, subject: userId });
  }
}

/**
 * The shared member issuance-saga scaffold (regenerate / switch-backend /
 * switch-profile): rate-limit → acquire the per-user issuance lock → run → map
 * issuance errors → ALWAYS release the lock (owner-nonce checked, Review #7).
 * Centralizes three near-identical copies and removes the risk of a route
 * forgetting the `finally` release (a lock leak). The caller's `run` performs the
 * action call and shapes the success Response. (Review P3.)
 *
 * THREE rate limits apply: the per-route policy (caller's policyKey), a shared
 * cross-route bucket ('account.reissue') AND its daily twin
 * ('account.reissue.day'). The per-route buckets alone let a member triple
 * their issuance rate by rotating across the routes; every re-issue mints a
 * fresh traffic counter, so issuance rate IS quota rate. (Review D-M3.) The
 * daily one bounds how fast an account can walk across nodes and see each
 * one's addresses (docs/edges.md "Address enumeration").
 */
async function withIssuanceSaga(
  ctx: ActionCtx,
  userId: Id<'users'>,
  policyKey: string,
  run: (requestId: string) => Promise<Response>,
): Promise<Response> {
  for (const shared of ISSUANCE_SHARED_POLICIES) {
    const sharedRl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: shared,
      subject: userId,
    });
    if (!sharedRl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many changes. Please wait and try again.', 429, {
        retryAfterMs: sharedRl.retryAfterMs,
      });
    }
  }
  const rl = await ctx.runMutation(internal.rateLimits.enforce, { policyKey, subject: userId });
  if (!rl.allowed) {
    return errorJson('rate_limit.exceeded', 'Too many changes. Please wait and try again.', 429, {
      retryAfterMs: rl.retryAfterMs,
    });
  }
  const lock = await ctx.runMutation(internal.account.acquireIssuanceLock, { userId });
  if (!lock.acquired) {
    return errorJson('issuance.in_progress', 'Another change is already in progress.', 409);
  }
  const requestId = newRequestId();
  try {
    return await run(requestId);
  } catch (err) {
    return issuanceErrorResponse(err, requestId);
  } finally {
    await ctx.runMutation(internal.account.releaseIssuanceLock, { userId, token: lock.token! });
  }
}

/**
 * Shape a saga action's discriminated result into a Response: the error envelope on
 * failure, else the payload with the envelope fields (ok/status/code/message)
 * stripped. Used by switch-backend / switch-profile (regenerate returns raw).
 */
function sagaResult(result: {
  ok: boolean;
  status?: number;
  code?: string;
  message?: string;
}): Response {
  if (!result.ok) {
    return errorJson(
      result.code ?? 'issuance.failed',
      result.message ?? 'Request failed',
      result.status ?? 400,
    );
  }
  const {
    ok: _ok,
    status: _status,
    code: _code,
    message: _message,
    ...payload
  } = result as Record<string, unknown> & { ok: boolean };
  return json(payload);
}

const ADMIN_UNAUTH = () => errorJson('auth.unauthenticated', 'Authentication required', 401);

/**
 * Last path segment of a request URL, used to parse `:id` / `:op` out of the
 * pathPrefix-registered admin routes (Convex's httpRouter has no path params).
 * Trailing slashes are tolerated.
 */
function lastPathSegment(req: Request): string {
  const parts = new URL(req.url).pathname.split('/').filter(Boolean);
  return parts[parts.length - 1] ?? '';
}

// In-front cache TTL for the FCP-fronted subscription route (GET /api/v1/sub/*):
// short, so a proxy app re-poll sees near-fresh config while bursts/re-loads are
// absorbed and we don't hit the backend every time. The same span is the
// `max-age` a shared cache gets (lib/subscriptionEtag.ts).
const SUBSCRIPTION_CACHE_TTL_MS = SUBSCRIPTION_MAX_AGE_SECONDS * 1000;

// One cached body (a `subscriptionBodies` row's `entry`; at most SUB_CACHE_MAX
// UAs per key — see subscriptions.writeContentCache). Keyed by UA because Remnawave
// formats the subscription by User-Agent — we must never serve one client's
// format to another, on BOTH the fresh-hit and the stale-fallback paths. (Review #11.)
interface SubCacheEntry {
  /** Cache format; only SUBSCRIPTION_CACHE_FORMAT entries are ever served. */
  v?: number;
  content: string;
  contentType: string;
  headers?: Record<string, string>;
  ua: string;
  at: number;
  // Edge-render cache token (edgeRender.epochFor): `<bindingVersion>:<epoch>`
  // for the place the body was rendered for while an origin covers it, null when
  // it was served as the backend sent it (no origin). A hit is only valid while
  // the current token is identical, so a pool/switch/policy change re-renders
  // within one request instead of one TTL.
  relay?: string | number | null;
  /** The member's own stored country answer this body was rendered for; never an inferred one. */
  region?: string | null;
  /**
   * The account's address lane when the body was rendered (convex/edgeLanes.ts
   * `laneOf`): served only to the same lane, so a body holding trusted
   * addresses never answers an account that has since been moved to the open
   * lane (and an open body is not kept after a promotion).
   */
  lane?: 'open' | 'trusted' | null;
  // The epoch the body was actually RENDERED against (origin endpoints applied
  // or template entries dropped), null when the render failed open and the
  // body is the backend's. Only this is stamped on the subscription: a
  // passthrough body says nothing about which pool the member received.
  renderedEpoch?: number | null;
  /**
   * When this body stops being servable: the earliest proof expiry among the
   * L7 fronts it hands out, null when it holds none. No cached copy is served
   * past it, and no cache is told it is fresh past it.
   */
  validUntil?: number | null;
  /**
   * What this body hands out (lib/subscriptionDelivery.ts `RenderSnapshot`):
   * a hit records it, so `lastRender` always describes the body last served,
   * whichever of the member's apps fetched it.
   */
  render?: RenderSnapshot | null;
}

// Format 2 carries `validUntil`. An entry written before it has no expiry
// metadata, and its absence must not read as "no L7 front": such an entry is
// never served (fresh, revalidated or stale) and is overwritten as members
// fetch. No bulk migration.
const SUBSCRIPTION_CACHE_FORMAT = 2;
// How old a cached body may be and still answer a CONDITIONAL request with a
// 304, without asking the panel, while its edge token is current. Every
// rotation, binding or gate change moves the token, so this never hides one;
// only panel-side changes (and the traffic numbers) wait at most this long.
const SUBSCRIPTION_REVALIDATE_MS = 10 * 60_000;

/** The entries any serving path may use: the current format only. */
function servableEntries(entries: SubCacheEntry[]): SubCacheEntry[] {
  return entries.filter(
    (e) =>
      e.v === SUBSCRIPTION_CACHE_FORMAT &&
      (e.validUntil === null || typeof e.validUntil === 'number'),
  );
}

/** What every answer carries, read once per request (subscriptions.responseHints). */
interface ResponseHints {
  title: string;
  updateIntervalHours: number;
}

// What a 304 repeats from the 200 it stands for: the validator, the freshness
// it renews and the metadata an app applies (RFC 9110 §15.4.5).
const NOT_MODIFIED_HEADERS = [
  'etag',
  'cache-control',
  'vary',
  // Caddy adds the site policy to this response too. Repeat the document
  // sandbox so revalidation keeps both policies on the cached subscription.
  'content-security-policy',
  'subscription-userinfo',
  'profile-title',
  'profile-update-interval',
] as const;

/** The RAW subscription Response a proxy app consumes (not the JSON envelope):
 *  the backend content-type + cache-control + the passed-through metadata headers
 *  (traffic/expiry counters, update cadence). `profile-title` is FCP's own (the
 *  service name and the key's connection mode, lib/subscriptionTitle.ts), set last so a
 *  backend's title (or one cached with an older body)
 *  never reaches the app, whatever path the body took: rendered, cached, stale,
 *  or a backend with no headers at all (Outline). The stored headers are
 *  re-checked against `SUBSCRIPTION_PASSTHROUGH_HEADERS` for the same reason: a
 *  body cached while the backend's `profile-web-page-url` (the key's raw backend
 *  URL) still passed must not hand it out when served from the cache or stale.
 *
 *  Caching (this route can sit behind a shared cache/CDN): the body is formatted
 *  per User-Agent, so the public path MUST send `Vary: User-Agent` or a shared
 *  cache cross-serves the first fetcher's format (Clash vs v2ray) to everyone on
 *  the token. An HWID (device-specific) request is `private, no-store` — each
 *  device must reach the backend to register + get its own body.
 *
 *  Every answer carries a weak `ETag` over exactly what the app applies; an
 *  `If-None-Match` naming it gets a 304 (docs/edges.md "Asking whether a
 *  configuration changed"). Callers decide everything else first (pin,
 *  render, refusals, cache write, delivery stamp): the 304 only saves bytes. */
async function subscriptionResponse(
  entry: {
    content: string;
    contentType: string;
    headers?: Record<string, string>;
    renderedEpoch?: number | null;
    validUntil?: number | null;
  },
  opts: {
    hwid?: boolean;
    hints: ResponseHints;
    ifNoneMatch?: string | null;
    /** The member's own profile settings (lib/profileSettings.ts), applied here, after the cache. */
    profile?: ProfileSettings | null;
  },
): Promise<{ response: Response; notModified: boolean }> {
  // The member's own settings go on last, on the answer only: the cached entry
  // stays without them, so a change reaches the next fetch, and the ETag below
  // is over what the app applies.
  const content = applyProfileSettings(entry.content, opts.profile);
  // An edge-rendered body carries FCP's refresh hint, so a rotation reaches
  // apps that honour it in time; any other body keeps the backend's own value.
  const rendered = entry.renderedEpoch !== null && entry.renderedEpoch !== undefined;
  const passthrough = Object.entries(entry.headers ?? {})
    .map(([name, value]) => [name.toLowerCase(), value] as const)
    .filter(
      ([name]) =>
        SUBSCRIPTION_PASSTHROUGH_HEADERS.includes(name) &&
        !(rendered && name === 'profile-update-interval'),
    );
  const headers: Record<string, string> = {
    'content-type': entry.contentType || 'text/plain',
    ...Object.fromEntries(passthrough),
    'profile-title': opts.hints.title,
    ...(rendered ? { 'profile-update-interval': String(opts.hints.updateIntervalHours) } : {}),
    // The backend legitimately returns an HTML landing page for browser UAs, and
    // this route serves it SAME-ORIGIN with the SPA + admin CMS. Sandbox it so
    // backend-injected markup can never execute scripts on the FCP origin
    // (supply-chain XSS channel), and stop content-type sniffing. (Review B-F2.)
    'content-security-policy': "sandbox; default-src 'none'",
    'x-content-type-options': 'nosniff',
  };
  if (opts.hwid) {
    headers['cache-control'] = 'private, no-store';
  } else {
    // Read at response time: a body holding L7 fronts is never called fresh
    // past their proofs (lib/subscriptionEtag.ts).
    headers['cache-control'] = publicCacheControl(entry.validUntil, subscriptionNow());
    headers['vary'] = 'User-Agent';
  }
  headers['etag'] = await subscriptionEtag({
    content,
    contentType: headers['content-type'],
    title: headers['profile-title'],
    updateInterval: headers['profile-update-interval'] ?? null,
  });
  if (ifNoneMatchHits(opts.ifNoneMatch, headers['etag'])) {
    const kept: Record<string, string> = {};
    for (const name of NOT_MODIFIED_HEADERS)
      if (headers[name] !== undefined) kept[name] = headers[name];
    return { response: new Response(null, { status: 304, headers: kept }), notModified: true };
  }
  return { response: new Response(content, { status: 200, headers }), notModified: false };
}

/**
 * Edge-required delivery refusal: a 503 with Retry-After keeps the member's
 * client on its last configuration (an empty 200 would wipe it). The reason is
 * a short code for the operator's counters; never a name or an address.
 */
function unavailableResponse(reason: string): Response {
  return new Response(`Subscription temporarily unavailable (${reason})`, {
    status: 503,
    headers: {
      'cache-control': 'private, no-store',
      'retry-after': '120',
      vary: 'User-Agent',
      'x-fcp-delivery': reason,
    },
  });
}

/** Whether a request's located country fields are still the ones its row held. */
function sameCountryFields(a: CountryFields, b: Partial<Record<keyof CountryFields, unknown>>) {
  return (Object.keys(a) as (keyof CountryFields)[]).every(
    (k) => (a[k] ?? null) === (b[k] ?? null),
  );
}

/** The serialized cache entries a lookup returned (deliveryContext.forKey). */
function parseEntries(raw: string[]): SubCacheEntry[] {
  const out: SubCacheEntry[] = [];
  for (const one of raw) {
    try {
      const parsed = JSON.parse(one) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
        out.push(parsed as SubCacheEntry);
    } catch {
      // not an entry: never served
    }
  }
  return out;
}

/**
 * For `POST /api/v1/admin/users/{id}/{op}`: returns the id + op. Path shape is
 * `.../users/<id>/<op>`; both are the last two non-empty segments.
 */
function userIdAndOp(req: Request): { id: string; op: string } {
  const parts = new URL(req.url).pathname.split('/').filter(Boolean);
  const op = parts[parts.length - 1] ?? '';
  const id = parts[parts.length - 2] ?? '';
  return { id, op };
}

/** Turn an admin-resource handler error into a 400 envelope (uniqueness, etc.). */
/**
 * Backend-server writes: `admin:servers:manage` (or a signed-in admin) for
 * everything; `admin:servers:write` alone (the node role's fleet token) only
 * for the LIMITED create/upsert (adminApi.ts `limitedArg`).
 */
const SERVER_WRITE_SCOPES = ['admin:servers:write', 'admin:servers:manage'];
const limitedServerWriter = (admin: { tokenScopes?: string[] }): boolean =>
  !!admin.tokenScopes && !admin.tokenScopes.includes('admin:servers:manage');

function adminError(err: unknown): Response {
  if (err instanceof ConvexError) return convexError(err);
  // Never echo raw internal error text (Convex internals, backend error bodies,
  // zod detail) to API-token callers; log it server-side instead.
  console.error(`[admin] unhandled error: ${err instanceof Error ? err.message : String(err)}`);
  return errorJson('admin.error', 'The request could not be completed.', 400);
}

// --- operational ------------------------------------------------------------

// Liveness: the process is up and routing. Cheap, no datastore touch.
http.route({
  path: '/healthz',
  method: 'GET',
  handler: httpAction(async () =>
    json({ ok: true, timestamp: new Date().toISOString(), requestId: newRequestId() }),
  ),
});

// A3: readiness — a real datastore round-trip, so an uptime monitor can tell a
// wedged Postgres / exhausted pool apart from a merely-live process. 503 on
// failure so the monitor pages. Point external monitoring at /readyz. Per-IP
// throttled: each call costs a DB round-trip, so unthrottled it is a direct
// DB-load lever (generous — monitors poll from a few fixed IPs).
http.route({
  path: '/readyz',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const limited = await throttlePublicGet(ctx, req, 'readyz.fetch', { unknownSubject: true });
    if (limited) return limited;
    try {
      await ctx.runQuery(internal.health.dbPing, {});
      return json({ ok: true, db: 'ok', timestamp: new Date().toISOString() });
    } catch {
      return json({ ok: false, db: 'error', timestamp: new Date().toISOString() }, 503);
    }
  }),
});

/** Best-effort per-IP throttle for an unauthenticated public GET (origin-DoS
 *  hygiene, not access control). Skips silently when the client IP can't be
 *  resolved (no trusted proxy configured) so a misconfigured proxy never bricks a
 *  public read — EXCEPT when `unknownSubject` is set, which falls back to one
 *  shared "unknown" bucket (Review B-F4: /readyz costs a real DB round-trip, so
 *  a proxy misconfig shouldn't ALSO remove its DoS hygiene). Returns a 429
 *  Response when limited, else null. */
async function throttlePublicGet(
  ctx: ActionCtx,
  req: Request,
  policyKey:
    | 'config.fetch'
    | 'hpke.keys.fetch'
    | 'status.fetch'
    | 'readyz.fetch'
    | 'admin.auth-status.fetch'
    | 'telemetry.send'
    | 'return-question.send'
    | 'site.image.fetch'
    | 'billing.coins.fetch',
  opts?: { unknownSubject?: boolean },
): Promise<Response | null> {
  const ip = resolveClientIp(req);
  if (!ip && !opts?.unknownSubject) return null;
  const rl = await ctx.runMutation(internal.rateLimits.enforce, {
    policyKey,
    subject: ip ? await ipHashSubject(ip) : 'unknown-ip',
  });
  if (rl.allowed) return null;
  return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
    retryAfterMs: rl.retryAfterMs,
  });
}

http.route({
  path: '/api/v1/config',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const limited = await throttlePublicGet(ctx, req, 'config.fetch');
    if (limited) return limited;
    return json(await ctx.runQuery(api.publicConfig.get, {}));
  }),
});

// The one-line node installer (docs/servers.md "Installing a node with one
// line", httpNodeEnroll.ts): the script, and the code it trades once for the
// node role's token. The code is the credential; both are per-IP throttled.
http.route({
  path: '/api/v1/node-enroll/exchange',
  method: 'POST',
  handler: guard(exchangeNodeEnrollCode),
});

http.route({
  path: '/install/node.sh',
  method: 'GET',
  handler: httpAction(serveNodeInstaller),
});

// The public network-status page: per-location online + coarse load bands,
// the censorship-availability matrix, and operator-published incidents. Public
// + unauthenticated (the data is public-safe by construction — bands, never
// raw counts); per-IP throttled like /config. Briefly cacheable: the
// underlying stats are cron-quantized to 10 minutes anyway.
http.route({
  path: '/api/v1/status',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const limited = await throttlePublicGet(ctx, req, 'status.fetch');
    if (limited) return limited;
    return json(await ctx.runQuery(internal.statusPage.getPublic, {}), 200, {
      'cache-control': 'public, max-age=30',
    });
  }),
});

// The admin-uploaded home page image (lib/siteImage.ts). /api/v1/config hands
// out its version, and the SPA asks for `?v=<version>`: that exact version is
// cacheable for good, anything else gets a short cache. 404 when none is set
// (the SPA then shows its built-in image). Per-IP throttled like /config.
http.route({
  path: '/api/v1/site/home-image',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const limited = await throttlePublicGet(ctx, req, 'site.image.fetch');
    if (limited) return limited;
    const image = await ctx.runQuery(internal.siteImages.getHomeImage, {});
    if (!image) return errorJson('site_image.not_found', 'No image is set.', 404);
    const asked = new URL(req.url).searchParams.get('v');
    return new Response(image.data, {
      status: 200,
      headers: {
        'content-type': image.contentType,
        'cache-control':
          asked === image.version ? 'public, max-age=31536000, immutable' : 'public, max-age=300',
        // Never sniffed into something else, and inert if opened directly.
        'x-content-type-options': 'nosniff',
        'content-security-policy': "default-src 'none'; sandbox",
      },
    });
  }),
});

// Server-side analytics origin: the SPA posts a tiny anonymous pageview beacon
// and FCP forwards it to the operator's self-hosted Umami (docs/privacy.md).
// No Umami script is ever loaded and the Umami HOST NEVER REACHES A CLIENT
// (publicConfig exposes only `analytics.enabled`). Anonymous by construction:
// no resolveMember/resolveAdmin, no cookie read, no PoP — and the client beacon
// sends credentials:'omit', so a session can't be correlated with pageviews.
// Fail-soft: 202 whether analytics is off, unconfigured, or Umami is down.
// The per-IP throttle (shared unknown-ip bucket when the client IP can't be
// resolved) runs FIRST because this route makes an OUTBOUND request — the one
// non-202 outcome, and it's invisible to users (the beacon ignores responses).
http.route({
  path: '/api/v1/telemetry',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const limited = await throttlePublicGet(ctx, req, 'telemetry.send', { unknownSubject: true });
    if (limited) return limited;
    const cfg = await ctx.runQuery(internal.analytics.getConfig, {});
    if (cfg.enabled && cfg.umamiUrl && cfg.websiteId) {
      const input = await readJson<Record<string, unknown>>(req, { maxBytes: 2_048 });
      await sendUmamiEvent({
        cfg,
        input,
        userAgent: req.headers.get('user-agent'),
        hostname: req.headers.get('x-forwarded-host') ?? req.headers.get('host'),
        // IP source: the operator-chosen single-IP CDN header (analytics-only
        // trust — never feeds resolveClientIp/rate limits) or, by default, the
        // fail-closed resolveClientIp. sanitizeIp guards either value. Coarse
        // geoMode sends country+region headers INSTEAD of any IP (see below).
        clientIp:
          cfg.forwardIp && cfg.geoMode === 'full'
            ? cfg.ipHeader
              ? req.headers.get(cfg.ipHeader)
              : resolveClientIp(req)
            : null,
        // Coarse geo: copy the fronting Cloudflare edge's geo headers (country
        // always; region needs the free "visitor location headers" Managed
        // Transform on the zone). The visitor IP never leaves this backend and
        // the city header is never sent.
        geo:
          cfg.forwardIp && cfg.geoMode === 'coarse'
            ? {
                country: req.headers.get('cf-ipcountry'),
                region: req.headers.get('cf-region-code'),
              }
            : null,
      });
    }
    return json({ ok: true }, 202);
  }),
});

// The returning-member question (docs/privacy.md §7c). Anonymous on purpose: it
// resolves no member and reads no cookie, so an answer cannot be tied to an
// account even by a later log line. Sealed (envelope.ts), so the CDN cannot read
// it either. The answer is one of a fixed list; the body's other fields, if any,
// are ignored. Always 202: whether the question is on is public config already.
http.route({
  path: '/api/v1/return-question',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const limited = await throttlePublicGet(ctx, req, 'return-question.send', {
      unknownSubject: true,
    });
    if (limited) return limited;
    const body = await readJson<{ value?: unknown; language?: unknown }>(req);
    if (!isReturnCounted(body.value) || !isReturnQuestionLocale(body.language))
      return errorJson('validation', 'unknown answer or language', 400);
    await ctx.runMutation(internal.returnQuestion.record, {
      value: body.value,
      language: body.language,
    });
    return json({ ok: true }, 202);
  }),
});

// CDN-blinding Phase 3: the current manifest-signed epoch KEM public key (and,
// from P3c, the revoked-kid list). Public + unauthenticated: the key is public
// and the client verifies the manifest signature against its baked manifest
// public key before sealing the login to it, so a CDN that tampers is caught.
// Briefly cacheable (the epoch is valid for ~30 min and carries its own notAfter).
const hpkeKeysHandler = async (ctx: ActionCtx, req: Request): Promise<Response> => {
  // Never refuse a key lookup: a manifest-pinned client cannot seal a login,
  // sign-up or bootstrap without an epoch, and the per-IP bucket is shared by
  // everyone behind a carrier NAT, so a 429 here would let one neighbour lock
  // the rest out. Past the budget the answer comes from the datastore alone
  // (no seed-store check, no re-mint), which bounds what a flood can drive;
  // a published epoch the store lost still recovers through the client's
  // retry on 503 hpke.key_unavailable.
  const overBudget = (await throttlePublicGet(ctx, req, 'hpke.keys.fetch')) !== null;
  const [candidate, revocation] = await Promise.all([
    overBudget ? ctx.runQuery(internal.keyEpochs.current, {}) : readLiveEpoch(ctx),
    ctx.runQuery(internal.keyRevocations.current, {}),
  ]);
  const epoch = candidate && !revocation?.revokedKids.includes(candidate.kid) ? candidate : null;
  // No live epoch while signing is on: mint one now (throttled), not at the
  // next cron tick, so pinned clients can seal again within seconds.
  if (!epoch && !overBudget && process.env.FS_MANIFEST_SK) {
    await ctx.runMutation(internal.keyEpochs.requestRemint, {}).catch(() => {});
  }
  return json(
    {
      epoch: epoch
        ? {
            kid: epoch.kid,
            publicKey: epoch.publicKey,
            notAfter: epoch.notAfter,
            sig: epoch.manifestSig,
            sigPq: epoch.manifestSigPq,
          }
        : null,
      revocation: revocation
        ? {
            version: revocation.version,
            revokedKids: revocation.revokedKids,
            notAfter: revocation.notAfter,
            sig: revocation.manifestSig,
            sigPq: revocation.manifestSigPq,
          }
        : null,
    },
    200,
    // Cache for at most 60s, and NEVER past the epoch's own validity: a cache
    // (browser HTTP cache, Caddy, a CDN) that outlives the key hands clients an
    // EXPIRED epoch, which the client cannot tell apart from a tampered one.
    // Rotation every 10 min against a 30-min validity means the served epoch
    // normally has >=20 min left, so this clamp only ever bites if that ratio
    // changes -- it is the guarantee, not a hot path. A rotation gap (epoch null)
    // is not cached at all, so it clears the moment the rotate cron catches up.
    {
      'cache-control': epochCacheControl(epoch?.notAfter),
      ...(overBudget ? { 'x-fs-keys-throttled': '1' } : {}),
    },
  );
};
http.route({ path: '/api/v1/hpke/keys', method: 'GET', handler: httpAction(hpkeKeysHandler) });
// LEGACY ALIAS (2026-09-16 E2EE -> HPKE rename): SPA builds cached by browsers and
// the CDN, and any third-party verifier built against the old path, still fetch
// `/api/v1/e2ee/keys`. Same handler, same per-IP policy bucket. Remove once no
// pre-rename bundle can still be in circulation (well past the CDN / browser cache
// lifetime of the pre-rename index.html + chunks).
http.route({ path: '/api/v1/e2ee/keys', method: 'GET', handler: httpAction(hpkeKeysHandler) });

/** max-age for the key endpoint: 60s, clamped to the epoch's remaining validity. */
function epochCacheControl(notAfter: number | undefined): string {
  if (!notAfter) return 'no-store';
  const remainingS = Math.floor((notAfter - Date.now()) / 1000);
  const maxAge = Math.max(0, Math.min(60, remainingS));
  return maxAge > 0 ? `public, max-age=${maxAge}` : 'no-store';
}

// --- account creation -------------------------------------------------------
// Anonymous sign-up: Cap captcha -> mint a user + account number + member session.
// NO proxy backend is touched here (the proxy key is created separately, once
// signed in, via POST /api/v1/account/regenerate), so a missing/empty backend
// can never block account creation. Both legs are sealed, including the
// response recipient and proof-of-possession enrollment metadata.

async function admitAccountCreation(ctx: ActionCtx, req: Request): Promise<Response | null> {
  const ip = resolveClientIp(req);
  if (!ip) {
    return errorJson(
      'freetier.ip_unresolved',
      'Unable to establish your network address. Try again later or contact support.',
      503,
    );
  }
  // P1-2: per-IP throttle BEFORE the outbound captcha verify, so a flood can't
  // drive verify QPS (the per-day account cap is enforced later by the
  // freetier.create rate limit inside createFreeAccount).
  const createRl = await ctx.runMutation(internal.rateLimits.enforce, {
    policyKey: 'account.create.ip',
    subject: await ipHashSubject(ip),
  });
  if (!createRl.allowed) {
    return errorJson(
      'rate_limit.exceeded',
      'Too many attempts from your network. Please wait a bit and try again.',
      429,
      { retryAfterMs: createRl.retryAfterMs },
    );
  }
  return null;
}

http.route({
  path: '/api/v1/account',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const requestId = newRequestId();

    // Already signed in? They already have an account.
    if (await resolveMember(ctx, req)) {
      return errorJson(
        'account.exists',
        'You are already signed in. Sign out before creating another account.',
        409,
      );
    }

    const body = await readJson<{
      captchaToken?: string;
      backend?: BackendId;
      referralCode?: string;
    }>(req);
    const captchaToken = body.captchaToken;
    if (!captchaToken) {
      return errorJson('validation', 'Captcha token required', 400);
    }
    // The admission callback already verified the same request headers.
    const ip = resolveClientIp(req)!;
    const cap = await verifyCaptcha(captchaToken);
    if (!cap.configured) return errorJson('config', 'Captcha not configured', 503);
    if (!cap.success) return errorJson('auth.captcha_failed', 'Captcha verification failed', 403);

    // Resolve which default-free tier (backend) the new account lands on. This
    // reads only the admin enabled/default toggles, never proxy availability.
    const settings = await ctx.runQuery(internal.appSettings.resolved, {});
    let backend = settings['subscription.default_backend'] as BackendId;
    if (body.backend && settings['subscription.user_choice_enabled']) backend = body.backend;
    if (!settings[`${backend}.enabled`]) {
      return errorJson(
        'backend.disabled',
        `Backend "${backend}" is currently disabled. Try again later or contact support.`,
        503,
      );
    }

    // PoP (Phase 2): account creation establishes a member session, so the client
    // folds its session public key into the (sealed) body to bind it (like login).
    const popRaw = (body as Record<string, unknown>)[POP_PUBKEY_FIELD];
    const popAlgRaw = (body as Record<string, unknown>)[POP_ALG_FIELD];

    let result;
    try {
      result = await ctx.runAction(internal.freeTier.createFreeAccount, {
        ip,
        // The country is only trustworthy behind Cloudflare (resolveCountry is
        // CF_FRONTED-gated); a client-spoofed header must never reach the audit.
        ipCountry: resolveCountry(req) ?? undefined,
        requestId,
        backend,
        popPublicKey: typeof popRaw === 'string' ? popRaw : undefined,
        popAlg: typeof popAlgRaw === 'string' ? popAlgRaw : undefined,
        referralCode:
          typeof body.referralCode === 'string' && body.referralCode.trim()
            ? body.referralCode.trim()
            : undefined,
      });
    } catch (err) {
      // Account creation has no backend dependency, so a throw here is a config
      // or infra error. Log the detail server-side; return a clean envelope.
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`[account] create failed (req ${requestId}): ${msg}`);
      return errorJson(
        'account.create_failed',
        'Could not create an account right now. Please try again later.',
        502,
      );
    }

    if (!result.ok) {
      // The per-(IP,day) cap is reached. There is no key to hand back (issuance
      // is a separate flow now), so the visitor signs in with their number.
      return errorJson(
        'freetier.cap_reached',
        'You have already created an account from this network today. Sign in with your account number instead.',
        429,
      );
    }

    await noteUnboundSession(ctx, body as Record<string, unknown>);
    const cookie = buildSetCookie(MEMBER_COOKIE, result.signedCookieValue, {
      maxAge: result.maxAgeSec,
      sameSite: 'Lax',
      secure: secureCookies(),
    });
    return json(
      {
        accountId: result.accountId,
        tier: result.tier,
        authenticated: true,
        referralApplied: result.referralApplied,
        // Public per-session token (PoP sid-binding): the client persists it and
        // signs it into every PoP message. Non-secret. Absent for unbound clients.
        popSessionToken: result.popSessionToken,
      },
      200,
      { 'set-cookie': cookie },
    );
  }, admitAccountCreation),
});

// --- member auth ------------------------------------------------------------

/**
 * Login's per-IP gate, run by sealed() BEFORE the body is opened: a flood of
 * sealed logins is refused without a decapsulation each (about 1 ms of V8 CPU,
 * in the action slots every HTTP route shares), and before the outbound captcha
 * verify (P1-2). Every attempt from the IP counts, malformed ones too.
 */
async function admitAccountLogin(ctx: ActionCtx, req: Request): Promise<Response | null> {
  const ip = resolveClientIp(req);
  // Fail closed (mirrors account-create): with no trustworthy client IP the
  // per-IP throttle can't run and the per-(prefix,IP) backstop would degrade
  // to a deployment-wide per-prefix bucket — one shared brute-force window
  // AND a cross-user lockout lever. A proxy misconfig must answer 503, never
  // silently weaken login throttling.
  if (!ip) {
    return errorJson(
      'auth.ip_unresolved',
      'Unable to establish your network address. Try again later or contact support.',
      503,
    );
  }
  // Same policy key + subject as before, so counters carry over. Not an
  // oracle — the 429 depends only on the requester's own IP, never on account
  // validity (those failures stay folded into the generic 'invalid').
  const rl = await ctx.runMutation(internal.rateLimits.enforce, {
    policyKey: 'account-login.ip',
    subject: await ipHashSubject(ip),
  });
  if (!rl.allowed) {
    return errorJson(
      'rate_limit.exceeded',
      'Too many attempts from your network. Please wait a bit and try again.',
      429,
      { retryAfterMs: rl.retryAfterMs },
    );
  }
  return null;
}

http.route({
  path: '/api/v1/auth/account-login',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const body = await readJson<{
      accountId?: string;
      captchaToken?: string;
    }>(req);
    const captchaToken = body.captchaToken;
    if (!body.accountId || !captchaToken) {
      return errorJson('validation', 'accountId and captchaToken are required', 400);
    }
    // The IP check and the per-IP throttle already ran in admitAccountLogin.
    const ip = resolveClientIp(req);
    if (!ip) {
      return errorJson(
        'auth.ip_unresolved',
        'Unable to establish your network address. Try again later or contact support.',
        503,
      );
    }
    // PoP (Phase 2): the client folds its session public key into the (sealed)
    // login body to bind the session to it.
    const popRaw = (body as Record<string, unknown>)[POP_PUBKEY_FIELD];
    const popAlgRaw = (body as Record<string, unknown>)[POP_ALG_FIELD];
    const res = await ctx.runAction(internal.auth.accountLogin, {
      accountId: body.accountId,
      captchaToken,
      ip,
      popPublicKey: typeof popRaw === 'string' ? popRaw : undefined,
      popAlg: typeof popAlgRaw === 'string' ? popAlgRaw : undefined,
    });
    if (!res.ok) {
      if (res.reason === 'config') {
        // Cap unconfigured (CAP_* unset) — a loud misconfig signal, not a generic
        // captcha failure, matching the account-create route. (Review #12.)
        return errorJson('config', 'Captcha not configured', 503);
      }
      if (res.reason === 'captcha') {
        return errorJson('auth.captcha_failed', 'Captcha verification failed', 403);
      }
      return errorJson('auth.invalid_account_id', 'The submitted credential is not valid', 401);
    }
    await noteUnboundSession(ctx, body as Record<string, unknown>);
    const cookie = buildSetCookie(MEMBER_COOKIE, res.signedCookieValue, {
      maxAge: res.maxAgeSec,
      sameSite: 'Lax',
      secure: secureCookies(),
    });
    return json(
      { ok: true, popSessionToken: res.popSessionToken, lapsedDowngrade: res.lapsedDowngrade },
      200,
      { 'set-cookie': cookie },
    );
  }, admitAccountLogin),
});

http.route({
  path: '/api/v1/auth/logout',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    const raw = parseCookies(req.headers.get('cookie'))[MEMBER_COOKIE];
    const key = process.env.SESSION_SIGNING_KEY;
    if (raw && key) {
      const sid = await verifySignedValue(raw, key);
      if (sid) await ctx.runMutation(internal.sessions.deleteBySid, { sid });
    }
    const cookie = buildSetCookie(MEMBER_COOKIE, '', {
      maxAge: 0,
      sameSite: 'Lax',
      secure: secureCookies(),
    });
    return json({ ok: true }, 200, { 'set-cookie': cookie });
  }),
});

// --- member passkey LOGIN (optional alternative to the account number) -------
// Public + usernameless (discoverable). guard() / plaintext like the admin auth
// surface: the assertion is a signed challenge (not a secret), so it doesn't need
// the sealed channel the account NUMBER does. Cross-realm isolation is enforced in
// memberWebauthn.authenticateVerify (only a member credential can match).
http.route({
  path: '/api/v1/auth/passkey/authenticate/options',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    // Fail closed (mirrors account-login): with no trustworthy client IP the
    // per-IP throttle can't run and this unauthenticated route would write
    // challenge rows unthrottled.
    const ip = resolveClientIp(req);
    if (!ip) {
      return errorJson(
        'auth.ip_unresolved',
        'Unable to establish your network address. Try again later or contact support.',
        503,
      );
    }
    try {
      const out = await ctx.runAction(internal.memberWebauthn.authenticateOptions, { ip });
      return json(out);
    } catch (err) {
      return publicAuthError(err);
    }
  }),
});

http.route({
  path: '/api/v1/auth/passkey/authenticate/verify',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const body = await readJson<{ challengeId?: string; response?: unknown }>(req);
    if (!body.challengeId || !body.response) {
      return errorJson('validation', 'challengeId and response required', 400);
    }
    const popRaw = (body as Record<string, unknown>)[POP_PUBKEY_FIELD];
    const popAlgRaw = (body as Record<string, unknown>)[POP_ALG_FIELD];
    if (typeof popRaw !== 'string' || typeof popAlgRaw !== 'string') {
      return errorJson('validation', 'Session signing key and algorithm required', 400);
    }
    try {
      const out = await ctx.runAction(internal.memberWebauthn.authenticateVerify, {
        challengeId: body.challengeId,
        response: body.response,
        requestId: newRequestId(),
        popPublicKey: popRaw,
        popAlg: popAlgRaw,
      });
      const cookie = buildSetCookie(MEMBER_COOKIE, out.signedCookieValue, {
        maxAge: out.maxAgeSec,
        sameSite: 'Lax',
        secure: secureCookies(),
      });
      return json(
        { ok: true, popSessionToken: out.popSessionToken, lapsedDowngrade: out.lapsedDowngrade },
        200,
        { 'set-cookie': cookie },
      );
    } catch (err) {
      return publicAuthError(err);
    }
  }),
});

http.route({
  path: '/api/v1/me',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const member = await resolveMember(ctx, req);
    if (!member) return json({ authenticated: false });
    const user = await ctx.runQuery(internal.users.get, { id: member.userId });
    const tier = user ? await ctx.runQuery(internal.tiers.get, { id: user.tierId }) : null;
    if (!user || !tier) return json({ authenticated: false });
    return json({
      authenticated: true,
      member: {
        tier: { slug: tier.slug, name: tier.name },
      },
    });
  }),
});

// --- account ----------------------------------------------------------------

http.route({
  path: '/api/v1/account',
  method: 'GET',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    // Per-user throttle: getAccountView makes a LIVE backend getUser, so open
    // tabs × polling would otherwise scale backend QPS linearly. Hygiene, not
    // access control: a counter that fails under contention (a focus refetch
    // racing a poll) lets the read through (throttleFailOpen).
    const rl = await throttleFailOpen('account.read', () =>
      ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'account.read',
        subject: member.userId,
      }),
    );
    if (rl && !rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    // geoCountry (transient, from the CDN header) prefills the "try a mirror"
    // picker AND drives the mode suggestion. Inside the sealed body; never
    // stored as such. With detection on it may set or refresh the GUESS on the
    // member's freedom-family keys (lib/memberCountry.ts; a reading from one of
    // FCP's own exits only keeps a guess alive, and the client address is
    // compared here, never passed on). The suggestion reads the member's stored
    // country (their choice or the guess) when there is one, else this
    // request's: in a country on the censored-country list the status page's
    // availability matrix picks the mode (lib/modeSuggestion.ts), from modes
    // AVAILABLE on the member's own backend only; elsewhere the default. The
    // list and the matrix stay server-side: only the verdict ships.
    // A stored answer stands even when it is no country ("Somewhere else"): the
    // request's country is used only when nothing is stored at all.
    // geoCountryCensored is THIS request's country only (never the stored
    // answer): the onboarding mirror suggestion prefills it, so no country, no
    // suggestion. Like geoCountry it is computed per request and never stored.
    const geoCountry = resolveCountry(req);
    // The view's database half, the reading context and both verdicts are ONE
    // query (account.accountViewData), run beside the live backend read. When a
    // reading is stored, that runs beside the live read too, and the suggestion
    // is asked for again from what the reading stored.
    const started = await startAccountView(ctx, {
      userId: member.userId,
      includeSubscriptionCredentials:
        member.source === 'cookie' || hasScope(member.scopes, 'subscription:read'),
      geoCountry,
    });
    if (!started) return errorJson('not_found', 'user not found', 404);
    const { data } = started;
    const { route } = data;
    // Always present: the route passes geoCountry (a country or null).
    if (!route) throw new Error('account view: no route part');
    const suggestion = async (): Promise<string[]> => {
      const ownExit = isOwnExit(resolveClientIp(req), route.ownExits);
      const storing = route.detect && (!!geoCountry || ownExit);
      if (!storing && route.suggestedModeIds !== null) return route.suggestedModeIds;
      const stored = storing
        ? await ctx.runMutation(internal.memberCountry.noteSeenCountryForUser, {
            userId: member.userId,
            country: geoCountry,
            ownExit,
          })
        : await ctx.runQuery(internal.memberCountry.memberView, { userId: member.userId });
      return ctx.runQuery(internal.censoredCountries.suggestMode, {
        backend: data.view.user.tier.backend,
        country: suggestionCountry(stored, geoCountry),
      });
    };
    const [view, suggestedModeIds] = await Promise.all([started.finish(), suggestion()]);
    const { geoCountryCensored } = route;
    return json({
      ...view,
      geoCountry,
      suggestedModeId: suggestedModeIds[0] ?? null,
      suggestedModeIds,
      geoCountryCensored,
    });
  }),
});

// Aggregate usage trend for the member's key (last ~30 days). Non-secret member
// stats, read live from the backend and NEVER persisted; unsealed (TLS + PoP).
// Lazy — the SPA calls this only when the member opens the usage backend, so it
// doesn't add a second live backend call to the main /account load. Degrades to
// `{ usage: null }` for backends without usage history (Outline) or on any error.
http.route({
  path: '/api/v1/account/usage',
  method: 'GET',
  handler: guard(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    // Per-user throttle: every call is a live backend bandwidth-stats fetch with
    // no cache, so an unthrottled member hot-loop scales backend QPS linearly.
    // Fails open when the counter itself fails (throttleFailOpen).
    const rl = await throttleFailOpen('account.usage', () =>
      ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'account.usage',
        subject: member.userId,
      }),
    );
    if (rl && !rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    const { usage } = await ctx.runAction(internal.account.getUsage, { userId: member.userId });
    return json({ usage });
  }),
});

type CountedHandler = (ctx: ActionCtx, req: Request, track: ConfigFetchTrack) => Promise<Response>;

/**
 * The config routes, counted for the status page (lib/configFetchHealth.ts):
 * a 5xx (a crash included) is a failure, a success is sampled, a 4xx is not
 * counted. Aggregate counts per backend server only, never the token, the
 * member or the caller. The route sets `track.server` once it knows the key.
 */
const countedHttpAction = (handler: CountedHandler) => httpAction(countedConfigFetch(handler));
const countedSealed = (handler: CountedHandler) => sealed(countedConfigFetch(handler));

// Raw subscription content (the actual proxy config) for manual setup. Fetched
// server-side from the backend and returned over the SEALED reveal-leg channel
// (the `GET /api/v1/subscription/content` REVEAL policy in
// src/shared/crypto/envelope.ts; the SPA sends the response ephemeral in the
// x-fs-resp-eph header, PoP-bound), so a privacy-minded member can copy their
// config by hand WITHOUT their proxy client pulling the subscription URL through
// a CDN in plaintext — the alternative to the public S3 mirror that keeps the HPKE sealing.
// Counted for the status page (countedSealed): what it answered, never who asked.
http.route({
  path: '/api/v1/subscription/content',
  method: 'GET',
  handler: countedSealed(async (ctx, req, track) => {
    const member = await resolveMember(ctx, req, 'subscription:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    // Per-user throttle: a live backend content fetch per request, no cache
    // (unlike the token-fronted /sub/ route) — an unthrottled amplification vector.
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'subscription.content',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    const sub = await ctx.runQuery(internal.subscriptions.deliveryContextForUser, {
      userId: member.userId,
    });
    if (!sub) return errorJson('not_found', 'No active subscription', 404);
    track.server = sub.backendServerId ?? null;
    try {
      // No client User-Agent: the panel's default link format (a browser's UA
      // could fetch the panel's HTML landing page instead of a configuration).
      const fetched = await ctx.runAction(internal.backends.fetchSubscriptionContent, {
        backend: sub.backend,
        backendServerId: sub.backendServerId ?? undefined,
        backendShortId: sub.backendShortId,
        subscriptionUrl: sub.subscriptionUrl,
        excludeNode: sub.excludeNode ?? undefined,
      });
      // The same decision, render, leak check and relabel the subscription
      // route applies (lib/subscriptionDelivery.ts): a copy path must never hand
      // out what the delivery gate or the edge render withhold. Not stamped as a
      // delivery (this is the member's browser, not their app) and not cached.
      // Where the member connects from is judged here exactly as on the
      // subscription route, a reading of this request included (a freedom key's
      // stored guess may be set or refreshed).
      const place: DeliverySubscription = { ...sub };
      const location = await locateMember(ctx, place, req);
      const out = await deliverBody(ctx, {
        sub: place,
        fetched,
        ua: '',
        location,
        now: Date.now(),
      });
      // (No app notice here: this view asks for none, so `notice` never comes back.)
      if (out.kind !== 'serve') {
        track.refusal = out.kind === 'refuse' ? out.reason : 'app_notice';
        return errorJson(
          'delivery.unavailable',
          'This configuration is not available right now',
          503,
          { reason: out.kind === 'refuse' ? out.reason : 'app_notice' },
        );
      }
      // Not a delivery stamp, but the account was handed these addresses
      // (their first exposure, convex/edgeTrust.ts).
      if (out.render || out.otherEdgeIds?.length)
        await ctx.runMutation(internal.edgeTrust.noteExposure, {
          subscriptionId: place.subscriptionId,
          edgeIds: [
            out.render?.primaryEdgeId,
            out.render?.backupEdgeId,
            ...(out.otherEdgeIds ?? []),
          ].filter((x): x is Id<'edges'> => !!x),
        });
      return json({
        content: out.content,
        contentType: fetched.contentType ?? 'text/plain',
      });
    } catch (err) {
      console.error(
        `[subscription] content fetch failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      return errorJson('content.unavailable', 'Could not load the configuration right now.', 502);
    }
  }),
});

// FCP-fronted subscription URL (the evade delivery path): the member's proxy app
// fetches its config from THIS origin instead of the backend backend, so the backend
// origin is never exposed and we gain a cache/control point. PUBLIC + unauthenticated
// — possession of the 128-bit `subToken` IS the capability, exactly like the backend
// subscription URL it replaces (a proxy app can't do the HPKE reveal-leg). A small
// per-subscription TTL cache (keyed by User-Agent, since Remnawave formats config by
// UA) absorbs the app's periodic re-polls. NOTE: this necessarily serves data-plane
// config over the FCP edge in plaintext for evade users; privacy users never receive
// this URL (the client hides it) and use the sealed /subscription/content copy path.
// Every answer is counted for the status page (countedHttpAction).
http.route({
  pathPrefix: '/api/v1/sub/',
  method: 'GET',
  handler: countedHttpAction(async (ctx, req, track) => {
    // Caddy hands the token over in a header so it never names a log line
    // (lib/subTokenRequest.ts); the path is the fallback without Caddy.
    const token = subTokenOf(req);
    if (!token) return errorJson('not_found', 'Not found', 404);
    // DoS hygiene: a lenient per-IP throttle (the cache absorbs normal polling; the
    // token is the real access control). Skip when the IP can't be resolved,
    // and let the request through when the counter itself fails (concurrent
    // fetches from one IP contending for the same row): see throttleFailOpen.
    const ip = resolveClientIp(req);
    if (ip) {
      const subject = await ipHashSubject(ip);
      const rl = await throttleFailOpen('subscription.fetch', () =>
        ctx.runMutation(internal.rateLimits.enforce, { policyKey: 'subscription.fetch', subject }),
      );
      if (rl && !rl.allowed) {
        return new Response('Too Many Requests', {
          status: 429,
          headers: {
            'retry-after': String(Math.ceil((rl.retryAfterMs ?? 1000) / 1000)),
            // Never let a shared cache serve this to a different client/token.
            'cache-control': 'private, no-store',
            vary: 'user-agent',
          },
        });
      }
    }
    // Truncate the UA: it's the cache key, so an unbounded UA is an unbounded
    // cache-bypass amplification vector (each distinct UA = a live backend
    // fetch). 256 chars covers every real proxy-app UA. (Review B-F1.)
    const ua = (req.headers.get('user-agent') ?? '').slice(0, 256);
    const notFound = () =>
      json({ error: { code: 'not_found', message: 'Not found' } }, 404, {
        'cache-control': 'private, no-store',
        vary: 'user-agent',
      });
    // The key the token names: one cheap read before the per-token throttle.
    const subscriptionId = await ctx.runQuery(internal.deliveryContext.keyForToken, {
      subToken: token,
    });
    if (!subscriptionId) return notFound();
    // Per-TOKEN bucket (Review B-F1): bounds UA-rotating cache-bypass
    // amplification and HWID device-stuffing per leaked/shared token — the
    // per-IP bucket above can't (the holder rotates IPs). Enforced only for a
    // VALID token (after the lookup) so garbage tokens neither fill buckets
    // nor get a validity-revealing 429. The subject is a short token PREFIX
    // (ephemeral rate-limit row, swept daily) — never the full capability.
    // Fail open when the counter itself fails (one token's devices fetching
    // at the same moment contend for its row): see throttleFailOpen.
    const tokenRl = await throttleFailOpen('subscription.fetch.token', () =>
      ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'subscription.fetch.token',
        subject: `sub:${token.slice(0, 8)}`,
      }),
    );
    if (tokenRl && !tokenRl.allowed) {
      return new Response('Too Many Requests', {
        status: 429,
        headers: {
          'retry-after': String(Math.ceil((tokenRl.retryAfterMs ?? 1000) / 1000)),
          'cache-control': 'private, no-store',
          vary: 'user-agent',
        },
      });
    }
    // Everything a cache hit needs, in ONE query (convex/deliveryContext.ts),
    // built only for a request the throttles let through: the row, the
    // answer's hints, the HWID switch, this UA's cached body, the country and
    // place contexts, the address lane, the member-facing names and (only for
    // a body holding Hysteria entries) the pins.
    const xHwid = req.headers.get('x-hwid');
    const dc = await ctx.runQuery(internal.deliveryContext.forKey, {
      subscriptionId,
      subToken: token,
      ua,
      hwidHeader: !!xHwid && xHwid.length <= 256,
    });
    // The token left the key in between (a re-issue): as if never found.
    if (!dc) return notFound();
    const { sub, hints, lane } = dc;
    track.server = sub.backendServerId ?? null;

    const now = Date.now();
    // Which app this is, as a coarse id, for the account page's line about
    // apps that never refresh by themselves (convex/appsSeen.ts): scheduled
    // only when the row says it is due, never the User-Agent itself.
    await noteSubscriptionApp(ctx, sub, ua, now);
    // The validator the app holds, if any: a matching answer is a 304.
    const ifNoneMatch = req.headers.get('if-none-match');
    // A cached or stale body passes the Hysteria guard again
    // (lib/hysteriaGuard.ts) against the pins the backend serves NOW: a node
    // whose certificate changed since it was cached must not keep handing out
    // an entry pinned to the old one. A body it cannot repair is refused. Then
    // member-facing names (docs/privacy.md) under the current settings, and
    // the REALITY key share Mihomo must ask for (lib/realityKeyShares.ts). A
    // fetched body is finished before it is cached; a cached or stale one is
    // finished again when served, since it may predate a rename or this release
    // (a finished body comes back as it was, so this is a no-op otherwise).
    const memberServed = async <T extends { content: string }>(
      entry: T,
    ): Promise<{ entry: T } | { refuse: string }> => {
      const guarded = await guardBody(ctx, entry.content, sub.backendServerId, dc.pins);
      if (guarded.kind === 'refuse') return { refuse: guarded.reason };
      return { entry: { ...entry, content: finishMemberBody(guarded.content, dc.naming, ua) } };
    };
    // HWID headers are forwarded ONLY when device-limit enforcement is on
    // (Review B-F1): with the master toggle off FCP never sends a backend-side
    // hwidDeviceLimit, so forwarding would only REGISTER arbitrary devices
    // backend-side (the stuffing vector) with zero enforcement benefit. Values
    // are length-capped like the member device-revoke route.
    const hwidHeaders: Record<string, string> = {};
    if (dc.hwidEnabled) {
      for (const h of ['x-hwid', 'x-device-os', 'x-ver-os', 'x-device-model']) {
        const val = req.headers.get(h);
        if (val && val.length <= 256) hwidHeaders[h] = val;
      }
    }
    const hasHwid = 'x-hwid' in hwidHeaders;
    // This UA's cached body (subscriptionBodies), none for a device-bound
    // request (never cached; the context read none for it either).
    const cached = hasHwid ? [] : servableEntries(parseEntries(dc.entries));
    // Edge-required delivery (docs/edges.md): the cache token for this key's
    // resolved place (`<bindingVersion>:<epoch>` while an origin covers it, null
    // otherwise), compared against the token stored on the entry. Only bodies
    // that PASSED the delivery policy are ever cached, so a hit is safe. The
    // same read answers whether names are judged per country at that place.
    // Where the member is, for server-name selection (lib/memberCountry.ts),
    // decided by the function the raw-config view uses too
    // (lib/subscriptionDelivery.ts `locateMember`, here over the contexts
    // already read): nothing for a key that is not freedom-family; else their
    // own answer; else, with detection on, the STORED guess, which this
    // request's CDN country may set or refresh first (a reading from one of
    // FCP's own exits only keeps it alive; the client address never leaves
    // that function). A stored country keys the cache (`source: 'override'`).
    // With detection off the CDN country shapes this one response and is kept
    // nowhere: not cached, served `private, no-store` (lib/edges/sni/country.ts).
    const place: DeliverySubscription = {
      subscriptionId: sub._id,
      backendServerId: sub.backendServerId ?? null,
      pinnedNode: sub.pinnedNode ?? null,
      sniRegion: sub.sniRegion,
      regionSeenCountry: sub.regionSeenCountry,
      regionSeenFirstAt: sub.regionSeenFirstAt,
      regionSeenAt: sub.regionSeenAt,
      regionNextCountry: sub.regionNextCountry,
      regionNextAt: sub.regionNextAt,
      countryRev: sub.countryRev ?? 0,
      deliveryRev: sub.deliveryRev ?? 0,
    };
    const location = await locateMemberWith(ctx, place, req, {
      country: dc.country,
      place: dc.place,
    });
    // A body served from the cache is recorded only when something is due
    // (lib/deliveryStamp.ts, the plan `markDelivered` applies): judged here on
    // the row the context read, so most polls call no mutation at all. A
    // request whose reading just moved the row's country fields always asks
    // (the write may have changed what the plan reads).
    const noted = !sameCountryFields(location.fields, place);
    const recordServed = async (entry: SubCacheEntry) => {
      const facts = {
        contentAt: entry.at,
        renderedEpoch: entry.renderedEpoch ?? null,
        render: entry.render ?? null,
        deliveryRev: place.deliveryRev,
        lane,
      };
      if (!noted) {
        const at = Date.now();
        const plan = planDelivery(sub, facts, at, {
          laneNow: lane,
          storedCountry: needsStoredCountry(sub, facts)
            ? storedCountry(sub, dc.country.cfg, dc.country.listed, at)
            : undefined,
        });
        if (nothingDue(plan)) return;
      }
      await ctx.runMutation(internal.subscriptions.markDelivered, {
        subscriptionId: sub._id,
        ...facts,
      });
    };
    const { edgeToken, sensitive, located } = location;
    const useCache = cacheIsServable(located.source, sensitive);
    // An entry answers THIS request only for this UA's format, under the current
    // edge token, for the same stored country and the same address lane; and
    // never once a proof inside it has lapsed.
    const servesHere = (e: SubCacheEntry): boolean =>
      e.ua === ua &&
      (e.relay ?? null) === edgeToken &&
      (e.region ?? null) === (located.source === 'override' ? located.where.country : null) &&
      (e.lane ?? null) === lane &&
      withinValidity(e.validUntil, subscriptionNow());
    const fresh = useCache
      ? cached.find((e) => servesHere(e) && now - e.at < SUBSCRIPTION_CACHE_TTL_MS)
      : undefined;
    if (fresh) {
      const served = await memberServed(fresh);
      if ('refuse' in served) return unavailableResponse(served.refuse);
      // Cache hit: the served body was generated at the entry's fetch time and
      // rendered against the entry's epoch token.
      await recordServed(fresh);
      // fresh + same format → cache hit
      return (await subscriptionResponse(served.entry, { hints, ifNoneMatch, profile: dc.profile }))
        .response;
    }
    // Revalidation fast path: a conditional request whose body is still cached
    // under the CURRENT edge token gets its 304 from that entry, with no panel
    // fetch and no render, for up to SUBSCRIPTION_REVALIDATE_MS. A moved token
    // leaves no such entry, so a rotation always takes the full path below.
    if (ifNoneMatch && useCache) {
      const held = cached.find((e) => servesHere(e) && now - e.at < SUBSCRIPTION_REVALIDATE_MS);
      const served = held ? await memberServed(held) : null;
      // A held body the guard refuses takes the full path below.
      if (held && served && 'entry' in served) {
        const answer = await subscriptionResponse(served.entry, {
          hints,
          ifNoneMatch,
          profile: dc.profile,
        });
        if (answer.notModified) {
          await recordServed(held);
          return answer.response;
        }
      }
    }
    // Last-resort fallback MUST match this UA — never serve another client's
    // format (the same invariant the fresh path enforces). (Review #11.)
    // …and its edge-render token must still be current: a body rendered before
    // a rotation/burn/unpublish carries a removed edge and must never be served
    // as a fallback, however long the backend stays down.
    // (`servesHere` is judged again when the fallback is used: a proof can lapse
    // while the backend is being asked.)
    const stale = (useCache ? cached.find(servesHere) : null) ?? null;
    try {
      const fetched = await ctx.runAction(internal.backends.fetchSubscriptionContent, {
        backend: sub.backend,
        backendServerId: sub.backendServerId ?? undefined,
        backendShortId: sub.backendShortId,
        subscriptionUrl: sub.subscriptionUrl,
        userAgent: ua || undefined,
        excludeNode: sub.excludeNode,
        ...(hasHwid ? { hwidHeaders } : {}),
      });
      // Decide, render and relabel through the one helper every route uses
      // (lib/subscriptionDelivery.ts): the policy is judged against the place
      // the body ACTUALLY resolved to (the node it was pinned to, else the whole
      // server), after the fetch. A place no origin covers passes through; a
      // covered place gets a rendered body that passed every check or a 503
      // (it keeps the client's last config; an empty 200 would wipe it), never
      // the origin body. Refusals are counted inside.
      const out = await deliverBody(ctx, { sub: place, fetched, ua, location, now, notices: true });
      if (out.kind === 'refuse') return unavailableResponse(out.reason);
      // The app got no connection because it cannot speak the mode: a small
      // config of its own format whose only entries say so (lib/appNotice.ts).
      // Never cached and never stamped as a delivery (it carries no edge); the
      // key records that an app got it, for the account page's hint.
      if (out.kind === 'notice') {
        const content = await appNoticeContent(ctx, {
          sub,
          notice: out.notice,
          replaced: fetched.content,
          now,
        });
        return (
          await subscriptionResponse(
            { content, contentType: fetched.contentType ?? 'text/plain', headers: fetched.headers },
            { hwid: true, hints, ifNoneMatch, profile: dc.profile },
          )
        ).response;
      }
      // Where the member was located for THIS body (its node may not be the
      // stored pin): what the entry's region and its cacheability follow.
      const at = out.location;
      const {
        content,
        relay,
        renderedEpoch,
        validUntil,
        placeholder,
        render: renderSnapshot,
      } = out;
      const entry: SubCacheEntry = {
        v: SUBSCRIPTION_CACHE_FORMAT,
        content,
        contentType: fetched.contentType ?? 'text/plain',
        headers: fetched.headers,
        ua,
        at: now,
        relay,
        renderedEpoch,
        validUntil,
        render: renderSnapshot,
        // Only ever the member's OWN answer; an inferred country is not cached at all.
        ...(at.located.source === 'override' ? { region: at.located.where.country } : {}),
        lane,
      };
      // Don't cache an hwid'd response — the next device (different hwid, same
      // UA) must reach the backend too, for its own registration + enforcement.
      // A bundle key's body short of a mode is not cached (`uncached`).
      const cacheable =
        bodyIsCacheable(at.located.source, at.sensitive) && !placeholder && !out.uncached;
      if (!hasHwid && cacheable) {
        await ctx.runMutation(internal.subscriptions.writeContentCache, {
          subscriptionId: sub._id,
          entry: JSON.stringify(entry),
          // A key that moved in place meanwhile (a mode or server switch)
          // never gets this body back: it is the old placement's. The entry
          // carries the lane it was rendered for, judged again there.
          deliveryRev: place.deliveryRev,
        });
      }
      // Every successful delivery is stamped (miss AND hwid'd path) — the
      // origin layer reads it as "has this key seen post-rotation content", and
      // the epoch it was rendered against as "has it seen the current pool".
      await ctx.runMutation(internal.subscriptions.markDelivered, {
        subscriptionId: sub._id,
        contentAt: now,
        renderedEpoch,
        render: renderSnapshot,
        deliveryRev: place.deliveryRev,
        lane,
        ...(out.otherEdgeIds?.length ? { otherEdgeIds: out.otherEdgeIds } : {}),
      });
      // hwid'd → `private, no-store` (device-specific); otherwise public + Vary: UA.
      // An inferred country shaped this body: it is this member's, here, now.
      return (
        await subscriptionResponse(entry, {
          hwid: hasHwid || !cacheable,
          hints,
          ifNoneMatch,
          profile: dc.profile,
        })
      ).response;
    } catch (err) {
      // A HWID rejection (backend 404 for a device-limited key fetched without a
      // valid x-hwid) is authoritative — pass 404 through, and never serve a
      // stale body for it (that would defeat the device limit).
      if (
        err instanceof ConvexError &&
        (err.data as { code?: string })?.code === 'subscription.device_rejected'
      ) {
        return new Response(
          'Device limit reached, or your app must send a device identifier (HWID).',
          // Heuristically cacheable to a shared cache — pin it private/no-store
          // so a later legitimate device poll isn't served a cached rejection.
          { status: 404, headers: { 'cache-control': 'private, no-store', vary: 'user-agent' } },
        );
      }
      // Backend blip: serve the last-known content FOR THIS UA rather than break
      // the member's client; only fail hard when nothing is cached for it.
      if (stale && servesHere(stale)) {
        const served = await memberServed(stale);
        if ('refuse' in served) return unavailableResponse(served.refuse);
        await recordServed(stale);
        return (
          await subscriptionResponse(served.entry, { hints, ifNoneMatch, profile: dc.profile })
        ).response;
      }
      console.error(
        `[subscription] fronted fetch failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      return new Response('Subscription temporarily unavailable', {
        status: 502,
        headers: { 'cache-control': 'private, no-store', vary: 'user-agent' },
      });
    }
  }),
});

http.route({
  path: '/api/v1/account/regenerate',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    // Optional node-location pick for this issuance: a location code persists
    // the preference, 'auto' (or null) clears it back to automatic, absent
    // keeps the stored preference. Validated against the live catalog so a
    // typo'd/unknown code is a 400, not a silently-ignored filter.
    const body = await readJson<{
      location?: string | null;
      confirm?: boolean;
      region?: string | null;
    }>(req);
    // Re-issuing destroys the current key after a 24h grace — require the
    // explicit confirm gate (the contract declares it; enforce it like
    // /switch-backend and /switch-mode do).
    if (body.confirm !== true) return errorJson('validation', 'confirm:true required', 400);
    let location: string | null | undefined;
    if (body.location !== undefined) {
      if (body.location === null || body.location === 'auto') {
        location = null;
      } else if (typeof body.location === 'string') {
        const locations = await ctx.runQuery(internal.backendServers.listLocations, {});
        if (!locations.some((l) => l.code === body.location)) {
          return errorJson('validation', 'unknown location', 400);
        }
        location = body.location;
      } else {
        return errorJson('validation', 'location must be a string or null', 400);
      }
    }
    // Tier access (lib/locationAccess.ts): a members-only location, or a
    // location change on a tier that keeps its first pick, is refused before
    // anything is spent. Judged on the effective pick (absent = the stored one).
    if (location !== undefined) {
      const refusal = await ctx.runQuery(internal.account.locationChoiceCheck, {
        userId: member.userId,
        location,
      });
      if (refusal) return errorJson(refusal.code, refusal.message, refusal.status);
    }
    // The member's answer given with the first key (sign-up): sealed only.
    const answer = await takeRegionAnswer(ctx, req, member.userId, body.region);
    if (answer.kind === 'refused') return answer.response;
    const region = answer.kind === 'answer' ? answer.region : undefined;
    const res = await withIssuanceSaga(
      ctx,
      member.userId,
      'account.regenerate',
      async (requestId) => {
        const geoCountry = region ? null : resolveCountry(req);
        const result = await ctx.runAction(internal.account.regenerate, {
          userId: member.userId,
          requestId,
          location,
          region,
          ...(geoCountry ? { geoCountry } : {}),
        });
        const { regionApplied: _applied, ...rest } = result;
        return json(rest);
      },
    );
    // Only an answer that landed counts against the day's allowance. Judged by
    // what the member's current key holds now, not by whether the request
    // finished: a step that fails after the key was committed keeps the charge.
    if (answer.kind === 'answer' && answer.counted) {
      const now = await ctx.runQuery(internal.memberCountry.answerCheck, {
        userId: member.userId,
        region: answer.region,
      });
      if (now.currentChoice !== answer.region) await releaseCountryChange(ctx, member.userId);
    }
    return res;
  }),
});

// Live-ish status of the node the member's config is homed to — lets a member
// tell "the node is up but my network filters it" from an actual outage. The
// SPA polls this (~30s); the server refreshes the shared per-instance snapshot
// at most once per minute (stampede-guarded), so polling cost is bounded by the
// instance count, not the member count. Non-secret (an online bit + display
// labels); unsealed (TLS + PoP), rate-limited per user.
http.route({
  path: '/api/v1/account/node-status',
  method: 'GET',
  handler: guard(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    // Polling hygiene; fails open when the counter itself fails (throttleFailOpen).
    const rl = await throttleFailOpen('account.node-status', () =>
      ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'account.node-status',
        subject: member.userId,
      }),
    );
    if (rl && !rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    return json(await ctx.runAction(internal.account.getNodeStatus, { userId: member.userId }));
  }),
});

http.route({
  path: '/api/v1/account/switch-backend',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ backend?: BackendId; confirm?: boolean }>(req);
    if (!isBackendId(body.backend)) {
      return errorJson('validation', 'backend must be "remnawave" or "outline"', 400);
    }
    if (body.confirm !== true) return errorJson('validation', 'confirm:true required', 400);
    const target = body.backend;
    return withIssuanceSaga(ctx, member.userId, 'account.switch-backend', async (requestId) => {
      const result = await ctx.runAction(internal.account.switchBackend, {
        userId: member.userId,
        target,
        requestId,
      });
      return sagaResult(result);
    });
  }),
});

/**
 * A NEW country chosen today counts against `account.country.day` (each one is
 * handed that country's own addresses: docs/edges.md "Addresses only for some
 * countries"). Clearing it, the opt-out and the same country again are free.
 * Returns the refusal, or null when the change may go ahead (`counted` then
 * says whether it used one of the day's changes, to release on failure).
 */
async function countCountryChange(
  ctx: ActionCtx,
  userId: Id<'users'>,
  next: string | null,
  current: string | null,
): Promise<{ refused: Response | null; counted: boolean }> {
  if (!next || next === 'ZZ' || next === current) return { refused: null, counted: false };
  const day = await ctx.runMutation(internal.rateLimits.enforce, {
    policyKey: 'account.country.day',
    subject: userId,
  });
  if (!day.allowed)
    return {
      refused: errorJson(
        'rate_limit.country_day',
        'You can change your country a few times a day. Try again later.',
        429,
        { retryAfterMs: day.retryAfterMs },
      ),
      counted: false,
    };
  return { refused: null, counted: true };
}

async function releaseCountryChange(ctx: ActionCtx, userId: Id<'users'>): Promise<void> {
  await ctx.runMutation(internal.rateLimits.release, {
    policyKey: 'account.country.day',
    subject: userId,
  });
}

/**
 * The member's answer to "Where are you connecting from?" riding a route other
 * than the account card: the first key's `region` (regenerate) or a mirror's.
 * Absent: nothing. Present: refused in plaintext (a member's country never
 * crosses the CDN in the clear, docs/privacy.md), refused unless it is a listed
 * country or `ZZ`, and a new country is counted like the card's.
 */
async function takeRegionAnswer(
  ctx: ActionCtx,
  req: Request,
  userId: Id<'users'>,
  raw: unknown,
): Promise<
  | { kind: 'none' }
  | { kind: 'refused'; response: Response }
  | { kind: 'answer'; region: string; counted: boolean; previous: string | null }
> {
  if (raw === undefined || raw === null) return { kind: 'none' };
  if (!requestWasSealed(req)) return { kind: 'refused', response: sealedRequiredResponse() };
  if (typeof raw !== 'string' || !/^[A-Za-z]{2}$/.test(raw.trim()))
    return { kind: 'refused', response: errorJson('validation', 'unknown region', 400) };
  const region = raw.trim().toUpperCase();
  const check = await ctx.runQuery(internal.memberCountry.answerCheck, { userId, region });
  if (!check.valid)
    return { kind: 'refused', response: errorJson('validation', 'unknown region', 400) };
  const { refused, counted } = await countCountryChange(ctx, userId, region, check.currentChoice);
  if (refused) return { kind: 'refused', response: refused };
  return { kind: 'answer', region, counted, previous: check.currentChoice };
}

// "Where are you connecting from?" (lib/memberCountry.ts, docs/privacy.md): the
// member's answer (a country on the censored-country list, `ZZ` "Somewhere
// else", or Automatic) and, on Automatic with detection on, the country guessed
// from the CDN. Freedom-family keys only. Both routes are SEALED and refuse
// plaintext (the `required` seal policy), so neither the choice nor the guess
// crosses the CDN in the clear; a caller that cannot seal (a token) is refused.
http.route({
  path: '/api/v1/account/connection-region',
  method: 'GET',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    // Sign-up, before the first key: `?mode=` judges the question for the mode
    // the member picked (ignored once a key exists).
    const mode = new URL(req.url).searchParams.get('mode');
    return json(await regionView(ctx, member.userId, mode && mode.length <= 64 ? mode : undefined));
  }),
});

/**
 * The sealed region view, with the one-time exit suggestion (docs/edges.md
 * "Exit location by country"): the label of the exit location of the member's
 * own country choice while their key is elsewhere. Only ever sealed, like the
 * choice it follows from.
 */
async function regionView(ctx: ActionCtx, userId: Id<'users'>, modeSlug?: string) {
  const view = await ctx.runQuery(internal.memberCountry.memberView, { userId, modeSlug });
  const offer = await ctx.runQuery(internal.countryExits.memberExit, { userId });
  // Sign-up (`?mode=`, before the first key): what each answer would suggest,
  // so the page re-runs the mode and location suggestion on a pick.
  const suggestions =
    modeSlug !== undefined && view.options.length > 0
      ? await ctx.runQuery(internal.censoredCountries.suggestionsForCountries, {
          userId,
          countries: [...view.options, 'ZZ'],
        })
      : {};
  return { ...view, exit: offer ? { label: offer.label } : null, suggestions };
}

http.route({
  path: '/api/v1/account/connection-region',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.connection-region',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    const body = await readJson<{ region?: string | null }>(req);
    const region = typeof body.region === 'string' && body.region.length <= 2 ? body.region : null;
    if (body.region !== null && body.region !== undefined && region === null)
      return errorJson('validation', 'unknown region', 400);
    // Choosing another country a few times a day at most (`countCountryChange`).
    const next = region ? region.trim().toUpperCase() : null;
    let counted = false;
    if (next && next !== 'ZZ') {
      const before = await ctx.runQuery(internal.memberCountry.memberView, {
        userId: member.userId,
      });
      const day = await countCountryChange(ctx, member.userId, next, before.choice);
      if (day.refused) return day.refused;
      counted = day.counted;
    }
    try {
      try {
        await ctx.runMutation(internal.memberCountry.setChoice, { userId: member.userId, region });
      } catch (err) {
        // Only a change that lands counts against the day's allowance.
        if (counted) await releaseCountryChange(ctx, member.userId);
        throw err;
      }
      return json(await regionView(ctx, member.userId));
    } catch (err) {
      // Only the mutation's own refusal is the member's mistake; anything else
      // (a write conflict, a fault) is the server's and is reported as such.
      if (err instanceof ConvexError && (err.data as { code?: string }).code === 'validation')
        return errorJson(
          'validation',
          (err.data as { message?: string }).message ?? 'unknown region',
          400,
        );
      throw err;
    }
  }),
});

// The member's own profile settings (the account page's "Advanced settings",
// lib/profileSettings.ts): applied to every configuration their apps fetch from
// the next fetch on. The body names every setting, as the member wants it. Not
// sealed: a setting says how the member's device resolves names, nothing of
// where they are or who they are.
http.route({
  path: '/api/v1/account/profile-settings',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.profile-settings',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    const body = await readJson<{ ownResolver?: unknown }>(req);
    if (typeof body.ownResolver !== 'boolean')
      return errorJson('validation', 'ownResolver must be true or false', 400);
    const profileSettings = await ctx.runMutation(internal.profileSettings.setForUser, {
      userId: member.userId,
      ownResolver: body.ownResolver,
    });
    return json({ profileSettings });
  }),
});

// Set the member's connection mode WITHOUT re-issuing — used at sign-up, before
// the first key exists, so that first key is issued into the chosen mode's
// placement. A member who already HAS a key changes it via /switch-mode (which
// re-issues); this plain set only records the preference. Not sealed (the mode
// id is not a secret). The id is validated against the live mode catalog.
http.route({
  path: '/api/v1/account/connection-mode',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ modeId?: string }>(req);
    const modeId = typeof body.modeId === 'string' ? body.modeId : '';
    if (!modeId || modeId.length > 64) {
      return errorJson('validation', 'unknown connection mode', 400);
    }
    // Validated per-(mode, MEMBER's backend) against the live catalog — the
    // same gate switch-mode applies (enabled + applicable + bound where the
    // backend has a placement concept), with the WS1 bring-up allowance so
    // signup can still record an enabled mode on an all-unbound deploy. The
    // old cross-backend `bound` check let a disabled-but-pooled mode (or a
    // wrong-backend mode) be persisted, and wrongly refused a placement-less
    // backend's own modes whenever any Remnawave pool was bound.
    const verdict = await ctx.runQuery(internal.connectionModes.validateMemberChoice, {
      userId: member.userId,
      modeId,
    });
    if (!verdict.ok) {
      return verdict.code === 'unavailable'
        ? errorJson('validation', 'This connection mode is not available yet.', 400)
        : errorJson('validation', 'unknown connection mode', 400);
    }
    const result = await ctx.runMutation(internal.account.setInitialMode, {
      userId: member.userId,
      modeId: verdict.modeId,
    });
    if (result === 'issuing')
      return errorJson('issuance.in_progress', 'Another change is already in progress.', 409);
    if (result === 'active')
      return errorJson('validation', 'Use the mode switch for an existing key.', 409);
    return json({ ok: true, modeId: verdict.modeId });
  }),
});

// Switch the member's connection mode (transport) within the same backend. Same
// saga shape as switch-backend (re-issue + tombstone); the reveal leg is sealed
// (SEALED_ROUTES) since the response carries the new subscription URL.
http.route({
  path: '/api/v1/account/switch-mode',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ modeId?: string; confirm?: boolean; keepUnsealedUrls?: boolean }>(
      req,
    );
    // Cheap shape check only — account.switchMode validates against the live
    // catalog and is the single authority (a second DB read here buys nothing).
    if (typeof body.modeId !== 'string' || !body.modeId || body.modeId.length > 64) {
      return errorJson('validation', 'unknown connection mode', 400);
    }
    if (body.confirm !== true) return errorJson('validation', 'confirm:true required', 400);
    const target = body.modeId;
    return withIssuanceSaga(ctx, member.userId, 'account.switch-mode', async (requestId) => {
      const result = await ctx.runAction(internal.account.switchMode, {
        userId: member.userId,
        target,
        keepUnsealedUrls: body.keepUnsealedUrls === true,
        requestId,
      });
      return sagaResult(result);
    });
  }),
});

// Move the member's key to a different server WITHOUT changing their connection
// mode. Same saga shape as switch-mode (the fallback leg re-issues), and sealed
// because that leg's response carries a subscription URL.
http.route({
  path: '/api/v1/account/switch-server',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ reason?: string; confirm?: boolean; telemetry?: unknown }>(req);
    // A closed set keeps the diagnostic reason suitable for aggregation.
    if (!isSwitchServerReason(body.reason)) {
      return errorJson('validation', 'unknown reason', 400);
    }
    if (body.confirm !== true) return errorJson('validation', 'confirm:true required', 400);
    const reason = body.reason;
    // Optional consented telemetry (absent/null = declined): sanitize the
    // member-edited values + capture what the CDN edge detected, both narrowed
    // to what the deployment's diagnostics config actually collects. Consent
    // gates BOTH halves - declining promises a reason-only event, so the
    // edge-detected values are not even read without a consented payload.
    const diagCfg = await ctx.runQuery(internal.issueReports.getConfig, {});
    const telemetry = sanitizeSubmitted(diagCfg, body.telemetry);
    const detected = telemetry
      ? detectedFromHeaders(diagCfg, req)
      : { country: null, city: null, asn: null };
    return withIssuanceSaga(ctx, member.userId, 'account.switch-server', async (requestId) => {
      const result = await ctx.runAction(internal.account.switchServer, {
        userId: member.userId,
        reason,
        telemetry: telemetry ?? undefined,
        detected,
        requestId,
      });
      // switchServer answers ok:false only where the key stayed put (nowhere
      // else to go, unsupported, mode unavailable, placement still resolving).
      if (!result.ok) await releaseIssuanceUnits(ctx, member.userId, 'account.switch-server');
      return sagaResult(result);
    });
  }),
});

// "Switch location": move the key to another location, keeping the member's
// link (account.switchLocation). Same saga shape and sealing as switch-server.
http.route({
  path: '/api/v1/account/switch-location',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ location?: unknown; confirm?: boolean }>(req);
    if (body.confirm !== true) return errorJson('validation', 'confirm:true required', 400);
    if (
      typeof body.location !== 'string' ||
      body.location.length === 0 ||
      body.location.length > 32
    )
      return errorJson('validation', 'location must be a location code', 400);
    const location = body.location;
    // Refused moves (members only, same place) cost nothing: judged first.
    const refusal = await ctx.runQuery(internal.account.locationChoiceCheck, {
      userId: member.userId,
      location,
    });
    if (refusal) return errorJson(refusal.code, refusal.message, refusal.status);
    return withIssuanceSaga(ctx, member.userId, 'account.switch-location', async (requestId) => {
      const result = await ctx.runAction(internal.account.switchLocation, {
        userId: member.userId,
        location,
        requestId,
      });
      if (!result.ok) await releaseIssuanceUnits(ctx, member.userId, 'account.switch-location');
      return sagaResult(result);
    });
  }),
});

// The account page's one-time move to the exit location of the member's own
// country choice (docs/edges.md "Exit location by country"). The server picks
// the location itself; the key moves like a server switch (same rate limits,
// sealed because the response carries a subscription URL), and the member
// stays on Automatic.
http.route({
  path: '/api/v1/account/move-to-exit',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ confirm?: boolean }>(req);
    if (body.confirm !== true) return errorJson('validation', 'confirm:true required', 400);
    return withIssuanceSaga(ctx, member.userId, 'account.switch-server', async (requestId) => {
      const result = await ctx.runAction(internal.account.moveToCountryExit, {
        userId: member.userId,
        requestId,
      });
      // ok:false only where the key stayed put (nothing offered, or not now).
      if (!result.ok) await releaseIssuanceUnits(ctx, member.userId, 'account.switch-server');
      return sagaResult(result);
    });
  }),
});

// Member reports a connection problem: records the reason (+ optional consented
// network context into the UNLINKED telemetry table) and changes NOTHING about
// their key. Rate-limited per member so one frustrated user can't skew trends.
http.route({
  path: '/api/v1/account/report-issue',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.report-issue',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many reports. Please wait and try again.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    // Reason enum + consented telemetry only. Free text is NOT accepted (the
    // former `detail` field was retired 2026-09-15; a stale SPA bundle that
    // still sends it is ignored, not rejected) — members who need to say more
    // are pointed at the operator's support email in the dialog.
    const body = await readJson<{
      reason?: string;
      telemetry?: unknown;
      connection?: unknown;
      connectionEntry?: unknown;
    }>(req);
    if (!isReportIssueReason(body.reason)) {
      return errorJson('validation', 'unknown reason', 400);
    }
    // Origin detector dedupe mark: HMAC(pepper, member). Time-independent — the
    // mark row's own expiry (first report + detector window) is the sliding
    // window, so a report either side of an aligned bucket edge cannot count
    // twice. The member id never reaches the mark row or the telemetry row.
    // No pepper configured → no key → the mutation fails CLOSED (weight 0).
    const markKey = await relayReportMarkKey(member.userId);
    const diagCfg = await ctx.runQuery(internal.issueReports.getConfig, {});
    const telemetry = sanitizeSubmitted(diagCfg, body.telemetry);
    // Same consent gate as switch-server: no consented payload, no header reads.
    const detected = telemetry
      ? detectedFromHeaders(diagCfg, req)
      : { country: null, city: null, asn: null };
    const result = await ctx.runMutation(internal.issueReports.reportIssue, {
      userId: member.userId,
      reason: body.reason,
      country: telemetry?.country ?? null,
      city: telemetry?.city ?? null,
      asn: telemetry?.asn ?? null,
      detectedCountry: detected.country,
      detectedCity: detected.city,
      detectedAsn: detected.asn,
      connectionChoice: sanitizeConnectionChoice(body.connection),
      connectionEntry: sanitizeConnectionEntry(body.connectionEntry),
      markKey,
    });
    return json(result);
  }),
});

// What the telemetry consent block should offer + prefill: which fields this
// deployment collects, and the CDN edge's current view of the member's network
// (their VPN exit when they browse through the key - which is exactly why the
// values are member-editable before sending).
http.route({
  path: '/api/v1/account/telemetry-context',
  method: 'GET',
  handler: guard(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    // A cached client that submits plaintext must not offer to collect details.
    // This capability hint controls the form only. The POST routes enforce sealing.
    if (new URL(req.url).searchParams.get('submission') !== 'hpke') {
      return json({
        enabled: false,
        fields: { country: false, city: false, asn: false },
        detected: { country: null, city: null, asn: null },
      });
    }
    const diagCfg = await ctx.runQuery(internal.issueReports.getConfig, {});
    const detected = detectedFromHeaders(diagCfg, req);
    return json({
      enabled: diagCfg.enabled,
      fields: {
        country: diagCfg.enabled && diagCfg.collectCountry,
        city: diagCfg.enabled && diagCfg.collectCity,
        asn: diagCfg.enabled && diagCfg.collectAsn,
      },
      detected,
    });
  }),
});

function recentMemberSessionRequired(): Response {
  return errorJson(
    'auth.reauthentication_required',
    'Sign in again to manage account credentials.',
    401,
  );
}

http.route({
  path: '/api/v1/account/account-id/rotate',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, { recentSession: true });
    if (!member?.sid) return recentMemberSessionRequired();
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.rotate',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson(
        'rate_limit.exceeded',
        'Too many rotations. Please wait and try again.',
        429,
        { retryAfterMs: rl.retryAfterMs },
      );
    }
    try {
      return json(
        await ctx.runAction(internal.auth.rotateAccountId, {
          userId: member.userId,
          requestId: newRequestId(),
          keepSid: member.sid,
        }),
      );
    } catch (err) {
      return convexError(err);
    }
  }),
});

// Delete the member's own account (convex/accountDeletion.ts, docs/privacy.md §
// "Deleting an account"): the FCP account, the backend users, the S3 mirrors and
// every row tied to it. As deliberate as rotating the account number: a member
// session signed in within the last few minutes (never a token, so a delegated
// token cannot delete the account it acts for), PoP-signed, a fixed confirm
// string the SPA sends only after the member typed the confirm word, and an
// explicit acknowledgement when a paid membership is still current. The account
// is locked and signed out in this request; the backend work then runs (and is
// retried) in the background, before any local row is removed.
//
// Intentionally UNSEALED (no envelope.ts policy entry; `sealed()` passes the
// plaintext through): the body is the fixed confirm string and a boolean, the
// answer `{ ok }` or an error code. Listed in convex/sealedRoutePolicy.test.ts.
http.route({
  path: '/api/v1/account/delete',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, { recentSession: true });
    if (!member?.sid) return recentMemberSessionRequired();
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.delete',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson(
        'rate_limit.exceeded',
        'Too many attempts. Please wait and try again.',
        429,
        {
          retryAfterMs: rl.retryAfterMs,
        },
      );
    }
    const parsed = parseAccountDeleteRequest(await readJson<unknown>(req));
    if (!parsed) {
      return errorJson('validation', 'Confirm the deletion to continue.', 400);
    }
    const result = await ctx.runMutation(internal.accountDeletion.request, {
      userId: member.userId,
      acknowledgePaidMembership: parsed.acknowledgePaidMembership,
      requestId: newRequestId(),
    });
    if (!result.ok) {
      if (result.code === 'account.delete_paid_membership') {
        return errorJson(result.code, 'This account has a paid membership.', 409, {
          membershipExpiresAt: result.membershipExpiresAt,
        });
      }
      return errorJson('auth.unauthenticated', 'Authentication required', 401);
    }
    // Every session was deleted with the request; clear this browser's cookie too.
    const cookie = buildSetCookie(MEMBER_COOKIE, '', {
      maxAge: 0,
      sameSite: 'Lax',
      secure: secureCookies(),
    });
    return json({ ok: true }, 200, { 'set-cookie': cookie });
  }),
});

http.route({
  path: '/api/v1/account/refresh-membership',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.refresh-membership',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Refresh too soon. Try again in 30 seconds.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    return json(await ctx.runAction(internal.account.refreshMembership, { userId: member.userId }));
  }),
});

// Revoke one of the member's HWID devices, freeing a slot under the tier's
// device cap without the nuclear full-key regenerate. Ownership of the hwid is
// verified server-side against the member's own key.
//
// Intentionally UNSEALED (no envelope.ts policy entry; the `sealed()` wrapper is
// a plaintext pass-through here and only keeps the route's error handling
// uniform). The body carries a hwid only: a device identifier the proxy client
// already reports to the backend over its own TLS, not a credential, a config or
// a bearer code, so a passive CDN gains nothing from it. PoP-signed like every
// member route. Listed in convex/sealedRoutePolicy.test.ts.
http.route({
  path: '/api/v1/account/devices/revoke',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'subscription:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ hwid?: string }>(req);
    if (typeof body.hwid !== 'string' || body.hwid.length === 0 || body.hwid.length > 256) {
      return errorJson('validation', 'hwid required', 400);
    }
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.device-revoke',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many changes. Please wait and try again.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    const result = await ctx.runAction(internal.account.revokeDevice, {
      userId: member.userId,
      hwid: body.hwid,
      requestId: newRequestId(),
    });
    if (!result.ok) return errorJson(result.code, result.message, result.status);
    return json({ ok: true });
  }),
});

// --- member passkey management (Security tab: enroll / list / revoke) --------
// Authenticated member actions → PoP-signed like the other account routes, but
// intentionally UNSEALED (no envelope.ts policy entry; `sealed()` passes
// plaintext through), for the same reason the passkey LOGIN ceremony is
// unsealed (docs/threat-model-cdn-blinding.md): the bodies carry WebAuthn
// creation options (a single-use, origin-bound challenge), an attestation (the
// credential's PUBLIC key), and credential ids + labels — nothing a passive CDN
// can replay or use. Listed in convex/sealedRoutePolicy.test.ts. Enrolling a
// passkey requires a recently created member session (no invite token needed, unlike
// admin onboarding). The account number stays valid, so revoke has no
// last-credential guard.
http.route({
  path: '/api/v1/account/passkey/register/options',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, { recentSession: true });
    if (!member) return recentMemberSessionRequired();
    try {
      const out = await ctx.runAction(internal.memberWebauthn.registerOptions, {
        userId: member.userId,
        ip: resolveClientIp(req) ?? undefined,
      });
      return json(out);
    } catch (err) {
      return convexError(err);
    }
  }),
});

http.route({
  path: '/api/v1/account/passkey/register/verify',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, { recentSession: true });
    if (!member?.sid) return recentMemberSessionRequired();
    const body = await readJson<{ response?: unknown; deviceLabel?: string }>(req);
    if (!body.response) return errorJson('validation', 'response required', 400);
    try {
      await ctx.runAction(internal.memberWebauthn.registerVerify, {
        userId: member.userId,
        registrationSessionSid: member.sid,
        response: body.response,
        deviceLabel: typeof body.deviceLabel === 'string' ? body.deviceLabel : undefined,
        requestId: newRequestId(),
      });
      return json({ ok: true });
    } catch (err) {
      return convexError(err);
    }
  }),
});

http.route({
  path: '/api/v1/account/passkeys',
  method: 'GET',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, { recentSession: true });
    if (!member) return recentMemberSessionRequired();
    const passkeys = await ctx.runQuery(internal.memberPasskeys.listCredentials, {
      userId: member.userId,
    });
    return json({ passkeys });
  }),
});

http.route({
  path: '/api/v1/account/passkey/revoke',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, { recentSession: true });
    if (!member) return recentMemberSessionRequired();
    const body = await readJson<{ id?: string }>(req);
    if (typeof body.id !== 'string' || !body.id) return errorJson('validation', 'id required', 400);
    const result = await ctx.runMutation(internal.memberPasskeys.revokeCredential, {
      credentialId: body.id,
      userId: member.userId,
    });
    return json(result);
  }),
});

// Redeem a membership code (W4). Member-authenticated; the code is a bearer
// secret, so the REQUEST leg is sealed (the `POST /api/v1/account/redeem-code`
// SEAL_REQ policy in src/shared/crypto/envelope.ts). Every failure
// (unknown / revoked / used / rate-limited / malformed) returns one generic
// envelope — no oracle.
http.route({
  path: '/api/v1/account/redeem-code',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ code?: string }>(req);
    if (typeof body.code !== 'string' || !body.code.trim()) {
      return errorJson('validation', 'code is required', 400);
    }
    const result = await ctx.runAction(internal.membershipCodes.redeemCode, {
      userId: member.userId,
      code: body.code,
    });
    if (!result.ok) {
      return errorJson('code.invalid', 'That code is not valid, or has already been used.', 400);
    }
    return json(result);
  }),
});

// --- opt-in S3 subscription mirrors -----------------------------------------
// A member who can't reach the normal subscription URL provisions one mirror at a
// time (country-tiered, capped). The response is sealed to the client's reveal
// ephemeral (the `POST /api/v1/mirror/request` REVEAL policy in
// src/shared/crypto/envelope.ts) because it carries the mirror URL (the config's
// location). The country code (from the body, else the CDN header) is used
// transiently to pick a nearby host and is never stored.
http.route({
  path: '/api/v1/mirror/request',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    if (member.source === 'token' && !hasScope(member.scopes, 'subscription:read')) {
      return errorJson('auth.forbidden', 'Mirror access requires subscription:read', 403);
    }
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'mirror.request',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson(
        'rate_limit.exceeded',
        'Too many attempts. Please wait and try again.',
        429,
        {
          retryAfterMs: rl.retryAfterMs,
        },
      );
    }
    const body = await readJson<{ countryCode?: string | null; region?: string | null }>(req);
    // Saving the answer changes the key's delivery: the account card's scope.
    if (
      body.region !== undefined &&
      body.region !== null &&
      member.source === 'token' &&
      !hasScope(member.scopes, 'subscription:write')
    )
      return errorJson('auth.forbidden', 'This token cannot change where you connect from', 403);
    // A country the member picked never crosses the CDN in the clear: a
    // plaintext host hint is refused like a plaintext answer (docs/privacy.md).
    if (typeof body.countryCode === 'string' && !requestWasSealed(req))
      return sealedRequiredResponse();
    // `region`: the member's answer to "Where are you connecting from?", saved
    // to their key BEFORE the mirror is rendered, so its first body is shaped
    // for it (a mirror cannot see where its reader is). Then it picks the host.
    const answer = await takeRegionAnswer(ctx, req, member.userId, body.region);
    if (answer.kind === 'refused') return answer.response;
    if (answer.kind === 'answer') {
      try {
        await ctx.runMutation(internal.memberCountry.setChoice, {
          userId: member.userId,
          region: answer.region,
        });
      } catch (err) {
        if (answer.counted) await releaseCountryChange(ctx, member.userId);
        if (err instanceof ConvexError && (err.data as { code?: string }).code === 'validation')
          return errorJson(
            'validation',
            (err.data as { message?: string }).message ?? 'unknown region',
            400,
          );
        throw err;
      }
    }
    // The host hint, used once and never stored: the answer just given; else a
    // valid code from the body (a key with no country: the privacy family);
    // explicit null = "global"; else the key's stored answer (the opt-out =
    // global, never the CDN's reading); else the CDN header.
    let countryCode: string | null;
    if (answer.kind === 'answer') {
      countryCode = answer.region === 'ZZ' ? null : answer.region;
    } else if (
      typeof body.countryCode === 'string' &&
      /^[A-Za-z]{2}$/.test(body.countryCode.trim())
    ) {
      countryCode = body.countryCode.trim().toUpperCase();
    } else if (body.countryCode === null) {
      countryCode = null;
    } else {
      const stored = await ctx.runQuery(internal.memberCountry.memberView, {
        userId: member.userId,
      });
      countryCode =
        stored.source === 'choice' && stored.choice
          ? stored.choice === 'ZZ'
            ? null
            : stored.choice
          : resolveCountry(req);
    }
    const result = await ctx.runAction(internal.storage.provisionMirror, {
      userId: member.userId,
      countryCode,
    });
    return json(result);
  }),
});

http.route({
  path: '/api/v1/mirror',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'mirror.clear',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson(
        'rate_limit.exceeded',
        'Too many attempts. Please wait and try again.',
        429,
        { retryAfterMs: rl.retryAfterMs },
      );
    }
    const result = await ctx.runAction(internal.storage.clearMirrorsForUser, {
      userId: member.userId,
    });
    return json(result);
  }),
});

// --- self-service membership billing ----------------------------------------

// Start a checkout: member picks a rail + duration, we mint an opaque order
// bound to their userId and return the processor-hosted redirect URL. Not
// `sealed` (no account-number/key material crosses — just processor+months → a
// public URL); `guard` caps the body. The member identity is NEVER sent to the
// processor; only the opaque ref is.
http.route({
  path: '/api/v1/billing/checkout',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:write');
    const body = await readJson<{
      processor?: string;
      months?: number;
      kind?: string;
      quantity?: number;
      donationCents?: number;
      captchaToken?: string;
      payCurrency?: string;
    }>(req);
    if (
      body.processor !== 'nowpayments' &&
      body.processor !== 'btcpay' &&
      body.processor !== 'stripe' &&
      body.processor !== 'paypal'
    ) {
      return errorJson(
        'validation',
        'processor must be nowpayments, btcpay, stripe, or paypal',
        400,
      );
    }
    const kind = body.kind === 'gift' ? 'gift' : body.kind === 'donation' ? 'donation' : 'self';
    if (member) {
      const rl = await ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'billing.checkout',
        subject: member.userId,
      });
      if (!rl.allowed) {
        return errorJson(
          'rate_limit.exceeded',
          'Too many checkout attempts. Please wait and try again.',
          429,
          { retryAfterMs: rl.retryAfterMs },
        );
      }
    } else {
      // ANONYMOUS checkout: donations only — a membership/gift must bind to an
      // account it can grant to. Each call mints a hosted invoice, so the spam
      // guards mirror account creation: a per-IP throttle FIRST (so a flood
      // can't drive outbound captcha-verify QPS), then the Cap proof-of-work.
      if (kind !== 'donation') {
        return errorJson('auth.unauthenticated', 'Authentication required', 401);
      }
      if (!body.captchaToken) {
        return errorJson('validation', 'Captcha token required', 400);
      }
      const ip = resolveClientIp(req);
      if (!ip) {
        return errorJson(
          'billing.ip_unresolved',
          'Unable to establish your network address. Try again later.',
          503,
        );
      }
      const rl = await ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'billing.checkout-anon',
        subject: await ipHashSubject(ip),
      });
      if (!rl.allowed) {
        return errorJson(
          'rate_limit.exceeded',
          'Too many attempts from your network. Please wait a bit and try again.',
          429,
          { retryAfterMs: rl.retryAfterMs },
        );
      }
      const cap = await verifyCaptcha(body.captchaToken);
      if (!cap.configured) return errorJson('config', 'Captcha not configured', 503);
      if (!cap.success) {
        return errorJson('auth.captcha_failed', 'Captcha verification failed', 403);
      }
    }
    // A membership (self/gift) needs a term; a standalone donation does not.
    if (
      kind !== 'donation' &&
      (typeof body.months !== 'number' || !Number.isInteger(body.months) || body.months < 1)
    ) {
      return errorJson('validation', 'months must be a positive integer', 400);
    }
    if (
      kind === 'gift' &&
      (typeof body.quantity !== 'number' ||
        !Number.isInteger(body.quantity) ||
        body.quantity < 1 ||
        body.quantity > 50)
    ) {
      return errorJson('validation', 'quantity must be an integer between 1 and 50', 400);
    }
    // Donation amount (cents): optional add-on, or the whole charge for a donation.
    // Bounded to guard a crafted request; the config min is enforced server-side.
    let donationCents: number | undefined;
    if (body.donationCents !== undefined) {
      if (
        typeof body.donationCents !== 'number' ||
        !Number.isInteger(body.donationCents) ||
        body.donationCents < 0 ||
        body.donationCents > 1_000_000
      ) {
        return errorJson(
          'validation',
          'donationCents must be an integer between 0 and 1000000',
          400,
        );
      }
      donationCents = body.donationCents;
    }
    if (kind === 'donation' && (donationCents === undefined || donationCents < 1)) {
      return errorJson('validation', 'a donation requires a positive donationCents', 400);
    }
    // Direct NOWPayments checkout: the picked coin (checked against the
    // admin's allowlist in the action). Shape only here.
    if (
      body.payCurrency !== undefined &&
      (typeof body.payCurrency !== 'string' || !/^[a-z0-9]{2,20}$/i.test(body.payCurrency))
    ) {
      return errorJson('validation', 'payCurrency must be a coin ticker', 400);
    }
    try {
      const result = await ctx.runAction(internal.billing.createCheckout, {
        userId: member?.userId,
        processor: body.processor,
        months: kind === 'donation' ? undefined : body.months,
        kind,
        quantity: kind === 'gift' ? body.quantity : 1,
        donationCents,
        payCurrency: body.processor === 'nowpayments' ? body.payCurrency : undefined,
      });
      return json(result);
    } catch (err) {
      if (err instanceof ConvexError) {
        const data = err.data as { code?: string; message?: string };
        const code = data.code ?? 'billing.error';
        const status =
          code === 'billing.unavailable' || code === 'billing.not_configured'
            ? 503
            : code === 'billing.disabled'
              ? 409
              : 400;
        return errorJson(code, data.message ?? 'Checkout could not be started', status);
      }
      console.error(
        `[billing] checkout error: ${err instanceof Error ? err.message : String(err)}`,
      );
      return errorJson('billing.error', 'Checkout could not be started', 500);
    }
  }),
});

// The coins a member may pick for a direct NOWPayments checkout (public: the
// anonymous donate page needs it too). One cached appState read, no processor
// call. Empty when direct checkout is off or has no coins.
http.route({
  path: '/api/v1/billing/coins',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const limited = await throttlePublicGet(ctx, req, 'billing.coins.fetch');
    if (limited) return limited;
    return json(await ctx.runQuery(internal.billing.publicDirectCoins, {}), 200, {
      'cache-control': 'public, max-age=60',
    });
  }),
});

// Poll an order's status (the return page). Scoped to the requesting member —
// a ref that isn't theirs (or doesn't exist) is a 404. Without a session it
// answers ONLY for anonymous donation orders (the unguessable 128-bit ref is
// the capability there); a user-bound ref stays 401 until its owner signs in.
http.route({
  pathPrefix: '/api/v1/billing/order/',
  method: 'GET',
  handler: sealed(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    const opaqueRef = lastPathSegment(req);
    if (!opaqueRef) return errorJson('validation', 'order ref required', 400);
    if (!member) {
      const anon = await ctx.runQuery(internal.billing.getAnonOrderStatus, { opaqueRef });
      if (anon) return json(anon);
      return errorJson('auth.unauthenticated', 'Authentication required', 401);
    }
    const status = await ctx.runQuery(internal.billing.getOrderStatus, {
      opaqueRef,
      userId: member.userId,
    });
    if (status) return json(status);
    // A signed-in browser can still hold an ANONYMOUS donation ref (donated
    // before signing in, or signed in from another tab mid-checkout): the
    // member-bound lookup misses those by design, so fall back to the
    // deliberately narrow anon query - it answers only for donation orders
    // bound to NO user, so it can never leak another member's order.
    const anon = await ctx.runQuery(internal.billing.getAnonOrderStatus, { opaqueRef });
    if (anon) return json(anon);
    return errorJson('not_found', 'order not found', 404);
  }),
});

// Acknowledge the one-time gift-code reveal → clear the transient plaintext
// buffer on the order. Member-scoped; idempotent.
http.route({
  path: '/api/v1/account/gift-codes/ack',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:write');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const body = await readJson<{ orderRef?: string }>(req);
    if (typeof body.orderRef !== 'string' || !body.orderRef) {
      return errorJson('validation', 'orderRef is required', 400);
    }
    const result = await ctx.runMutation(internal.billing.ackGiftReveal, {
      opaqueRef: body.orderRef,
      userId: member.userId,
    });
    return json(result);
  }),
});

// List the gift codes this member has purchased (masked: prefix + tier + status
// + redeemed timestamp — never the full code or the recipient). Not sealed: the
// payload carries no bearer secret, only prefixes.
http.route({
  path: '/api/v1/account/codes',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const codes = await ctx.runQuery(internal.membershipCodes.listPurchasedCodes, {
      userId: member.userId,
    });
    return json({ codes });
  }),
});

// The member's referral card: their share code (minted lazily on first read,
// the supportId backfill pattern) + invite/conversion stats. Per-user
// rate-limited (hygiene against a hot refresh loop).
http.route({
  path: '/api/v1/account/referrals',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const member = await resolveMember(ctx, req, 'account:read');
    if (!member) return errorJson('auth.unauthenticated', 'Authentication required', 401);
    const rl = await ctx.runMutation(internal.rateLimits.enforce, {
      policyKey: 'account.referrals',
      subject: member.userId,
    });
    if (!rl.allowed) {
      return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
        retryAfterMs: rl.retryAfterMs,
      });
    }
    const enabled = await ctx.runQuery(internal.referrals.isEnabled, {});
    if (!enabled) return json({ enabled: false, code: null, stats: null });
    await ctx.runAction(internal.referrals.ensureForUser, { userId: member.userId });
    const data = await ctx.runQuery(internal.referrals.getStats, { userId: member.userId });
    return json({ enabled: true, code: data?.code ?? null, stats: data?.stats ?? null });
  }),
});

// --- admin passkey auth -----------------------------------------------------

http.route({
  path: '/api/admin/auth/status',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    // Cookie-only probe (no PoP): this is signed-in *detection* that drives a
    // redirect, not a privileged action, and the admin auth surface is unsigned.
    // Gating it on a PoP signature re-prompted already-signed-in admins. See
    // adminSessionProbe. Per-IP throttled: unauthenticated + two queries per call.
    // Distinct bucket from the PUBLIC /status page (they previously shared one).
    const limited = await throttlePublicGet(ctx, req, 'admin.auth-status.fetch');
    if (limited) return limited;
    const adminUserId = await adminSessionProbe(ctx, req);
    const status = await ctx.runQuery(internal.admins.bootstrapStatus, {});
    return json({ ...status, signedIn: adminUserId !== null });
  }),
});

// Apply the bootstrap IP budget before opening either enrollment envelope.
async function admitAdminBootstrap(ctx: ActionCtx, req: Request): Promise<Response | null> {
  const ip = resolveClientIp(req);
  if (!ip) {
    return errorJson(
      'auth.ip_unresolved',
      'Unable to establish your network address. Try again later or contact support.',
      503,
    );
  }
  const rl = await ctx.runMutation(internal.rateLimits.enforce, {
    policyKey: 'admin.register.ip',
    subject: await ipHashSubject(ip),
  });
  if (!rl.allowed) {
    return errorJson('rate_limit.exceeded', 'Too many requests. Please slow down.', 429, {
      retryAfterMs: rl.retryAfterMs,
    });
  }
  return null;
}

http.route({
  path: '/api/admin/auth/register-bootstrap/options',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const body = await readJson<{
      bootstrapSecret?: string;
      username?: string;
      displayName?: string;
    }>(req);
    if (!body.username) return errorJson('validation', 'username required', 400);
    try {
      const out = await ctx.runAction(internal.webauthn.registerBootstrapOptions, {
        bootstrapSecret: typeof body.bootstrapSecret === 'string' ? body.bootstrapSecret : '',
        username: body.username,
        displayName: body.displayName,
      });
      return json(out);
    } catch (err) {
      return publicAuthError(err);
    }
  }, admitAdminBootstrap),
});

http.route({
  path: '/api/admin/auth/register-bootstrap/verify',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const body = await readJson<{
      bootstrapSecret?: string;
      adminId?: string;
      response?: unknown;
      deviceLabel?: string;
    }>(req);
    if (!body.adminId || !body.response)
      return errorJson('validation', 'adminId and response required', 400);
    try {
      const out = await ctx.runAction(internal.webauthn.registerBootstrapVerify, {
        bootstrapSecret: typeof body.bootstrapSecret === 'string' ? body.bootstrapSecret : '',
        adminId: body.adminId as never,
        response: body.response,
        deviceLabel: body.deviceLabel,
      });
      return json(out);
    } catch (err) {
      return publicAuthError(err);
    }
  }, admitAdminBootstrap),
});

http.route({
  path: '/api/admin/auth/authenticate/options',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    // Username is optional: omitted for the usernameless / discoverable flow,
    // present only as a fallback. An empty string is normalized to undefined so
    // it doesn't get treated as a (never-matching) username lookup.
    const body = await readJson<{ username?: string }>(req);
    const username = body.username?.trim() || undefined;
    // Fail closed (mirrors account-login): no trustworthy IP → no throttle.
    const ip = resolveClientIp(req);
    if (!ip) {
      return errorJson(
        'auth.ip_unresolved',
        'Unable to establish your network address. Try again later or contact support.',
        503,
      );
    }
    try {
      const out = await ctx.runAction(internal.webauthn.authenticateOptions, {
        username,
        ip,
      });
      return json(out);
    } catch (err) {
      return publicAuthError(err);
    }
  }),
});

http.route({
  path: '/api/admin/auth/authenticate/verify',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const body = await readJson<{ challengeId?: string; response?: unknown }>(req);
    if (!body.challengeId || !body.response) {
      return errorJson('validation', 'challengeId and response required', 400);
    }
    const popRaw = (body as Record<string, unknown>)[POP_PUBKEY_FIELD];
    const popAlgRaw = (body as Record<string, unknown>)[POP_ALG_FIELD];
    if (typeof popRaw !== 'string' || typeof popAlgRaw !== 'string') {
      return errorJson('validation', 'Session signing key and algorithm required', 400);
    }
    try {
      const out = await ctx.runAction(internal.webauthn.authenticateVerify, {
        challengeId: body.challengeId,
        response: body.response,
        requestId: newRequestId(),
        popPublicKey: popRaw,
        popAlg: popAlgRaw,
      });
      const cookie = buildSetCookie(ADMIN_COOKIE, out.signedCookieValue, {
        maxAge: out.maxAgeSec,
        sameSite: 'Strict',
        secure: secureCookies(),
      });
      return json({ ok: true, username: out.username, popSessionToken: out.popSessionToken }, 200, {
        'set-cookie': cookie,
      });
    } catch (err) {
      return publicAuthError(err);
    }
  }),
});

http.route({
  path: '/api/admin/auth/logout',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    const raw = parseCookies(req.headers.get('cookie'))[ADMIN_COOKIE];
    const key = process.env.ADMIN_SESSION_SIGNING_KEY;
    if (raw && key) {
      const sid = await verifySignedValue(raw, key);
      if (sid) await ctx.runMutation(internal.sessions.deleteBySid, { sid });
    }
    const cookie = buildSetCookie(ADMIN_COOKIE, '', {
      maxAge: 0,
      sameSite: 'Strict',
      secure: secureCookies(),
    });
    return json({ ok: true }, 200, { 'set-cookie': cookie });
  }),
});

// --- admin invite registration (multi-admin onboarding) ---------------------
// Public + invite-gated: the invitee has no session yet, so the single-use
// invite token (in the body) is the authorization. Under /api/admin/auth/, so
// the client leaves these unsigned (no PoP key to sign with).

http.route({
  path: '/api/admin/auth/register/options',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const body = await readJson<{ invite?: string }>(req);
    if (!body.invite) return errorJson('validation', 'invite required', 400);
    // Fail closed (mirrors account-login): no trustworthy IP → no throttle.
    const ip = resolveClientIp(req);
    if (!ip) {
      return errorJson(
        'auth.ip_unresolved',
        'Unable to establish your network address. Try again later or contact support.',
        503,
      );
    }
    try {
      const out = await ctx.runAction(internal.webauthn.registerInviteOptions, {
        invite: body.invite,
        ip,
      });
      return json(out);
    } catch (err) {
      return publicAuthError(err);
    }
  }),
});

http.route({
  path: '/api/admin/auth/register/verify',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const body = await readJson<{ invite?: string; response?: unknown; deviceLabel?: string }>(req);
    if (!body.invite || !body.response) {
      return errorJson('validation', 'invite and response required', 400);
    }
    try {
      const out = await ctx.runAction(internal.webauthn.registerInviteVerify, {
        invite: body.invite,
        response: body.response,
        deviceLabel: body.deviceLabel,
        requestId: newRequestId(),
      });
      return json({ ok: true, username: out.username });
    } catch (err) {
      return publicAuthError(err);
    }
  }),
});

// --- billing webhook seam ---------------------------------------------------

http.route({
  path: '/api/webhooks/billing',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    // Loud, distinct config failure: while no billing portal exists, this env
    // var is legitimately unset (membership codes are the day-1 paid path) and
    // every post must say "not configured", NOT "invalid signature" — otherwise
    // a real portal integration is undebuggable from the caller's side.
    if (!process.env.WEBHOOK_SIGNING_SECRET) {
      console.error('[webhook] rejected: WEBHOOK_SIGNING_SECRET unset (webhook.not_configured)');
      return errorJson(
        'webhook.not_configured',
        'Billing webhooks are not configured on this deployment',
        503,
      );
    }
    // P1-2: reject an oversized body BEFORE hashing it (the HMAC over an
    // unbounded body is otherwise a cheap CPU-amplification vector for an
    // unauthenticated caller). 64 KiB is far above any real billing payload.
    const declaredLen = Number(req.headers.get('content-length') ?? '0');
    if (Number.isFinite(declaredLen) && declaredLen > 64 * 1024) {
      return errorJson('webhook.too_large', 'Payload too large', 413);
    }
    // Per-IP throttle when the IP resolves (defense in depth on top of the HMAC;
    // skipped when the IP is unresolvable so a misconfig can't block a real portal).
    const ip = resolveClientIp(req);
    if (ip) {
      const rl = await ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'webhook.billing.ip',
        subject: await ipHashSubject(ip),
      });
      if (!rl.allowed) return errorJson('rate_limit.exceeded', 'Too many requests', 429);
    }
    const rawBody = await req.text();
    if (rawBody.length > 64 * 1024) {
      return errorJson('webhook.too_large', 'Payload too large', 413);
    }
    try {
      const result = await ctx.runAction(internal.webhooks.ingest, {
        rawBody,
        signature: req.headers.get('x-signature') ?? undefined,
      });
      return json(result);
    } catch (err) {
      // Defense in depth for the config case (the action also throws it when
      // called outside this route); keep it distinguishable from a bad HMAC.
      if (err instanceof ConvexError) {
        const data = err.data as { code?: string };
        if (data.code === 'webhook.not_configured') {
          return errorJson(
            'webhook.not_configured',
            'Billing webhooks are not configured on this deployment',
            503,
          );
        }
      }
      // Generic: never echo the internal error (leaks paths) to an
      // unauthenticated endpoint. Detail is in the function logs.
      return errorJson('webhook.rejected', 'Webhook rejected (invalid signature or payload)', 400);
    }
  }),
});

// --- Telegram gift shop webhook ------------------------------------------------
//
// Telegram posts every bot update here with the secret we gave it at
// setWebhook in x-telegram-bot-api-secret-token. Once that header checks out
// the answer is 200 whatever the update holds (a bad update is not worth
// redelivering), except a Stars payment whose grant failed: 500, so Telegram
// sends it again. The handler stores no update, chat or user (telegramBot.ts).

http.route({
  path: '/api/webhooks/telegram',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    const { webhookSecret: secret } = await ctx.runQuery(internal.telegramAdmin.secrets, {});
    if (!secret) {
      return errorJson('webhook.not_configured', 'The Telegram bot is not configured', 503);
    }
    const given = req.headers.get('x-telegram-bot-api-secret-token') ?? '';
    if (!timingSafeEqual(given, secret)) {
      return errorJson('webhook.rejected', 'Webhook rejected', 401);
    }
    const declaredLen = Number(req.headers.get('content-length') ?? '0');
    if (Number.isFinite(declaredLen) && declaredLen > 64 * 1024) {
      return errorJson('webhook.too_large', 'Payload too large', 413);
    }
    // No per-IP limit: after the secret check every request is Telegram's,
    // from a few shared addresses, so an IP bucket would let one busy chat
    // hold back every buyer's payment. The bot limits per chat instead
    // (payments and pre-checkout answers are never limited).
    const rawBody = await readBoundedBody(req, 64 * 1024);
    if (rawBody === null) return errorJson('webhook.too_large', 'Payload too large', 413);
    try {
      await ctx.runAction(internal.telegramBot.handleUpdate, { rawBody });
    } catch {
      return errorJson('webhook.retry', 'Not applied, retry', 500);
    }
    return json({ ok: true });
  }),
});

// --- self-service billing webhooks (one route per processor) ----------------
// Same template as the generic billing webhook: 503 when the rail's secret is
// unset (distinct from a bad signature), 64 KiB cap BEFORE verifying, per-IP
// throttle, raw-body read, then per-processor verify + parse in
// billing.ingestEvent. Factored because the three rails differ only in their
// secret env var, signature header, and IP policy key.
type BillingProcessorId = 'nowpayments' | 'btcpay' | 'stripe' | 'paypal';
function processorWebhook(opts: {
  processor: BillingProcessorId;
  /** Single signature header (NOWPayments/Stripe). Omit for PayPal (uses headerNames). */
  sigHeader?: string;
  /** Header set PayPal verifies over (its API call needs all of them). */
  headerNames?: string[];
  policyKey:
    'webhook.nowpayments.ip' | 'webhook.btcpay.ip' | 'webhook.stripe.ip' | 'webhook.paypal.ip';
}) {
  const notConfigured = () =>
    errorJson(
      'billing.not_configured',
      `${opts.processor} webhooks are not configured on this deployment`,
      503,
    );
  // The "not configured" 503 comes from billing.ingestEvent (it resolves the
  // rail's credentials from the DB or env and throws billing.not_configured when
  // unset) — caught below. No env pre-check here, since secrets may be DB-only.
  return httpAction(async (ctx, req) => {
    const declaredLen = Number(req.headers.get('content-length') ?? '0');
    if (Number.isFinite(declaredLen) && declaredLen > 64 * 1024) {
      return errorJson('webhook.too_large', 'Payload too large', 413);
    }
    const ip = resolveClientIp(req);
    if (ip) {
      const rl = await ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: opts.policyKey,
        subject: await ipHashSubject(ip),
      });
      if (!rl.allowed) return errorJson('rate_limit.exceeded', 'Too many requests', 429);
    }
    const rawBody =
      opts.processor === 'nowpayments'
        ? await readBoundedBody(req, MAX_IPN_BYTES)
        : await req.text();
    if (rawBody === null || rawBody.length > 64 * 1024) {
      return errorJson('webhook.too_large', 'Payload too large', 413);
    }
    let headers: Record<string, string> | undefined;
    if (opts.headerNames) {
      headers = {};
      for (const name of opts.headerNames) {
        const v = req.headers.get(name);
        if (v != null) headers[name] = v;
      }
    }
    try {
      const result = await ctx.runAction(internal.billing.ingestEvent, {
        processor: opts.processor,
        rawBody,
        signature: opts.sigHeader ? (req.headers.get(opts.sigHeader) ?? undefined) : undefined,
        headers,
      });
      return json(result);
    } catch (err) {
      if (
        err instanceof ConvexError &&
        (err.data as { code?: string }).code === 'billing.not_configured'
      ) {
        return notConfigured();
      }
      if (
        err instanceof ConvexError &&
        (err.data as { code?: string }).code === 'billing.postback_rate_limited'
      ) {
        return errorJson('rate_limit.exceeded', 'Too many payment lookups', 429);
      }
      return errorJson('webhook.rejected', 'Webhook rejected (invalid signature or payload)', 400);
    }
  });
}

http.route({
  path: '/api/webhooks/nowpayments',
  method: 'POST',
  handler: processorWebhook({
    processor: 'nowpayments',
    sigHeader: 'x-nowpayments-sig',
    policyKey: 'webhook.nowpayments.ip',
  }),
});

http.route({
  path: '/api/webhooks/btcpay',
  method: 'POST',
  handler: processorWebhook({
    processor: 'btcpay',
    sigHeader: 'btcpay-sig',
    policyKey: 'webhook.btcpay.ip',
  }),
});

http.route({
  path: '/api/webhooks/stripe',
  method: 'POST',
  handler: processorWebhook({
    processor: 'stripe',
    sigHeader: 'stripe-signature',
    policyKey: 'webhook.stripe.ip',
  }),
});

http.route({
  path: '/api/webhooks/paypal',
  method: 'POST',
  handler: processorWebhook({
    processor: 'paypal',
    headerNames: [
      'paypal-auth-algo',
      'paypal-cert-url',
      'paypal-transmission-id',
      'paypal-transmission-sig',
      'paypal-transmission-time',
    ],
    policyKey: 'webhook.paypal.ip',
  }),
});

// --- admin: admins (multi-admin management + invites) -----------------------

http.route({
  path: '/api/v1/admin/admins',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:admins:read'))) return ADMIN_UNAUTH();
    return json({ admins: await ctx.runQuery(internal.admins.listAdminsWithCounts, {}) });
  }),
});

http.route({
  path: '/api/v1/admin/admins/invite',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:admins:write');
    if (!admin) return ADMIN_UNAUTH();
    // Inviting a new admin is a human-admin action, so require a cookie session
    // (which carries adminUserId) over a service token — the invite needs a real
    // creator for the audit trail.
    if (!admin.adminUserId) {
      return errorJson('auth.forbidden', 'Inviting requires an admin session', 403);
    }
    const body = await readJson<{ username?: string; displayName?: string }>(req);
    if (!body.username) return errorJson('validation', 'username required', 400);
    try {
      const out = await ctx.runAction(internal.webauthn.createInvite, {
        username: body.username,
        displayName: body.displayName,
        createdByAdminId: admin.adminUserId,
        requestId: newRequestId(),
      });
      return json(out);
    } catch (err) {
      return convexError(err);
    }
  }),
});

// GET /api/v1/admin/admins/credentials/{adminId}: an admin's passkeys (masked).
// Longer prefix than /admins/, so it wins for GET/DELETE on this path.
http.route({
  pathPrefix: '/api/v1/admin/admins/credentials/',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:admins:read'))) return ADMIN_UNAUTH();
    const adminId = lastPathSegment(req) as Id<'adminUsers'>;
    return json({
      credentials: await ctx.runQuery(internal.admins.listCredentials, { adminUserId: adminId }),
    });
  }),
});

// DELETE /api/v1/admin/admins/credentials/{credentialId}: revoke one passkey
// (last-admin guarded). Requires a cookie session for the audit actor.
http.route({
  pathPrefix: '/api/v1/admin/admins/credentials/',
  method: 'DELETE',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:admins:write');
    if (!admin) return ADMIN_UNAUTH();
    if (!admin.adminUserId)
      return errorJson('auth.forbidden', 'Managing admins requires an admin session', 403);
    const credentialId = lastPathSegment(req) as Id<'passkeyCredentials'>;
    try {
      return json(
        await ctx.runMutation(internal.admins.revokeCredential, {
          credentialId,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// PATCH /api/v1/admin/admins/{id}: activate / deactivate an admin (last-admin
// guarded). Requires a cookie session (real actor for audit + self-lockout).
http.route({
  pathPrefix: '/api/v1/admin/admins/',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:admins:write');
    if (!admin) return ADMIN_UNAUTH();
    if (!admin.adminUserId)
      return errorJson('auth.forbidden', 'Managing admins requires an admin session', 403);
    const id = lastPathSegment(req) as Id<'adminUsers'>;
    const body = await readJson<{ isActive?: boolean }>(req);
    if (typeof body.isActive !== 'boolean')
      return errorJson('validation', 'isActive (boolean) required', 400);
    try {
      return json(
        await ctx.runMutation(internal.admins.setAdminActive, {
          adminUserId: id,
          isActive: body.isActive,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: tiers -----------------------------------------------------------

http.route({
  path: '/api/v1/admin/tiers',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:tiers:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.adminApi.tiersList, {}));
  }),
});

http.route({
  path: '/api/v1/admin/tiers',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:tiers:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, never>>(req);
    try {
      return json(
        await ctx.runMutation(internal.adminApi.createTier, {
          ...body,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/tiers/',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:tiers:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'tiers'>;
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.adminApi.updateTier, {
          id,
          ...body,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/tiers/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:tiers:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'tiers'>;
    try {
      return json(
        await ctx.runMutation(internal.adminApi.deleteTier, {
          id,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// PUT /api/v1/admin/tiers/by-slug/{slug}: idempotent upsert (Ansible / IaC).
// A distinct METHOD (PUT) from the by-id PATCH/DELETE prefix routes above, so
// the two never collide; the slug comes from the path (authoritative). Node
// placement is NOT bound here — that's /api/v1/admin/backends/{backend}/mode-placements.
http.route({
  pathPrefix: '/api/v1/admin/tiers/by-slug/',
  method: 'PUT',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:tiers:write');
    if (!admin) return ADMIN_UNAUTH();
    const slug = decodeURIComponent(lastPathSegment(req));
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.adminApi.upsertTierBySlug, {
          ...body,
          slug,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- the member "Not recommended" app group's wording (Admin → Client apps) ---
// Its own path, not under /admin/clients/: that prefix's PATCH reads the last
// segment as a client id.
http.route({
  path: '/api/v1/admin/client-guidance',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.clients.getGuidance, {}));
  }),
});

http.route({
  path: '/api/v1/admin/client-guidance',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ guidance?: unknown }>(req);
    try {
      return json(
        await ctx.runMutation(internal.clients.setGuidance, {
          // Unknown fields and non-strings dropped here; the mutation trims and caps.
          guidance: sanitizeClientGuidance(body.guidance),
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- recommended client apps (the CMS-managed "set up your app" catalog) ------
http.route({
  path: '/api/v1/admin/clients',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.clients.listForAdmin, {}));
  }),
});

http.route({
  path: '/api/v1/admin/clients',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.clients.create, {
          ...body,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/clients/by-name/',
  method: 'PUT',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const name = decodeURIComponent(lastPathSegment(req));
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.clients.upsertByName, {
          ...body,
          name,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/clients/',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'clients'>;
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.clients.update, {
          id,
          ...body,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/clients/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'clients'>;
    try {
      return json(
        await ctx.runMutation(internal.clients.remove, { id, actorAdminId: admin.adminUserId }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: users -----------------------------------------------------------

http.route({
  path: '/api/v1/admin/users',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:users:read'))) return ADMIN_UNAUTH();
    const u = new URL(req.url);
    const limitRaw = u.searchParams.get('limit');
    const limit = limitRaw ? Number(limitRaw) : undefined;
    try {
      return json(
        await ctx.runQuery(internal.adminApi.usersSearch, {
          q: u.searchParams.get('q') ?? undefined,
          status: (u.searchParams.get('status') as never) ?? undefined,
          tier: u.searchParams.get('tier') ?? undefined,
          drift: u.searchParams.get('drift') === 'true' ? true : undefined,
          cursor: u.searchParams.get('cursor') ?? undefined,
          limit: Number.isFinite(limit) ? limit : undefined,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// GET /api/v1/admin/users/{id}/backend-state — live backend state for ONE user
// (status + used/limit + reset cadence + devices). A separate lazy call, NOT part
// of the users list (which is a pure DB query and can't do backend HTTP); the CMS
// fetches it on-demand when an admin expands a row. Surfaces LIVE backend status
// vs FCP's local status, complementing the backend-drift badge.
http.route({
  pathPrefix: '/api/v1/admin/users/',
  method: 'GET',
  handler: guard(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:users:read'))) return ADMIN_UNAUTH();
    const { id, op } = userIdAndOp(req);
    if (op !== 'backend-state') return errorJson('not_found', `Unknown user route "${op}"`, 404);
    try {
      const state = await ctx.runAction(internal.adminApi.userBackendState, {
        userId: id as Id<'users'>,
      });
      return json({ state });
    } catch (err) {
      return adminError(err);
    }
  }),
});

// POST /api/v1/admin/users/{id}/{op}
//   op ∈ disable | re-enable | reset-traffic | resync   (no body)
//   op = grant-membership                               (body: { tierId, durationDays })
http.route({
  pathPrefix: '/api/v1/admin/users/',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:users:write');
    if (!admin) return ADMIN_UNAUTH();
    const { id, op } = userIdAndOp(req);
    const userId = id as Id<'users'>;

    if (op === 'grant-membership') {
      const body = await readJson<{ tierId?: string; durationDays?: number }>(req);
      if (!body.tierId || typeof body.durationDays !== 'number') {
        return errorJson('validation', 'grant-membership requires tierId and durationDays', 400);
      }
      try {
        return json(
          await ctx.runMutation(internal.adminApi.grantMembership, {
            userId,
            tierId: body.tierId as Id<'tiers'>,
            durationDays: body.durationDays,
            actorAdminId: admin.adminUserId,
          }),
        );
      } catch (err) {
        return adminError(err);
      }
    }

    if (op !== 'disable' && op !== 're-enable' && op !== 'reset-traffic' && op !== 'resync') {
      return errorJson('not_found', `Unknown user op "${op}"`, 404);
    }
    try {
      const result = await ctx.runAction(internal.adminApi.runUserOp, {
        userId,
        op,
        actorAdminId: admin.adminUserId,
      });
      return json(result);
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: tokens ----------------------------------------------------------

http.route({
  path: '/api/v1/admin/tokens',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:tokens:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.adminApi.tokensList, {}));
  }),
});

http.route({
  path: '/api/v1/admin/tokens',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:tokens:write');
    if (!admin) return ADMIN_UNAUTH();
    // Token creation must be attributed to a concrete admin row. A pure
    // admin-scoped service token has no adminUserId, so it can't mint tokens.
    if (!admin.adminUserId) {
      return errorJson('auth.forbidden', 'Token creation requires an admin session', 403);
    }
    const body = await readJson<{
      name?: string;
      scopes?: string[];
      subjectType?: 'service' | 'user';
      subjectUserId?: string | null;
      expiresInDays?: number | null;
      edgeRegistration?: { backendServerIds?: unknown; nodeNames?: unknown } | null;
    }>(req);
    // Strict: a malformed entry is refused, never dropped. Dropping `[42]` from
    // `nodeNames` would leave an EMPTY list, which means "every node" and would
    // mint a broader credential than the caller asked for.
    const strings = (x: unknown): string[] | null =>
      x === undefined || x === null
        ? []
        : Array.isArray(x) && x.every((s) => typeof s === 'string' && s.trim() !== '')
          ? (x as string[])
          : null;
    const boundaryServers = strings(body.edgeRegistration?.backendServerIds);
    const boundaryNodes = strings(body.edgeRegistration?.nodeNames);
    if (body.edgeRegistration && (!boundaryServers || !boundaryNodes))
      return errorJson(
        'validation',
        'edgeRegistration.backendServerIds and nodeNames must be arrays of non-empty strings',
        400,
      );
    if (!body.name || !Array.isArray(body.scopes) || body.scopes.length === 0) {
      return errorJson('validation', 'name and at least one scope are required', 400);
    }
    const days = body.expiresInDays ?? null;
    if (days !== null && !(Number.isInteger(days) && days > 0)) {
      return errorJson('validation', 'expiresInDays must be a whole number of days', 400);
    }
    // A token with a wide admin scope expires within a year: a forgotten one
    // must not keep full API reach for good. (A node's bounded register token
    // and member scopes may run without one.)
    if (tokenNeedsExpiry(body.scopes) && (days === null || days > ADMIN_TOKEN_MAX_DAYS)) {
      return errorJson(
        'validation',
        `A token with admin scopes needs an expiry of at most ${ADMIN_TOKEN_MAX_DAYS} days`,
        400,
      );
    }
    try {
      const minted = await ctx.runAction(internal.apiTokens.createToken, {
        name: body.name,
        scopes: body.scopes,
        subjectType: body.subjectType ?? 'service',
        subjectUserId: body.subjectUserId ? (body.subjectUserId as Id<'users'>) : undefined,
        expiresInDays: body.expiresInDays ?? undefined,
        createdByAdminId: admin.adminUserId,
        ...(body.edgeRegistration
          ? {
              edgeRegistration: {
                backendServerIds: boundaryServers ?? [],
                nodeNames: boundaryNodes ?? [],
              },
            }
          : {}),
      });
      const token = await ctx.runQuery(internal.adminApi.tokenById, {
        id: minted.id,
      });
      if (!token) return errorJson('admin.error', 'Token created but could not be read back', 500);
      return json({ token, plaintext: minted.plaintext });
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/tokens/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:tokens:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'apiTokens'>;
    try {
      return json(
        await ctx.runMutation(internal.adminApi.revokeToken, {
          id,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: audit -----------------------------------------------------------

http.route({
  path: '/api/v1/admin/audit',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:audit:read'))) return ADMIN_UNAUTH();
    const sp = new URL(req.url).searchParams;
    const sinceRaw = sp.get('since');
    const since = sinceRaw && Number.isFinite(Number(sinceRaw)) ? Number(sinceRaw) : undefined;
    return json(
      await ctx.runQuery(internal.adminApi.auditList, {
        cursor: sp.get('cursor') ?? undefined,
        action: sp.get('action') ?? undefined,
        actorType: sp.get('actorType') ?? undefined,
        since,
        targetType: sp.get('targetType') ?? undefined,
        targetId: sp.get('targetId') ?? undefined,
        limit: sp.get('limit') ? Number(sp.get('limit')) || undefined : undefined,
      }),
    );
  }),
});

// --- admin: status (operator dashboard + Ansible health-gate) ---------------

http.route({
  path: '/api/v1/admin/status',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:status:read');
    if (!admin) return ADMIN_UNAUTH();
    const status = await ctx.runQuery(internal.adminApi.statusSummary, {});
    if (!admin.adminUserId) return json(status);
    // A stable browser preference namespace, independent of the session and its credentials.
    return json({
      ...status,
      preferenceScope: await sha256Hex(`servers-preferences:${admin.adminUserId}`),
    });
  }),
});

// --- admin: client-IP self-diagnostic (verify TRUSTED_PROXY_HOPS / fronting) --
// Returns how THIS request's client IP resolved, for the caller's own request
// only — computed transiently, never stored/logged/audited (json() is no-store),
// consistent with the no-raw-IPs-at-rest posture. `chain`'s rightmost entry is
// the peer Caddy saw: if it shows the compose gateway (172.18.0.1) instead of the
// expected fronting peer, Docker's userland proxy masked the source → add the
// gateway to CADDY_TRUSTED_PROXIES and bump TRUSTED_PROXY_HOPS. See docs.
http.route({
  path: '/api/v1/admin/client-ip',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:status:read'))) return ADMIN_UNAUTH();
    const d = resolveClientIpDetailed(req);
    // What member-country detection would make of THIS request (transient,
    // never stored): the CDN country and whether the address is one of FCP's
    // own exits (open it through a node's tunnel to check the set).
    const { ownExits } = await ctx.runQuery(internal.memberCountry.ownExitsForDiagnostic, {});
    return json({
      resolvedIp: d.ip,
      rule: d.rule,
      hops: d.hops,
      chain: d.chain,
      country: resolveCountry(req),
      ownExit: isOwnExit(d.ip, ownExits),
    });
  }),
});

// GET /api/v1/admin/member-country/{userId}: where a member connects from, per
// active key (their choice, the guess with first and last seen, what delivery
// uses, what their last render handed out). Sealed and REQUIRED (no plaintext):
// member countries never cross the CDN in the clear. A signed-in admin's
// passkey session only: no token, whatever its scopes, even one that seals
// (an automation token has no business reading members' countries). Not
// audited (docs/privacy.md).
http.route({
  pathPrefix: '/api/v1/admin/member-country/',
  method: 'GET',
  handler: sealed(async (ctx, req) => {
    if (!(await resolveAdminCookie(ctx, req))) return ADMIN_UNAUTH();
    const id = lastPathSegment(req);
    if (!id) return errorJson('not_found', 'Not found', 404);
    try {
      const view = await ctx.runQuery(internal.memberCountry.adminView, { userId: id });
      return view ? json(view) : errorJson('not_found', 'No such user', 404);
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: theme (brand palette; shares the admin:settings:write scope) ----

http.route({
  path: '/api/v1/admin/theme',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ preset?: string; hue?: number | null }>(req);
    if (typeof body.preset !== 'string') {
      return errorJson('validation', 'preset is required', 400);
    }
    try {
      return json(
        await ctx.runMutation(internal.adminApi.setTheme, {
          preset: body.preset,
          hue: typeof body.hue === 'number' ? body.hue : null,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/verification',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{
      showPanel?: boolean;
      releaseUrl?: string;
      onionAddress?: string;
      sourceUrl?: string;
      extensionUrl?: string;
    }>(req);
    try {
      return json(
        await ctx.runMutation(internal.adminApi.setVerification, {
          showPanel: body.showPanel !== false, // default on
          releaseUrl: typeof body.releaseUrl === 'string' ? body.releaseUrl : '',
          onionAddress: typeof body.onionAddress === 'string' ? body.onionAddress : '',
          sourceUrl: typeof body.sourceUrl === 'string' ? body.sourceUrl : '',
          extensionUrl: typeof body.extensionUrl === 'string' ? body.extensionUrl : '',
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/site',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{
      bannerEnabled?: boolean;
      bannerText?: string;
      bannerLinkUrl?: string;
      bannerLinkLabel?: string;
      repoEnabled?: boolean;
      repoUrl?: string;
      tosUrl?: string;
      privacyUrl?: string;
      transparencyUrl?: string;
      socialXUrl?: string;
      socialMastodonUrl?: string;
      socialBlueskyUrl?: string;
      supportEmail?: string;
      heroTitle?: string;
      heroSubtitle?: string;
      heroTitles?: string[];
    }>(req);
    try {
      return json(
        await ctx.runMutation(internal.adminApi.setSiteConfig, {
          bannerEnabled: body.bannerEnabled === true,
          bannerText: typeof body.bannerText === 'string' ? body.bannerText : '',
          bannerLinkUrl: typeof body.bannerLinkUrl === 'string' ? body.bannerLinkUrl : undefined,
          bannerLinkLabel:
            typeof body.bannerLinkLabel === 'string' ? body.bannerLinkLabel : undefined,
          repoEnabled: body.repoEnabled === true,
          repoUrl: typeof body.repoUrl === 'string' ? body.repoUrl : '',
          tosUrl: typeof body.tosUrl === 'string' ? body.tosUrl : '',
          privacyUrl: typeof body.privacyUrl === 'string' ? body.privacyUrl : '',
          transparencyUrl: typeof body.transparencyUrl === 'string' ? body.transparencyUrl : '',
          socialXUrl: typeof body.socialXUrl === 'string' ? body.socialXUrl : '',
          socialMastodonUrl:
            typeof body.socialMastodonUrl === 'string' ? body.socialMastodonUrl : '',
          socialBlueskyUrl: typeof body.socialBlueskyUrl === 'string' ? body.socialBlueskyUrl : '',
          supportEmail: typeof body.supportEmail === 'string' ? body.supportEmail : '',
          heroTitle: typeof body.heroTitle === 'string' ? body.heroTitle : undefined,
          heroSubtitle: typeof body.heroSubtitle === 'string' ? body.heroSubtitle : undefined,
          heroTitles: Array.isArray(body.heroTitles) ? body.heroTitles : undefined,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// The home page image. The SPA sends the file as base64 in JSON (the PoP body
// hash covers text bodies), so the body cap is the image cap plus base64's
// third. The bytes are checked here (format, size, pixel size) before storing.
http.route({
  path: '/api/v1/admin/site/home-image',
  method: 'PUT',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ data?: unknown }>(req, {
      maxBytes: Math.ceil(MAX_SITE_IMAGE_BYTES / 3) * 4 + 1024,
    });
    const bytes = typeof body.data === 'string' ? decodeBase64(body.data) : null;
    if (!bytes) {
      return errorJson('site_image.bad_request', 'Send the image as base64 in `data`.', 400);
    }
    const check = checkSiteImage(bytes);
    if (!check.ok) return errorJson(check.code, check.message, 400);
    try {
      const homeImage = await ctx.runMutation(internal.siteImages.setHomeImage, {
        // decodeBase64's array owns its whole buffer.
        data: bytes.buffer,
        contentType: check.info.contentType,
        width: check.info.width,
        height: check.info.height,
        version: await siteImageVersion(bytes),
        actorAdminId: admin.adminUserId,
      });
      return json({ homeImage });
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/site/home-image',
  method: 'DELETE',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    try {
      await ctx.runMutation(internal.siteImages.resetHomeImage, {
        actorAdminId: admin.adminUserId,
      });
      return json({ homeImage: null });
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: operator alerts (opt-in webhook, ntfy-compatible) -----------------
// The GET carries no secret: booleans for the topic and the token, and only the
// webhook's origin. The sealed PATCH clears omitted secrets on an origin change.
// The test POST sends one notification.

http.route({
  path: '/api/v1/admin/alerts',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.alerts.view, {}));
  }),
});

http.route({
  path: '/api/v1/admin/alerts',
  method: 'PATCH',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    const str = (k: string) => (typeof body[k] === 'string' ? (body[k] as string) : undefined);
    try {
      await ctx.runMutation(internal.alerts.setConfig, {
        ...(typeof body.enabled === 'boolean' ? { enabled: body.enabled } : {}),
        ...(str('url') !== undefined ? { url: str('url') } : {}),
        ...(str('topic') !== undefined ? { topic: str('topic') } : {}),
        ...(str('token') !== undefined ? { token: str('token') } : {}),
        actorAdminId: admin.adminUserId,
      });
      return json(await ctx.runQuery(internal.alerts.view, {}));
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/alerts/test',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    return json(await ctx.runAction(internal.alerts.sendTest, {}));
  }),
});

// --- admin: Telegram gift shop (Admin -> Billing -> Telegram bot) --------------
// Settings + the webhook's state at Telegram. The bot token is write-only
// (sealed PATCH, blank = unchanged); the webhook secret is made by Register.
// The view says whether each is set, never the values.

http.route({
  path: '/api/v1/admin/telegram',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    const [config, webhook] = await Promise.all([
      ctx.runQuery(internal.telegramAdmin.view, {}),
      ctx.runAction(internal.telegramAdmin.webhookStatus, {}),
    ]);
    return json({ ...config, webhook });
  }),
});

http.route({
  path: '/api/v1/admin/telegram',
  method: 'PATCH',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    const bool = (k: string) => (typeof body[k] === 'boolean' ? { [k]: body[k] as boolean } : {});
    const prices = Array.isArray(body.starsPrices)
      ? (body.starsPrices as unknown[]).map((p) => {
          const r = (p ?? {}) as Record<string, unknown>;
          return { months: Number(r.months), stars: Number(r.stars) };
        })
      : undefined;
    try {
      await ctx.runMutation(internal.telegramAdmin.setConfig, {
        ...bool('enabled'),
        ...bool('starsEnabled'),
        ...(typeof body.botUsername === 'string' ? { botUsername: body.botUsername } : {}),
        ...(typeof body.botToken === 'string' ? { botToken: body.botToken } : {}),
        ...(typeof body.termsUrl === 'string' ? { termsUrl: body.termsUrl } : {}),
        ...(typeof body.starsValuePer1000 === 'number'
          ? { starsValuePer1000: body.starsValuePer1000 }
          : {}),
        ...(prices ? { starsPrices: prices } : {}),
        actorAdminId: admin.adminUserId,
      });
      return json(await ctx.runQuery(internal.telegramAdmin.view, {}));
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/telegram/webhook',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ action?: unknown }>(req);
    if (body.action !== 'register' && body.action !== 'remove') {
      return errorJson('validation', 'action must be register or remove', 400);
    }
    try {
      await ctx.runAction(internal.telegramAdmin.setWebhook, {
        action: body.action,
        actorAdminId: admin.adminUserId,
      });
      return json(await ctx.runAction(internal.telegramAdmin.webhookStatus, {}));
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: analytics origin (self-hosted Umami) ------------------------------
// The umamiUrl/websiteId are ADMIN-READABLE here but never public (publicConfig
// projects only the enabled bit). The PATCH pre-computes the truncated URL hash
// for the audit trail here (Web Crypto is action-side only) so a repoint of the
// exfiltration-capable endpoint is detectable without the host ever being stored.

http.route({
  path: '/api/v1/admin/analytics',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.analytics.getConfig, {}));
  }),
});

http.route({
  path: '/api/v1/admin/analytics',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{
      enabled?: boolean;
      umamiUrl?: string;
      websiteId?: string;
      forwardIp?: boolean;
      ipHeader?: string;
      geoMode?: string;
    }>(req);
    const geoMode = sanitizeGeoMode(body.geoMode);
    if (body.forwardIp === true && geoMode === 'full' && !admin.adminUserId) {
      return errorJson('auth.forbidden', 'Forwarding visitor IPs requires an admin session', 403);
    }
    // Hash the CLEANED url (what will actually be stored/used) — sanitize here
    // with the same function the mutation applies, so the hash matches.
    const cleanUrl = sanitizeUmamiUrl(typeof body.umamiUrl === 'string' ? body.umamiUrl : '');
    try {
      return json(
        await ctx.runMutation(internal.adminApi.setAnalyticsConfig, {
          // Booleans use `=== true` (missing → OFF): both default off.
          enabled: body.enabled === true,
          umamiUrl: typeof body.umamiUrl === 'string' ? body.umamiUrl : '',
          websiteId: typeof body.websiteId === 'string' ? body.websiteId : '',
          forwardIp: body.forwardIp === true,
          ipHeader: typeof body.ipHeader === 'string' ? body.ipHeader : '',
          geoMode,
          umamiUrlHash: cleanUrl === '' ? '' : (await sha256Hex(cleanUrl)).slice(0, 8),
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: member issue telemetry (Admin → Telemetry) ------------------------
// Config = admin:settings scopes (it changes what gets collected); the
// aggregations + raw events read under admin:audit:read (it is event data,
// like the audit log it sits beside).

http.route({
  path: '/api/v1/admin/telemetry',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.issueReports.getConfig, {}));
  }),
});

http.route({
  path: '/api/v1/admin/telemetry',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{
      enabled?: boolean;
      cloudflareEnabled?: boolean;
      collectCountry?: boolean;
      collectCity?: boolean;
      collectAsn?: boolean;
      asnHeader?: string;
      retentionDays?: number;
      returnQuestion?: boolean;
    }>(req);
    try {
      return json(
        await ctx.runMutation(internal.issueReports.setConfig, {
          // Recording defaults ON (reasons are core diagnostics); the
          // Cloudflare geo sourcing defaults OFF (must match the fronting).
          enabled: body.enabled !== false,
          cloudflareEnabled: body.cloudflareEnabled === true,
          collectCountry: body.collectCountry !== false,
          collectCity: body.collectCity !== false,
          collectAsn: body.collectAsn !== false,
          asnHeader: typeof body.asnHeader === 'string' ? body.asnHeader : '',
          retentionDays: typeof body.retentionDays === 'number' ? body.retentionDays : 90,
          ...(typeof body.returnQuestion === 'boolean'
            ? { returnQuestion: body.returnQuestion }
            : {}),
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/telemetry/return-question',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:audit:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.returnQuestion.summary, {}));
  }),
});

http.route({
  path: '/api/v1/admin/telemetry/summary',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:audit:read'))) return ADMIN_UNAUTH();
    // Either a trailing ?window=<ms> ending now, or an explicit ?from=<ms>
    // (+ optional ?to=<ms>) custom date range. The query clamps the span.
    const params = new URL(req.url).searchParams;
    const windowMs = Number(params.get('window') ?? '');
    const fromMs = Number(params.get('from') ?? '');
    const toMs = Number(params.get('to') ?? '');
    return json(
      await ctx.runAction(internal.issueReports.summary, {
        ...(Number.isFinite(fromMs) && fromMs > 0
          ? {
              sinceMs: fromMs,
              ...(Number.isFinite(toMs) && toMs > 0 ? { untilMs: toMs } : {}),
            }
          : { windowMs: Number.isFinite(windowMs) && windowMs > 0 ? windowMs : 7 * 86_400_000 }),
      }),
    );
  }),
});

http.route({
  path: '/api/v1/admin/telemetry/events',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:audit:read'))) return ADMIN_UNAUTH();
    const url = new URL(req.url);
    const cursor = url.searchParams.get('cursor') ?? undefined;
    const limit = Number(url.searchParams.get('limit') ?? '');
    return json(
      await ctx.runQuery(internal.issueReports.recent, {
        cursor,
        limit: Number.isFinite(limit) && limit > 0 ? limit : undefined,
      }),
    );
  }),
});

// --- admin: the censored-country list (lib/censoredCountries.ts) -------------
// One list: server names judged per country, members' choices, the countries
// edges are probed from, the opt-in for name checks from inside, the status
// matrix rows and the mode suggestion. PUT replaces the whole list.

http.route({
  path: '/api/v1/admin/censored-countries',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.censoredCountries.view, {}));
  }),
});

http.route({
  path: '/api/v1/admin/censored-countries',
  method: 'PUT',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ countries?: unknown }>(req);
    try {
      return json(
        await ctx.runMutation(internal.censoredCountries.set, {
          countries: body.countries,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: status page (incidents + censorship matrix) ---

http.route({
  path: '/api/v1/admin/status/page',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.statusPage.getPageConfig, {}));
  }),
});

http.route({
  path: '/api/v1/admin/status/page',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ rows?: unknown; configFetch?: unknown }>(req);
    try {
      return json(
        await ctx.runMutation(internal.statusPage.setPageConfig, {
          rows: body.rows,
          configFetch: body.configFetch,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/status/incidents',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    return json({ incidents: await ctx.runQuery(internal.statusPage.listIncidents, {}) });
  }),
});

http.route({
  path: '/api/v1/admin/status/incidents',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.statusPage.createIncident, {
          input: body,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/status/incidents/',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'statusIncidents'>;
    const body = await readJson<Record<string, unknown>>(req);
    const { resolve, ...input } = body;
    try {
      return json(
        await ctx.runMutation(internal.statusPage.updateIncident, {
          id,
          input: Object.keys(input).length > 0 ? input : undefined,
          resolve: typeof resolve === 'boolean' ? resolve : undefined,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/status/incidents/',
  method: 'DELETE',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'statusIncidents'>;
    try {
      return json(
        await ctx.runMutation(internal.statusPage.deleteIncident, {
          id,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: referral program config (the Admin → Billing "Referrals" card) ---

http.route({
  path: '/api/v1/admin/referrals/config',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.referrals.getConfig, {}));
  }),
});

http.route({
  path: '/api/v1/admin/referrals/config',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.referrals.setConfig, {
          enabled: typeof body.enabled === 'boolean' ? body.enabled : undefined,
          refereeBonusDays:
            typeof body.refereeBonusDays === 'number' ? body.refereeBonusDays : undefined,
          referrerBonusDays:
            typeof body.referrerBonusDays === 'number' ? body.referrerBonusDays : undefined,
          vestingDays: typeof body.vestingDays === 'number' ? body.vestingDays : undefined,
          maxRewardsPerMonth:
            typeof body.maxRewardsPerMonth === 'number' ? body.maxRewardsPerMonth : undefined,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: settings --------------------------------------------------------
http.route({
  path: '/api/v1/admin/settings',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    const settings = await ctx.runQuery(internal.appSettings.resolved, {});
    return json({ settings });
  }),
});

http.route({
  path: '/api/v1/admin/settings',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    const validKeys = new Set(Object.keys(SETTINGS_DEFAULTS));
    for (const key of Object.keys(body)) {
      if (!validKeys.has(key)) {
        return errorJson('validation', `Unknown setting "${key}"`, 400);
      }
    }
    // One transaction (Review P3): the whole patch applies or none, so a mid-way
    // failure can't leave settings half-updated with no indication which half.
    await ctx.runMutation(internal.appSettings.setMany, {
      entries: Object.entries(body).map(([key, value]) => ({
        key,
        value: JSON.stringify(value),
      })),
      updatedByAdminId: admin.adminUserId,
    });
    const settings = await ctx.runQuery(internal.appSettings.resolved, {});
    return json({ settings });
  }),
});

// --- admin: DNS in app configs --------------------------------------------------
// The tunnel resolver the subscription templates name (convex/templateDns.ts).
// Its own route, not the generic settings PATCH: a value here reaches every
// member's app config, so the write is checked strictly (public IPv4 only).

http.route({
  path: '/api/v1/admin/template-dns',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.templateDns.adminView, {}));
  }),
});

http.route({
  path: '/api/v1/admin/template-dns',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ tunnel?: unknown; reset?: unknown }>(req);
    try {
      if (body.reset === true)
        return json(
          await ctx.runMutation(internal.templateDns.set, {
            reset: true,
            actorAdminId: admin.adminUserId,
          }),
        );
      if (typeof body.tunnel !== 'string')
        return errorJson('validation', 'tunnel is required', 400);
      return json(
        await ctx.runMutation(internal.templateDns.set, {
          tunnel: body.tunnel,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: rate-limit policies (W2) ----------------------------------------

http.route({
  path: '/api/v1/admin/rate-limits',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json({ policies: await ctx.runQuery(internal.rateLimits.listPolicies, {}) });
  }),
});

http.route({
  path: '/api/v1/admin/rate-limits',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{
      policyKey?: string;
      max?: number;
      windowMs?: number;
      enabled?: boolean;
      // `reset: true` reverts the policy to its compiled default (deletes the
      // stored override); the tuning fields are then ignored.
      reset?: boolean;
    }>(req);
    if (typeof body.policyKey !== 'string') {
      return errorJson('validation', 'policyKey is required', 400);
    }
    try {
      if (body.reset === true) {
        await ctx.runMutation(internal.rateLimits.resetPolicy, {
          policyKey: body.policyKey,
          actorAdminId: admin.adminUserId,
        });
        return json({ policies: await ctx.runQuery(internal.rateLimits.listPolicies, {}) });
      }
      if (
        typeof body.max !== 'number' ||
        typeof body.windowMs !== 'number' ||
        typeof body.enabled !== 'boolean'
      ) {
        return errorJson('validation', 'policyKey, max, windowMs, enabled are required', 400);
      }
      await ctx.runMutation(internal.rateLimits.setPolicy, {
        policyKey: body.policyKey,
        max: body.max,
        windowMs: body.windowMs,
        enabled: body.enabled,
        actorAdminId: admin.adminUserId,
      });
      return json({ policies: await ctx.runQuery(internal.rateLimits.listPolicies, {}) });
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: billing (self-service membership) -------------------------------

// Revenue-over-time series for the Admin → Billing chart. Sums only, no user
// data — but it still exposes income figures, so it stays on the same scope as
// the overview it sits beside.
http.route({
  path: '/api/v1/admin/billing/revenue',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:users:read'))) return ADMIN_UNAUTH();
    const params = new URL(req.url).searchParams;
    const windowMs = Number(params.get('window') ?? '');
    const fromMs = Number(params.get('from') ?? '');
    const toMs = Number(params.get('to') ?? '');
    return json(
      await ctx.runAction(internal.adminApi.billingRevenueSeries, {
        ...(Number.isFinite(fromMs) && fromMs > 0
          ? {
              sinceMs: fromMs,
              ...(Number.isFinite(toMs) && toMs > 0 ? { untilMs: toMs } : {}),
            }
          : { windowMs: Number.isFinite(windowMs) && windowMs > 0 ? windowMs : 30 * 86_400_000 }),
      }),
    );
  }),
});

http.route({
  path: '/api/v1/admin/billing',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    // Orders carry userId + support handles → user-data scope, not settings.
    if (!(await resolveAdmin(ctx, req, 'admin:users:read'))) return ADMIN_UNAUTH();
    const u = new URL(req.url);
    const limitRaw = u.searchParams.get('limit');
    const limit = limitRaw ? Number(limitRaw) : undefined;
    return json(
      await ctx.runQuery(internal.adminApi.billingOverview, {
        cursor: u.searchParams.get('cursor') ?? undefined,
        status: u.searchParams.get('status') ?? undefined,
        limit: Number.isFinite(limit) ? limit : undefined,
      }),
    );
  }),
});

http.route({
  path: '/api/v1/admin/billing/config',
  method: 'PATCH',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.adminApi.setBillingConfig, {
          patch: body,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/billing/test-connection',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    // Read-only probe (same scope convention as backend-servers/test-connection).
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    const body = await readJson<{ processor?: string }>(req);
    if (
      body.processor !== 'nowpayments' &&
      body.processor !== 'btcpay' &&
      body.processor !== 'stripe' &&
      body.processor !== 'paypal'
    ) {
      return errorJson('validation', 'unknown processor', 400);
    }
    return json(
      await ctx.runAction(internal.billing.testProcessorConnection, {
        processor: body.processor,
      }),
    );
  }),
});

// Read-only check of the direct-checkout coin allowlist against the
// NOWPayments account (Admin -> Billing "Check coins"). Creates nothing.
http.route({
  path: '/api/v1/admin/billing/check-coins',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runAction(internal.billing.checkDirectCoins, {}));
  }),
});

// POST /api/v1/admin/billing/orders/{id}/{op}, op ∈ grant | dismiss (no body).
// grant: deliver what the order bought (the same grant as a full payment) for
// a held `underpaid` order or one stuck pending/confirming/expired; a gift's
// codes go to the buyer's own account reveal, never into this response.
// dismiss: close a held `underpaid` order as failed. Same scope as granting a
// membership from the user's page, but a passkey ADMIN SESSION only (like code
// minting): a gift grant mints transferable codes, so an `fsv1_` token must
// not be able to turn an unpaid gift checkout into codes. Unsealed: the
// response is order facts only.
http.route({
  pathPrefix: '/api/v1/admin/billing/orders/',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:users:write');
    if (!admin) return ADMIN_UNAUTH();
    if (!admin.adminUserId) {
      return errorJson('auth.forbidden', 'Resolving an order requires an admin session', 403);
    }
    const parts = new URL(req.url).pathname
      .slice('/api/v1/admin/billing/orders/'.length)
      .split('/');
    const [orderId, op] = parts;
    if (parts.length !== 2 || !orderId || (op !== 'grant' && op !== 'dismiss')) {
      return errorJson('not_found', 'Unknown billing order operation', 404);
    }
    try {
      if (op === 'grant') {
        return json(
          await ctx.runAction(internal.billing.adminGrantOrder, {
            orderId,
            actorAdminId: admin.adminUserId,
          }),
        );
      }
      return json(
        await ctx.runMutation(internal.billing.dismissUnderpaidOrder, {
          orderId,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// The connection-mode catalog admin surface (DB-driven; full CRUD lands with
// the per-entity routes in phase 3 — this GET is the editor's read).
// GET: families + leaf modes with full CMS fields and per-backend placement
// SUMMARIES (bound + counts, never a config). Needed because publicConfig
// omits disabled entries, so the admin UI cannot reconstruct the catalog from it.
http.route({
  path: '/api/v1/admin/connection-modes',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.adminApi.getConnectionModes, {}));
  }),
});

// Explicit field picks (never `...body`): the mutations use strict validators,
// so an extra client field would 500 the whole request instead of being ignored
// (the test-connection/Ansible trap).
function pickModeFields(body: Record<string, unknown>) {
  const out: Record<string, unknown> = {};
  for (const k of [
    'family',
    'label',
    'description',
    'deliveryStyle',
    'enabled',
    'isFamilyDefault',
    'isCensorshipRecommended',
    'backends',
    'order',
    'makeDefault',
    'fallbackModeSlug',
    'bundleModeSlugs',
  ]) {
    if (body[k] !== undefined) out[k] = body[k];
  }
  return out;
}

function pickFamilyFields(body: Record<string, unknown>) {
  const out: Record<string, unknown> = {};
  for (const k of ['label', 'description', 'audience', 'iconId', 'enabled', 'order']) {
    if (body[k] !== undefined) out[k] = body[k];
  }
  return out;
}

http.route({
  path: '/api/v1/admin/connection-modes',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.connectionModes.createMode, {
          ...pickModeFields(body),
          slug: typeof body.slug === 'string' ? body.slug : '',
          label: typeof body.label === 'string' ? body.label : '',
          family: typeof body.family === 'string' ? body.family : '',
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// Refresh a bundle mode's keys ("Automatic", convex/bundleKeys.ts): every key
// gains a group of each member mode it lacks and its backend now offers.
// Before the per-mode prefix routes so the path is never read as a mode slug.
http.route({
  path: '/api/v1/admin/connection-modes/refresh-bundle-keys',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.bundleKeys.start, {
          slug: typeof body.slug === 'string' ? body.slug : '',
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// Set up FCP's Done: the default becomes the first mode a node serves
// (setupFlow.finish), never one whose pool is empty or unread. Before the
// per-mode PATCH prefix so the path is never read as a mode slug.
http.route({
  path: '/api/v1/admin/connection-modes/served-default',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    try {
      return json(
        await ctx.runMutation(internal.setupFlow.finish, { actorAdminId: admin.adminUserId }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/connection-modes/',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const slug = decodeURIComponent(lastPathSegment(req));
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.connectionModes.updateMode, {
          ...pickModeFields(body),
          slug,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/connection-modes/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const slug = decodeURIComponent(lastPathSegment(req));
    try {
      return json(
        await ctx.runMutation(internal.connectionModes.removeMode, {
          slug,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/connection-mode-families',
  method: 'POST',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.connectionModes.createFamily, {
          ...pickFamilyFields(body),
          slug: typeof body.slug === 'string' ? body.slug : '',
          label: typeof body.label === 'string' ? body.label : '',
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/connection-mode-families/',
  method: 'PATCH',
  handler: guard(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const slug = decodeURIComponent(lastPathSegment(req));
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.connectionModes.updateFamily, {
          ...pickFamilyFields(body),
          slug,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/connection-mode-families/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const slug = decodeURIComponent(lastPathSegment(req));
    try {
      return json(
        await ctx.runMutation(internal.connectionModes.removeFamily, {
          slug,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- generic per-backend placement binding ------------------------------------
// Path shape: /api/v1/admin/backends/{backend}/mode-placements. (Succeeded the
// Remnawave-only /admin/remnawave/mode-placements route; its byte-compatible
// alias was removed 2026-07-30 once the Ansible role converged on this one.)

function backendFromPlacementPath(req: Request): BackendId | null {
  const parts = new URL(req.url).pathname.split('/').filter(Boolean);
  // ['api','v1','admin','backends','<backend>','mode-placements']
  const candidate = parts[4];
  return candidate && isBackendId(candidate) && parts[5] === 'mode-placements' ? candidate : null;
}

http.route({
  pathPrefix: '/api/v1/admin/backends/',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    const backend = backendFromPlacementPath(req);
    if (!backend) return errorJson('not_found', 'unknown backend route', 404);
    const summaries = await ctx.runQuery(internal.connectionModes.placementSummaries, {});
    return json({
      backend,
      placements: Object.entries(summaries).flatMap(([modeId, list]) =>
        list
          .filter((e) => e.backendId === backend)
          .map((e) => ({ modeId, bound: e.bound, boundCount: e.boundCount })),
      ),
    });
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/backends/',
  method: 'PATCH',
  handler: sealed(async (ctx, req) => {
    // Rebinding a mode's pools moves every new key: a manage write, never the
    // node role's fleet token.
    const admin = await resolveAdmin(ctx, req, 'admin:servers:manage');
    if (!admin) return ADMIN_UNAUTH();
    const backend = backendFromPlacementPath(req);
    if (!backend) return errorJson('not_found', 'unknown backend route', 404);
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.connectionModes.setModePlacements, {
          backend,
          patch: body,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: membership codes (W4) -------------------------------------------

http.route({
  path: '/api/v1/admin/membership-codes',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:users:read'))) return ADMIN_UNAUTH();
    const sp = new URL(req.url).searchParams;
    const limitRaw = sp.get('limit');
    const limit = limitRaw ? Number(limitRaw) : undefined;
    return json(
      await ctx.runQuery(internal.membershipCodes.listCodes, {
        status: sp.get('status') ?? undefined,
        cursor: sp.get('cursor') ?? undefined,
        limit: Number.isFinite(limit) ? limit : undefined,
      }),
    );
  }),
});

http.route({
  path: '/api/v1/admin/membership-codes',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:users:write');
    if (!admin) return ADMIN_UNAUTH();
    // Minting must be attributed to a concrete admin row (like token creation).
    if (!admin.adminUserId) {
      return errorJson('auth.forbidden', 'Code minting requires an admin session', 403);
    }
    const body = await readJson<{
      tierId?: string;
      durationDays?: number;
      count?: number;
      note?: string;
    }>(req);
    if (!body.tierId || typeof body.durationDays !== 'number' || typeof body.count !== 'number') {
      return errorJson('validation', 'tierId, durationDays, count are required', 400);
    }
    try {
      const minted = await ctx.runAction(internal.membershipCodes.mintCodes, {
        tierId: body.tierId as Id<'tiers'>,
        durationDays: body.durationDays,
        count: body.count,
        note: body.note,
        actorAdminId: admin.adminUserId,
      });
      return json(minted);
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/membership-codes/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:users:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'redemptionCodes'>;
    try {
      return json(
        await ctx.runMutation(internal.membershipCodes.revokeCode, {
          id,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: backend servers (instances) -------------------------------------

http.route({
  path: '/api/v1/admin/backend-servers',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.adminApi.backendServersList, {}));
  }),
});

// --- admin: Remnawave-specific config (namespaced /admin/remnawave/*) --------
// Backend-specific surface, kept OFF the generic admin API so FCP stays
// backend-agnostic. Reuses the admin:servers:* scopes (same class as
// backend-servers). Mode group UUIDs are write-only; node load is read-only.

// GET /api/v1/admin/remnawave/node-stats: per-placement node-load snapshots (the
// node-placement picker's input), read-only for the admin CMS. Placement handles
// (mode group UUIDs) are shown — the admin set them; they never reach public config.
http.route({
  path: '/api/v1/admin/remnawave/node-stats',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    return json({
      nodes: await ctx.runQuery(internal.remnawaveNodes.listNodeStats, {}),
      // Pool SIZES per mode (never the UUIDs) — the placement editor's
      // "N mode groups bound" feedback.
      placements: await ctx.runQuery(internal.remnawaveNodes.listModePlacementCounts, {}),
    });
  }),
});

// (The legacy PATCH /api/v1/admin/remnawave/mode-placements alias — kept while
// ansible-role-freesocks still targeted it with pre-rename mode ids — was
// REMOVED 2026-07-30 after both stacks converged on the role version that
// PATCHes the generic /api/v1/admin/backends/remnawave/mode-placements route.)

// GET /api/v1/admin/remnawave/logging-status: dry-run report of the Xray
// no-client-IP-logging posture across every Remnawave config profile (read-only;
// touches the backend API but writes nothing).
http.route({
  path: '/api/v1/admin/remnawave/logging-status',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    try {
      return json(
        await ctx.runAction(internal.backendServers.hardenRemnawaveLogging, { dryRun: true }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// GET /api/v1/admin/remnawave/logging-last-check: the newest logging-privacy
// check, whoever ran it (the hourly `logging-privacy` cron, or an admin's Check /
// Apply), as counts + a time; `lastCheck` is null until one has run. Reads the
// stored record only: never touches a backend.
http.route({
  path: '/api/v1/admin/remnawave/logging-last-check',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    return json({
      lastCheck: await ctx.runQuery(internal.backendServers.getLoggingLastCheck, {}),
    });
  }),
});

// POST /api/v1/admin/remnawave/harden-logging: enforce the no-client-IP-logging
// posture on every Remnawave config profile (safe read-modify-write of the Xray
// log/policy — preserves transports/Reality/routing; restarts the affected nodes).
// Audited by counts only (no config content).
http.route({
  path: '/api/v1/admin/remnawave/harden-logging',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:write');
    if (!admin) return ADMIN_UNAUTH();
    try {
      const report = await ctx.runAction(internal.backendServers.hardenRemnawaveLogging, {
        dryRun: false,
        actorAdminId: admin.adminUserId ?? undefined,
      });
      const profilesTotal = report.instances.reduce((n, i) => n + i.profiles.length, 0);
      const profilesChanged = report.instances.reduce(
        (n, i) => n + i.profiles.filter((p) => p.changed).length,
        0,
      );
      await ctx.runMutation(internal.audit.record, {
        actorType: 'admin',
        actorId: admin.adminUserId,
        action: 'admin.remnawave.logging_hardened',
        targetType: 'backend',
        payload: { instances: report.instances.length, profilesChanged, profilesTotal },
      });
      return json(report);
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/backend-servers',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, SERVER_WRITE_SCOPES);
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    if (!isBackendId(body.backend)) {
      return errorJson('validation', 'backend must be "remnawave" or "outline"', 400);
    }
    try {
      return json(
        await ctx.runMutation(internal.adminApi.createBackendServer, {
          ...body,
          actorAdminId: admin.adminUserId,
          limited: limitedServerWriter(admin),
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// POST /api/v1/admin/backend-servers/test-connection: exact path, so it wins
// over the pathPrefix below (which only handles PATCH/DELETE anyway).
http.route({
  path: '/api/v1/admin/backend-servers/test-connection',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:servers:read'))) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    if (!isBackendId(body.backend)) {
      return json({ ok: false, error: 'Pick a backend type first' });
    }
    // Forward ONLY the connection fields the action declares. Convex arg
    // validators are strict, so a caller that reuses the fuller upsert body
    // (which carries name/slug/isActive/… — e.g. the Ansible role, or a future
    // client) would otherwise be rejected here and 500 instead of getting an
    // {ok} verdict. Be liberal in what this read-only probe accepts.
    const result = await ctx.runAction(internal.adminApi.testBackendConnection, {
      backend: body.backend,
      // Editing an existing instance: blank secret fields fall back to the
      // STORED config server-side (secrets never round-trip to the client).
      id: body.id,
      baseUrl: body.baseUrl,
      apiToken: body.apiToken,
      apiUrl: body.apiUrl,
      websocketEnabled: body.websocketEnabled,
      websocketDomain: body.websocketDomain,
    } as never);
    return json(result);
  }),
});

// PUT /api/v1/admin/backend-servers/by-slug/{slug}: idempotent upsert (for the
// Ansible role / IaC). A different METHOD than the PATCH/DELETE pathPrefix below,
// so the two never collide; the slug comes from the path (authoritative).
http.route({
  pathPrefix: '/api/v1/admin/backend-servers/by-slug/',
  method: 'PUT',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, SERVER_WRITE_SCOPES);
    if (!admin) return ADMIN_UNAUTH();
    const slug = decodeURIComponent(lastPathSegment(req));
    const body = await readJson<Record<string, unknown>>(req);
    if (!isBackendId(body.backend)) {
      return errorJson('validation', 'backend must be "remnawave" or "outline"', 400);
    }
    try {
      return json(
        await ctx.runMutation(internal.adminApi.upsertBackendServerBySlug, {
          ...body,
          slug,
          actorAdminId: admin.adminUserId,
          limited: limitedServerWriter(admin),
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// DELETE /api/v1/admin/backend-servers/by-slug/{slug}: idempotent slug-addressed
// delete (migrate / IaC). The longer prefix wins over the by-id DELETE below.
http.route({
  pathPrefix: '/api/v1/admin/backend-servers/by-slug/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:manage');
    if (!admin) return ADMIN_UNAUTH();
    const slug = decodeURIComponent(lastPathSegment(req));
    try {
      return json(
        await ctx.runMutation(internal.adminApi.deleteBackendServerBySlug, {
          slug,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/backend-servers/',
  method: 'PATCH',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:manage');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'backendServers'>;
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.adminApi.updateBackendServer, {
          id,
          ...body,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/backend-servers/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:servers:manage');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'backendServers'>;
    try {
      return json(
        await ctx.runMutation(internal.adminApi.deleteBackendServer, {
          id,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: S3 mirror providers (subscription mirrors) ----------------------
// Storage config, so it shares the `admin:settings:*` scope with billing config.
// The secret (secretAccessKey) is never returned (set/not-set boolean) or logged.

http.route({
  path: '/api/v1/admin/mirror-providers',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.mirrorProviders.listForAdmin, {}));
  }),
});

http.route({
  path: '/api/v1/admin/mirror-providers',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.mirrorProviders.create, {
          ...body,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// Exact path wins over the pathPrefix PATCH/DELETE below.
http.route({
  path: '/api/v1/admin/mirror-providers/test-connection',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    // settings:WRITE, not read (Review D-M4): testProviderConnection performs a
    // state-changing PutObject probe against an operator-supplied endpoint, so
    // a read-scoped token must not be able to drive it.
    if (!(await resolveAdmin(ctx, req, 'admin:settings:write'))) return ADMIN_UNAUTH();
    const body = await readJson<Record<string, unknown>>(req);
    // Same strict-validator hygiene as backend-servers/test-connection: forward
    // only the fields testProviderConnection declares, so a caller that reuses a
    // fuller provider body (name/publicUrl/…) gets an {ok} verdict, not a 500.
    const result = await ctx.runAction(internal.storage.testProviderConnection, {
      endpoint: body.endpoint,
      bucket: body.bucket,
      region: body.region,
      accessKeyId: body.accessKeyId,
      secretAccessKey: body.secretAccessKey,
      // Read back through the public URL when given (an SSRF-checked infra URL).
      ...(typeof body.publicUrl === 'string' && checkInfraUrl(body.publicUrl).ok
        ? { publicUrl: body.publicUrl }
        : {}),
    } as never);
    return json(result);
  }),
});

// --- admin: mirror sync (the ledger, convex/mirrorCopies.ts) -----------------
// Counts, attention figures and per-copy detail. No secrets: states, times,
// hash prefixes and ids, never an object path or URL (each is a capability).

http.route({
  path: '/api/v1/admin/mirror-sync',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:read'))) return ADMIN_UNAUTH();
    const url = new URL(req.url);
    const raw = url.searchParams.get('state');
    const state =
      raw === 'in_sync' || raw === 'stale' || raw === 'failing' || raw === 'never'
        ? raw
        : undefined;
    const cursor = url.searchParams.get('cursor') || null;
    const [summary, list] = await Promise.all([
      ctx.runQuery(internal.mirrorCopies.summary, {}),
      ctx.runQuery(internal.mirrorCopies.listForAdmin, {
        ...(state ? { state } : {}),
        cursor,
        numItems: 50,
      }),
    ]);
    return json({ summary, ...list });
  }),
});

http.route({
  path: '/api/v1/admin/mirror-sync/recheck',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:settings:write'))) return ADMIN_UNAUTH();
    const body = await readJson<{ id?: unknown }>(req);
    if (typeof body.id !== 'string' || !/^[a-z0-9]{10,64}$/.test(body.id))
      return errorJson('validation', 'A mirror copy id is required', 400);
    const ref = await ctx
      .runQuery(internal.mirrorCopies.copyRef, { id: body.id as Id<'mirrorCopies'> })
      .catch(() => null);
    if (!ref) return errorJson('not_found', 'Mirror copy not found', 404);
    await ctx.scheduler.runAfter(0, internal.storage.recheckCopy, {
      id: body.id as Id<'mirrorCopies'>,
    });
    return json({ ok: true });
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/mirror-providers/',
  method: 'PATCH',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'mirrorProviders'>;
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.mirrorProviders.update, {
          id,
          ...body,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/mirror-providers/',
  method: 'DELETE',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const id = lastPathSegment(req) as Id<'mirrorProviders'>;
    try {
      return json(
        await ctx.runMutation(internal.mirrorProviders.remove, {
          id,
          actorAdminId: admin.adminUserId,
        }),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// PUT /api/v1/admin/mirror-providers/by-name/{name}: idempotent upsert (IaC).
// PUT, so it never collides with the by-id PATCH/DELETE prefix routes above.
http.route({
  pathPrefix: '/api/v1/admin/mirror-providers/by-name/',
  method: 'PUT',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:settings:write');
    if (!admin) return ADMIN_UNAUTH();
    const name = decodeURIComponent(lastPathSegment(req));
    const body = await readJson<Record<string, unknown>>(req);
    try {
      return json(
        await ctx.runMutation(internal.mirrorProviders.upsertByName, {
          ...body,
          name,
          actorAdminId: admin.adminUserId,
        } as never),
      );
    } catch (err) {
      return adminError(err);
    }
  }),
});

// --- admin: config donations (docs/config-donations.md) ----------------------
// Keys FCP gives to outside platforms. Its own scopes: handing out configs is
// neither a settings nor a servers write. No answer ever carries a platform's
// token (set/not-set boolean) or a share link.

const donationPlatformOf = (raw: unknown): DonationPlatformId | null => {
  const parsed = DonationPlatformId.safeParse(raw);
  return parsed.success ? parsed.data : null;
};
const NO_SUCH_PLATFORM = () => errorJson('not_found', 'No such donation platform', 404);

http.route({
  path: '/api/v1/admin/config-donations',
  method: 'GET',
  handler: httpAction(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:donations:read'))) return ADMIN_UNAUTH();
    return json(await ctx.runQuery(internal.configDonations.view, {}));
  }),
});

http.route({
  pathPrefix: '/api/v1/admin/config-donations/',
  method: 'PATCH',
  handler: sealed(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:donations:write');
    if (!admin) return ADMIN_UNAUTH();
    const platform = donationPlatformOf(lastPathSegment(req));
    if (!platform) return NO_SUCH_PLATFORM();
    const patch = DonationSettingsPatch.safeParse(await readJson<Record<string, unknown>>(req));
    if (!patch.success) return errorJson('validation', 'Check the settings and try again', 400);
    try {
      await ctx.runMutation(internal.configDonations.saveSettings, {
        platform,
        ...patch.data,
        actorAdminId: admin.adminUserId,
      });
      return json({ ok: true });
    } catch (err) {
      return adminError(err);
    }
  }),
});

http.route({
  path: '/api/v1/admin/config-donations/test-connection',
  method: 'POST',
  handler: sealed(async (ctx, req) => {
    if (!(await resolveAdmin(ctx, req, 'admin:donations:write'))) return ADMIN_UNAUTH();
    const body = await readJson<{ platform?: unknown; token?: unknown }>(req);
    const platform = donationPlatformOf(body.platform);
    if (!platform) return NO_SUCH_PLATFORM();
    return json(
      await ctx.runAction(internal.configDonations.testConnection, {
        platform,
        ...(typeof body.token === 'string' ? { token: body.token } : {}),
      }),
    );
  }),
});

http.route({
  path: '/api/v1/admin/config-donations/check-now',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:donations:write');
    if (!admin) return ADMIN_UNAUTH();
    const platform = donationPlatformOf((await readJson<{ platform?: unknown }>(req)).platform);
    if (!platform) return NO_SUCH_PLATFORM();
    await ctx.runMutation(internal.configDonations.checkNow, {
      platform,
      actorAdminId: admin.adminUserId,
    });
    return json({ ok: true });
  }),
});

// `id` withdraws one config; `all: true` every one, and none are kept live after it.
http.route({
  path: '/api/v1/admin/config-donations/withdraw',
  method: 'POST',
  handler: httpAction(async (ctx, req) => {
    const admin = await resolveAdmin(ctx, req, 'admin:donations:write');
    if (!admin) return ADMIN_UNAUTH();
    const body = await readJson<{ platform?: unknown; id?: unknown; all?: unknown }>(req);
    const platform = donationPlatformOf(body.platform);
    if (!platform) return NO_SUCH_PLATFORM();
    if (typeof body.id !== 'string' && body.all !== true)
      return errorJson('validation', 'Name a config, or ask for all of them', 400);
    const res = await ctx.runMutation(internal.configDonations.withdraw, {
      platform,
      ...(typeof body.id === 'string' ? { id: body.id } : {}),
      actorAdminId: admin.adminUserId,
    });
    return res.found ? json({ ok: true }) : errorJson('not_found', 'No such donated config', 404);
  }),
});

// Edges admin surface (docs/edges.md): one prefix route per verb, sealed by
// verb class (envelope.ts), dispatched in httpEdges.ts.
registerEdgeRoutes(http);
registerServerRoutes(http);

export default http;
