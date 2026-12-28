/**
 * Pure, runtime-agnostic HPKE envelope + canonicalization helpers for the
 * CDN-blinding channel. This module imports no crypto library and executes no
 * key-schedule crypto, so it is safe to import from anywhere. The HPKE
 * seal/open primitives that need subtle HKDF live in ./hpke.ts and run in the
 * browser and in the Convex default V8 runtime (convex/lib/hpkeServer.ts).
 *
 * Design: docs/hpke-phase0-spike.md and the threat model. The wire envelope is
 * `{ fsSealed: { v, suiteId?, kid?, enc?, responseNonce?, ct } }` with all byte
 * fields base64url-encoded.
 */

/**
 * Versioned suite identifier, folded into the HPKE `info` so a substituted suite
 * fails Open(). WIRE CONSTANT: the `E2EE` in the literal is the v1 protocol's
 * domain-separation string, not a label. It stays as-is through the 2026-09
 * E2EE -> HPKE identifier rename, because changing it (or INFO_PREFIX) is a
 * protocol version bump: every already-cached SPA build would fail Open()
 * against the new server and vice versa, and the suite id is one of the
 * fingerprints operators publish out of band. Bump to `FCP-HPKE-v2` only as a
 * deliberate, coordinated protocol change.
 */
export const SUITE_ID = 'FCP-E2EE-v1/xwing-hkdfsha256-chacha20poly1305';

/** HPKE `info` human-readable prefix (wire constant, see SUITE_ID). */
const INFO_PREFIX = 'FCP-E2EE v1';
const NUL = 0x00;

const te = new TextEncoder();

// --- base64url (no padding) ---------------------------------------------------

export function bytesToB64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64UrlToBytes(s: string): Uint8Array {
  let b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// --- canonicalization (shared by buildInfo and, later, the PoP signature) -----

/** Strip query, force a leading slash, drop a trailing slash (except root). */
export function normalizePath(path: string): string {
  let p = path || '/';
  const q = p.indexOf('?');
  if (q >= 0) p = p.slice(0, q);
  if (!p.startsWith('/')) p = '/' + p;
  if (p.length > 1) p = p.replace(/\/+$/, '');
  return p || '/';
}

/** Stable, sorted, percent-encoded query string (so client and server agree). */
export function canonicalQuery(query?: string | URLSearchParams): string {
  if (!query) return '';
  const sp =
    typeof query === 'string'
      ? new URLSearchParams(query.startsWith('?') ? query.slice(1) : query)
      : query;
  const pairs: Array<[string, string]> = [];
  for (const [k, v] of sp) pairs.push([k, v]);
  pairs.sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0,
  );
  return pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
}

export interface CanonParts {
  method: string;
  host: string;
  path: string;
  query?: string | URLSearchParams;
}

/** The single canonical request representation. Used by both the HPKE info builder and PoP. */
export function canonicalize(p: CanonParts): string {
  return [
    p.method.toUpperCase(),
    p.host.toLowerCase(),
    normalizePath(p.path),
    canonicalQuery(p.query),
  ].join('\n');
}

export interface InfoParts {
  suiteId: string;
  kid: string;
  method: string;
  path: string;
  /** Direction marker so a request-sealed blob can never be read as a response-sealed one. */
  dir: 'req' | 'resp';
}

/**
 * HPKE `info`: PREFIX \0 suiteId \0 kid \0 METHOD \0 path \0 dir. No time window
 * (see spike doc). `host` is deliberately NOT bound here: a dev reverse proxy
 * rewrites Host, and recipient-key binding already prevents cross-app misuse;
 * host-binding for replay lives in the PoP canonical request (Phase 2,
 * canonicalize()).
 */
export function buildInfo(p: InfoParts): Uint8Array {
  const parts = [
    INFO_PREFIX,
    p.suiteId,
    p.kid,
    p.method.toUpperCase(),
    normalizePath(p.path),
    p.dir,
  ].map((x) => te.encode(x));
  const total = parts.reduce((n, x) => n + x.length, 0) + (parts.length - 1);
  const out = new Uint8Array(total);
  let o = 0;
  parts.forEach((x, i) => {
    if (i) out[o++] = NUL;
    out.set(x, o);
    o += x.length;
  });
  return out;
}

// --- wire envelope ------------------------------------------------------------

export interface SealedEnvelope {
  v: number;
  suiteId?: string;
  kid?: string;
  enc?: string; // base64url
  responseNonce?: string; // base64url
  ct: string; // base64url
}

export interface SealedWire {
  fsSealed: SealedEnvelope;
}

export function isSealedWire(o: unknown): o is SealedWire {
  const e = (o as { fsSealed?: unknown })?.fsSealed as SealedEnvelope | undefined;
  return !!e && typeof e === 'object' && typeof e.ct === 'string' && typeof e.v === 'number';
}

export interface EnvelopeParts {
  v?: number;
  suiteId?: string;
  kid?: string;
  enc?: Uint8Array;
  responseNonce?: Uint8Array;
  ct: Uint8Array;
}

export function encodeEnvelope(parts: EnvelopeParts): SealedWire {
  const e: SealedEnvelope = { v: parts.v ?? 1, ct: bytesToB64Url(parts.ct) };
  if (parts.suiteId) e.suiteId = parts.suiteId;
  if (parts.kid) e.kid = parts.kid;
  if (parts.enc) e.enc = bytesToB64Url(parts.enc);
  if (parts.responseNonce) e.responseNonce = bytesToB64Url(parts.responseNonce);
  return { fsSealed: e };
}

export interface DecodedEnvelope {
  v: number;
  suiteId?: string;
  kid?: string;
  enc?: Uint8Array;
  responseNonce?: Uint8Array;
  ct: Uint8Array;
}

export function decodeEnvelope(w: SealedWire): DecodedEnvelope {
  const e = w.fsSealed;
  return {
    v: e.v,
    suiteId: e.suiteId,
    kid: e.kid,
    enc: e.enc ? b64UrlToBytes(e.enc) : undefined,
    responseNonce: e.responseNonce ? b64UrlToBytes(e.responseNonce) : undefined,
    ct: b64UrlToBytes(e.ct),
  };
}

// --- hashing ------------------------------------------------------------------

/** SHA-256 (subtle.digest is available in the isolate, the browser, and Node). */
export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const d = await crypto.subtle.digest('SHA-256', bytes as unknown as ArrayBuffer);
  return new Uint8Array(d);
}

/** kid = first 8 bytes of SHA-256(serialized public key), hex. */
export async function kidFromPublicKey(pkBytes: Uint8Array): Promise<string> {
  const h = await sha256(pkBytes);
  return [...h.slice(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Raw SHA-256 of the exact UTF-8 base64url string, as lowercase hex (64 chars,
 * ungrouped). The hashing primitive behind the out-of-band fingerprint: the
 * ungrouped form goes verbatim into a single-line DNS TXT pin record (no
 * spaces), while `fingerprintB64Url` groups it for on-screen display. Keeping
 * one primitive guarantees the DNS value and the displayed fingerprint are the
 * same hash.
 */
export async function sha256HexOfB64Url(b64url: string): Promise<string> {
  const h = await sha256(new TextEncoder().encode(b64url));
  return [...h].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Out-of-band verification fingerprint of a baked base64url public-key string:
 * the FULL SHA-256 of the exact UTF-8 base64url string (NOT the decoded key
 * bytes — that is `kidFromPublicKey`), as lowercase hex grouped in 4-char chunks.
 * This is the single source of truth shared by the in-app "Verify connection"
 * panel and the `scripts/hpke-fingerprint.mjs` publisher, so the value a user
 * sees in the browser is byte-identical to the one published out of band (signed
 * release / .onion). Comparing the two off-CDN is what makes the pinned key
 * meaningful against an active CDN.
 */
export async function fingerprintB64Url(b64url: string): Promise<string> {
  const hex = await sha256HexOfB64Url(b64url);
  return (hex.match(/.{4}/g) ?? []).join(' ');
}

// --- route policy -------------------------------------------------------------

/**
 * Per-route sealing policy. `request: 'seal'` seals the request body to the
 * server static key (the account number on login). `response: 'reveal'` seals
 * the response to a fresh client ephemeral (the reveal leg: forward-secret
 * against server-key compromise, used for every sensitive response). Both the
 * client `request()` seam and the server `sealed()` wrapper read this, so it is
 * the single source of truth and lives here (pure, isolate-safe).
 */
export interface RoutePolicy {
  request: 'seal' | 'plain';
  response: 'reveal' | 'plain';
  /**
   * Plaintext is refused on this route whatever the rollout knobs
   * (FS_HPKE_REQUIRED / FS_HPKE_ADMIN_REQUIRED) say, so a caller that cannot
   * seal (an `fsv1_` token, an IaC client) is refused too. For routes whose
   * data must never cross the CDN in the clear (a member's country).
   */
  required?: true;
  /**
   * A seal-both route that used to be reveal-only: a PLAINTEXT body that carries
   * a response ephemeral is still accepted when sealing is required (a cached
   * older client sends that shape), and its response is still sealed. The
   * handler refuses any field that may only travel sealed (`requestWasSealed`).
   */
  plainWithReveal?: true;
  /**
   * The client seals the request only when the body carries one of these
   * fields with a value; otherwise it sends the reveal-only shape (plaintext
   * body + response ephemeral, response sealed). So a backend that predates the
   * seal-both entry (the SPA can be served before the functions are pushed)
   * still reads every request that carries nothing sensitive, and only a body
   * with such a field, which only a current backend asks for, is sealed.
   */
  sealOnlyWith?: readonly string[];
  /** These optional fields require a sealed request at both ends, even during rollout.
   * Without them, the request may be plaintext and the response keeps its own policy. */
  requireSealWith?: readonly string[];
}

export function hasBodyField(fields: readonly string[], body: unknown): boolean {
  if (!body || typeof body !== 'object') return false;
  return fields.some((field) => (body as Record<string, unknown>)[field] != null);
}

/**
 * Without a conditional field, send a plaintext request and retain the route's response policy.
 */
export function outboundPolicy(
  policy: RoutePolicy,
  body: Record<string, unknown> | undefined,
): RoutePolicy {
  const fields = policy.requireSealWith ?? policy.sealOnlyWith;
  if (!fields || hasBodyField(fields, body)) return policy;
  return { request: 'plain', response: policy.response };
}

const SEAL_REQ: RoutePolicy = { request: 'seal', response: 'plain' };
const SEAL_REQ_REQUIRED: RoutePolicy = { ...SEAL_REQ, required: true };
const REVEAL: RoutePolicy = { request: 'plain', response: 'reveal' };
/** Both legs: the request carries operator input (credentials, addresses, handles)
 *  AND the response carries live infrastructure data. The response ephemeral rides
 *  INSIDE the sealed request body (clientPrepareRequest), so the server opens the
 *  request first and then reveals to that ephemeral. */
const SEAL_BOTH: RoutePolicy = { request: 'seal', response: 'reveal' };
/** Where a member connects from (convex/memberCountry.ts): sealed, never plaintext. */
const REVEAL_REQUIRED: RoutePolicy = { ...REVEAL, required: true };
const SEAL_BOTH_REQUIRED: RoutePolicy = { ...SEAL_BOTH, required: true };
/**
 * Seal-both for a route that was reveal-only: sealed only when the body
 * carries a country (`sealOnlyWith`), the reveal-only shape kept otherwise
 * (`plainWithReveal`), so neither an older client nor an older backend breaks.
 */
const sealWhenCountry = (...fields: string[]): RoutePolicy => ({
  ...SEAL_BOTH,
  plainWithReveal: true,
  sealOnlyWith: fields,
});

/**
 * Keyed by `"METHOD /path"` (method-aware): several admin paths serve BOTH a GET
 * list (no seal) and a POST create (seal) at the same path, so a path-only policy
 * couldn't seal the create without breaking the list. Member account routes are
 * unchanged in behavior, just method-keyed. Admin entries seal SECRET bodies only:
 * `REVEAL` = the server hands back a freshly-minted secret (token/invite/codes);
 * `SEAL_REQ` = the admin uploads a long-lived infra credential. This is PASSIVE-CDN
 * confidentiality, NOT an anti-tamper measure (an active CDN that rewrites the
 * bundle is out of scope for sealing — see docs/oob-verification.md).
 *
 * A `sealed()` wrapper in convex/http.ts does NOTHING without an entry here (it
 * looks the policy up and passes plaintext through when there is none), so the
 * table, not the wrapper, is what decides. convex/sealedRoutePolicy.test.ts
 * holds the two in sync: every wrapped route must have an entry or sit on that
 * test's explicit intentionally-unsealed list, and every entry must map to a
 * wrapped route.
 */
export const SEALED_ROUTES: Record<string, RoutePolicy> = {
  // Member account-plane. POST /account mints+reveals the account number (and binds
  // the PoP key); GET /account reveals the authenticated view. Both reveal.
  'POST /api/v1/auth/account-login': SEAL_REQ,
  'GET /api/v1/account': REVEAL,
  'POST /api/v1/account': SEAL_BOTH_REQUIRED,
  // SEAL_BOTH: the first key may carry the member's answer to "Where are you
  // connecting from?" (`region`), which the handler refuses in plaintext.
  'POST /api/v1/account/regenerate': sealWhenCountry('region'),
  'POST /api/v1/account/switch-backend': REVEAL,
  'POST /api/v1/account/switch-mode': REVEAL,
  'POST /api/v1/account/switch-server': { ...SEAL_BOTH, requireSealWith: ['telemetry'] },
  // The response carries the subscription URL; the location code is public.
  'POST /api/v1/account/switch-location': REVEAL,
  'POST /api/v1/account/report-issue': { ...SEAL_REQ, requireSealWith: ['telemetry'] },
  // The returning-member question: sent with no session, and never readable by the
  // CDN, which sees who is asking for the page (docs/privacy.md §7c).
  'POST /api/v1/return-question': SEAL_REQ_REQUIRED,
  'POST /api/v1/account/account-id/rotate': REVEAL,
  // The raw proxy config (server addresses, UUIDs, the Reality material) for the
  // privacy copy path — the whole point of that route is to never cross the CDN
  // in the clear (docs/threat-model-cdn-blinding.md).
  'GET /api/v1/subscription/content': REVEAL,
  // "Where are you connecting from?": the member's choice and the country guessed
  // for them ride these, so plaintext is refused (docs/privacy.md).
  'GET /api/v1/account/connection-region': REVEAL_REQUIRED,
  'POST /api/v1/account/connection-region': SEAL_BOTH_REQUIRED,
  // The one-time move to the exit location of that choice: it follows from the
  // choice, and the response carries the subscription URL (docs/edges.md
  // "Exit location by country").
  'POST /api/v1/account/move-to-exit': REVEAL_REQUIRED,
  // The membership code is a bearer secret and rides the REQUEST (the response
  // is only the granted tier + duration).
  'POST /api/v1/account/redeem-code': SEAL_REQ,
  // The response carries the mirror URL: a public capability URL to the config.
  // The request may carry the member's country (`region`) or a host hint
  // (`countryCode`); the handler refuses either in plaintext.
  'POST /api/v1/mirror/request': sealWhenCountry('region', 'countryCode'),
  // Admin secret reveals (server returns a fresh secret once).
  'POST /api/v1/admin/tokens': REVEAL,
  'POST /api/v1/admin/membership-codes': REVEAL,
  // A reveal-only client builds a query link. Mint only for clients using the sealed flow.
  'POST /api/v1/admin/admins/invite': SEAL_BOTH_REQUIRED,
  'POST /api/admin/auth/register-bootstrap/options': { ...SEAL_REQ, required: true },
  'POST /api/admin/auth/register-bootstrap/verify': { ...SEAL_REQ, required: true },
  'POST /api/admin/auth/register/options': { ...SEAL_REQ, required: true },
  'POST /api/admin/auth/register/verify': { ...SEAL_REQ, required: true },
  // Admin credential uploads (admin sends infra secrets). Dual-mode server keeps
  // plaintext `fsv1_`-token / Ansible callers working.
  'POST /api/v1/admin/backend-servers': SEAL_REQ,
  'POST /api/v1/admin/backend-servers/test-connection': SEAL_REQ,
  'POST /api/v1/admin/mirror-providers': SEAL_REQ,
  'POST /api/v1/admin/mirror-providers/test-connection': SEAL_REQ,
  'POST /api/v1/admin/config-donations/test-connection': SEAL_REQ,
  'PATCH /api/v1/admin/billing/config': SEAL_REQ,
  // Operator alerts: the webhook URL, topic and token (both capabilities).
  'PATCH /api/v1/admin/alerts': SEAL_REQ,
  'PATCH /api/v1/admin/telegram': SEAL_REQ,
};

/**
 * Parameterized routes (path params), matched by method + prefix when the exact
 * lookup misses. Method-scoped so the read verbs under a prefix (GET/DELETE, no
 * body) are never asked to seal an empty request body.
 */
export const SEALED_PREFIXES: { method: string; prefix: string; policy: RoutePolicy }[] = [
  // by-slug/by-name BEFORE the shorter prefix so the specific rule wins; they're
  // PUT (the shorter prefixes are PATCH), so there's no method overlap anyway.
  { method: 'PUT', prefix: '/api/v1/admin/backend-servers/by-slug/', policy: SEAL_REQ },
  { method: 'PATCH', prefix: '/api/v1/admin/backend-servers/', policy: SEAL_REQ },
  { method: 'PUT', prefix: '/api/v1/admin/mirror-providers/by-name/', policy: SEAL_REQ },
  { method: 'PATCH', prefix: '/api/v1/admin/mirror-providers/', policy: SEAL_REQ },
  { method: 'PATCH', prefix: '/api/v1/admin/config-donations/', policy: SEAL_REQ },
  // Member gift-code reveal (same secret class; the buyer polls this GET).
  { method: 'GET', prefix: '/api/v1/billing/order/', policy: REVEAL },
  // Admin -> Users: where a member connects from (cookie sessions only: required).
  { method: 'GET', prefix: '/api/v1/admin/member-country/', policy: REVEAL_REQUIRED },
  // Relay edges (docs/edges.md): every admin route under this prefix carries
  // provider credentials, edge addresses, provider handles or live LB data, so
  // the whole surface is sealed by verb class — GET reveals, POST seals both
  // legs, PATCH seals the uploaded body, PUT (an SNI order) seals both legs
  // like POST. DELETE carries nothing. Dual-mode (plaintext accepted) stays
  // for `fsv1_` IaC callers, as on backend-servers.
  { method: 'GET', prefix: '/api/v1/admin/edges/', policy: REVEAL },
  { method: 'POST', prefix: '/api/v1/admin/edges/', policy: SEAL_BOTH },
  { method: 'PATCH', prefix: '/api/v1/admin/edges/', policy: SEAL_REQ },
  { method: 'PUT', prefix: '/api/v1/admin/edges/', policy: SEAL_BOTH },
  // Server management (docs/servers.md): the same verb classes as edges. The
  // responses carry node and Host addresses; nothing under it is secret-bearing
  // by construction, but an operator's fleet layout is not for a CDN to read.
  { method: 'GET', prefix: '/api/v1/admin/servers/', policy: REVEAL },
  { method: 'POST', prefix: '/api/v1/admin/servers/', policy: SEAL_BOTH },
  { method: 'PATCH', prefix: '/api/v1/admin/servers/', policy: SEAL_REQ },
  { method: 'PUT', prefix: '/api/v1/admin/servers/', policy: SEAL_REQ },
];

export function routePolicy(path: string, method: string): RoutePolicy | undefined {
  const p = normalizePath(path);
  const m = method.toUpperCase();
  return (
    SEALED_ROUTES[`${m} ${p}`] ??
    SEALED_PREFIXES.find((r) => r.method === m && p.startsWith(r.prefix))?.policy
  );
}

/** Request body field carrying the client's base64url response-ephemeral public key (reveal leg). */
export const RESP_EPH_FIELD = 'fsRespEph';
