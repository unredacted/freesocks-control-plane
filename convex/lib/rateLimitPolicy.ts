/**
 * W2 (launch): rate-limit policies are admin-tunable knobs stored in
 * `appSettings` under the `ratelimit.<key>` namespace as JSON
 * `{max, windowMs, enabled}`. Every limited endpoint resolves its policy by key
 * and FALLS BACK to the compiled default here when the row is missing or
 * invalid — fail-safe, never fail-open. This lets an operator retune limits live
 * (e.g. under attack, or to loosen the free-tier cap for a CGNAT region) without
 * a deploy, since limits are read per request.
 *
 * The pure helpers live here (no Convex wrappers) so both the `enforce` mutation
 * and the `getPolicy` query in convex/rateLimits.ts share one source of truth.
 */
import type { DatabaseReader } from '../_generated/server';

export interface RateLimitPolicy {
  max: number;
  windowMs: number;
  enabled: boolean;
}

const DAY = 86_400_000;
const HOUR = 3_600_000;
const MINUTE = 60_000;

/**
 * Compiled defaults. Every key a call site enforces MUST appear here — it's the
 * allowlist (admin edits to unknown keys are rejected) and the fallback.
 */
export const RATE_LIMIT_DEFAULTS = {
  // Anonymous free-account creation — the per-(IP,day) cap. This IS the hard cap:
  // freeTier.createFreeAccount RESERVES a slot here (increment) before creating the
  // account, so NO durable IP is stored — the hashed IP lives only in this
  // auto-expiring bucket. `max` = accounts per IP per `windowMs` (raised 1 -> 3 for
  // carrier-grade-NAT regions); the counter is serializable, so it closes the H1
  // over-issuance race the old durable slot-claim ledger used to. `enabled:false` => no cap.
  'freetier.create': { max: 3, windowMs: DAY, enabled: true },
  // Per-IP throttle on the account-create route, in front of the captcha verify.
  'account.create.ip': { max: 12, windowMs: HOUR, enabled: true },
  // Member account-number login.
  'account-login.ip': { max: 10, windowMs: HOUR, enabled: true },
  'account-login.prefix': { max: 30, windowMs: DAY, enabled: true },
  // Authenticated member issuance actions (each mints/replaces a backend key).
  'account.regenerate': { max: 10, windowMs: HOUR, enabled: true },
  'account.switch-backend': { max: 10, windowMs: HOUR, enabled: true },
  'account.switch-mode': { max: 10, windowMs: HOUR, enabled: true },
  // Member moves their key to a different server. Tighter and DAY-scoped than the
  // other switches: the cheap path churns nothing, but the fallback re-issues a
  // key, and a member hopping nodes all day is a node-thrash signal rather than a
  // real need. Generous enough to escape a genuinely bad node a few times over.
  'account.switch-server': { max: 4, windowMs: DAY, enabled: true },
  // Member moves their key to another location (members by default). Every
  // move re-issues the key, so it is DAY-scoped like switch-server.
  'account.switch-location': { max: 6, windowMs: DAY, enabled: true },
  // Shared bucket across ALL THREE issuance routes: every re-issue mints a
  // fresh backend traffic counter, so per-route buckets alone let a member
  // triple their effective quota rate by rotating routes. 12/hour ≈ every 5
  // minutes sustained — generous for real use (apps re-adding configs), tight
  // for scripted churn. (Review D-M3.)
  'account.reissue': { max: 12, windowMs: HOUR, enabled: true },
  // Its daily twin: re-issuing keeps the account's seat (the same addresses on
  // a node), but a switch or regenerate can land on another node and show that
  // node's addresses. This bounds how fast one account walks the fleet
  // (docs/edges.md "Address enumeration"); real members re-issue a few times
  // a day at most.
  'account.reissue.day': { max: 10, windowMs: DAY, enabled: true },
  'account.refresh-membership': { max: 1, windowMs: 30_000, enabled: true },
  // Account-number rotation mints a fresh credential; throttle hard vs. churn.
  'account.rotate': { max: 5, windowMs: HOUR, enabled: true },
  // Member account deletion (per member): one confirmation does it; the cap
  // only stops a script hammering the route.
  'account.delete': { max: 5, windowMs: HOUR, enabled: true },
  // Member issue reports (per member): enough for a genuinely bad day, low
  // enough that one frustrated user can't dominate the telemetry trends.
  'account.report-issue': { max: 5, windowMs: DAY, enabled: true },
  // Member device (HWID) revocation: cheap backend call, but cap the churn.
  'account.device-revoke': { max: 10, windowMs: HOUR, enabled: true },
  // Member node-status poll (per user): the SPA polls ~every 30s while the
  // account page is open; the shared per-instance snapshot refresh behind it is
  // stampede-guarded, so this is hygiene against a hot polling loop.
  'account.node-status': { max: 20, windowMs: MINUTE, enabled: true },
  'account.connection-region': { max: 20, windowMs: MINUTE, enabled: true },
  // The account page's Advanced settings (convex/profileSettings.ts): each change
  // may rewrite the member's mirrors.
  'account.profile-settings': { max: 20, windowMs: MINUTE, enabled: true },
  // A country chosen on the account page (another listed one than before): its
  // addresses only for that country follow it, so a day's changes are bounded
  // (docs/edges.md "Addresses only for some countries").
  'account.country.day': { max: 3, windowMs: DAY, enabled: true },
  // Member account read (per user): each fetch does a LIVE backend getUser, so
  // open tabs × polling would otherwise scale backend QPS linearly. Generous —
  // the SPA polls ~1/min + on window focus.
  'account.read': { max: 30, windowMs: MINUTE, enabled: true },
  // Member usage trend (per user): every call is a LIVE backend bandwidth-stats
  // fetch with no cache, so a hot loop scales backend QPS linearly. The SPA calls
  // it only when the usage backend opens.
  'account.usage': { max: 20, windowMs: MINUTE, enabled: true },
  // Member raw-config copy (per user): every call is a LIVE backend content
  // fetch with no cache (unlike the token-fronted /sub/ route, which caches).
  'subscription.content': { max: 10, windowMs: MINUTE, enabled: true },
  // Membership code redemption (W4): throttle hard against code guessing.
  'code.redeem': { max: 5, windowMs: HOUR, enabled: true },
  // The node installer's code exchange (per IP, docs/servers.md "Installing a node
  // with one line"): a code is a 40-bit bearer secret for 30 minutes, so this is
  // the guard against guessing one. A real install exchanges once per machine.
  'node.enroll.exchange': { max: 10, windowMs: HOUR, enabled: true },
  // The installer script itself (per IP): DoS hygiene, it holds no secret.
  'node.install.fetch': { max: 30, windowMs: MINUTE, enabled: true },
  // Member passkey LOGIN options (per IP): each call writes an assertion challenge
  // row, so bound challenge-flooding. The assertion itself is cryptographic (not
  // guessable), so no captcha gates it — this is the only throttle on that path.
  'passkey.authenticate': { max: 30, windowMs: HOUR, enabled: true },
  // Admin passkey ceremonies (per IP): sign-in options + invite/bootstrap
  // registration options.
  'admin.auth.ip': { max: 20, windowMs: HOUR, enabled: true },
  'admin.register.ip': { max: 30, windowMs: HOUR, enabled: true },
  // Member passkey ENROLLMENT options (per member): cap churn on the add-a-passkey
  // flow (already session-gated, so this is hygiene, not access control).
  'account.passkey-register': { max: 20, windowMs: HOUR, enabled: true },
  // Per-IP throttle on the billing webhook (generous; a legit portal calls it).
  'webhook.billing.ip': { max: 60, windowMs: MINUTE, enabled: true },
  // Telegram gift shop. Updates arrive from Telegram's own few addresses, so the
  // per-IP cap is wide; the real limits are per chat (subject = a salted HMAC of
  // the chat id, never the id): any update, and new orders.
  'bot.telegram.chat': { max: 30, windowMs: MINUTE, enabled: true },
  'bot.telegram.checkout': { max: 6, windowMs: HOUR, enabled: true },
  // Self-service membership checkout (per member): each call creates a hosted
  // invoice + a pending order, so cap the churn without blocking real retries.
  'billing.checkout': { max: 10, windowMs: HOUR, enabled: true },
  // Anonymous donation checkout (per IP): captcha-gated too, but the throttle
  // is the first line — every call mints a processor-hosted invoice, and
  // invoice spam can get the operator's processor account flagged. Tighter
  // than the per-member cap; a real donor rarely needs more than a retry or two.
  'billing.checkout-anon': { max: 5, windowMs: HOUR, enabled: true },
  // Per-IP throttle on the crypto IPN (a single payment fires several status
  // callbacks: waiting → confirming → finished — so this is generous).
  'webhook.nowpayments.ip': { max: 120, windowMs: MINUTE, enabled: true },
  // Per-IP throttle on the BTCPay store webhook (same shape: several invoice
  // events per payment — created → processing → settled).
  'webhook.btcpay.ip': { max: 120, windowMs: MINUTE, enabled: true },
  // Per-IP throttle on the Stripe + PayPal webhooks (generous; legit senders).
  'webhook.stripe.ip': { max: 120, windowMs: MINUTE, enabled: true },
  'webhook.paypal.ip': { max: 120, windowMs: MINUTE, enabled: true },
  // Opt-in mirror provisioning (per member): generous — this is a troubleshooting
  // flow a stuck user taps repeatedly, but the per-user cap is the real bound.
  'mirror.request': { max: 20, windowMs: HOUR, enabled: true },
  // Removing every mirror (per member): each one deletes objects on every
  // provider the key lists. Removing does not free a slot under the per-key
  // cap (lib/mirrorHanded.ts), so a member needs this a few times at most.
  'mirror.clear': { max: 5, windowMs: HOUR, enabled: true },
  // FCP-fronted subscription URL fetch (per IP). Proxy apps re-poll periodically
  // and the short-TTL cache absorbs bursts, so this is generous — it's DoS
  // hygiene, not access control (the token is a 128-bit unguessable capability).
  'subscription.fetch': { max: 120, windowMs: MINUTE, enabled: true },
  // Per-TOKEN bucket on the same route (Review B-F1): the per-IP bucket alone
  // lets a token holder rotate source IPs (or UAs, bypassing the cache) to
  // multiply live backend fetches, and HWID device-stuffing is per-token. 60/min
  // is generous for a member's own devices (each polls every few minutes).
  'subscription.fetch.token': { max: 60, windowMs: MINUTE, enabled: true },
  // Unauthenticated public GETs (per IP) — DoS-amplification hygiene, not access
  // control. Generous: the SPA polls /config on load and /hpke/keys before a
  // sealed login, and both are briefly cacheable.
  'config.fetch': { max: 120, windowMs: MINUTE, enabled: true },
  'hpke.keys.fetch': { max: 120, windowMs: MINUTE, enabled: true },
  // Every sealed request body opened (per IP), counted before the handler
  // authenticates: opening costs a seed read and a KEM decapsulation
  // (lib/hpke.ts throttleOpen). Generous for carrier-NAT regions.
  'hpke.open': { max: 300, windowMs: MINUTE, enabled: true },
  // The public direct-checkout coin list (per IP). Cached; DoS hygiene only.
  'billing.coins.fetch': { max: 120, windowMs: MINUTE, enabled: true },
  // The public network-status page (per IP): the SPA polls it ~every 60s while
  // open, and the payload is cron-quantized — DoS hygiene, not access control.
  'status.fetch': { max: 120, windowMs: MINUTE, enabled: true },
  // The admin signed-in probe gets its OWN bucket (Review B-F5): sharing
  // status.fetch meant an IP hot-looping the public /status page also 429'd
  // the admin landing page's auth detection from that IP.
  'admin.auth-status.fetch': { max: 60, windowMs: MINUTE, enabled: true },
  // Deep readiness probe (per IP): each call costs a real datastore round-trip,
  // so an unthrottled /readyz is a direct DB-load lever. Generous — uptime
  // monitors poll from a few fixed IPs.
  'readyz.fetch': { max: 120, windowMs: MINUTE, enabled: true },
  // Member referral-stats read (per user): the account-page card fetches once
  // per view; hygiene against a hot refresh loop.
  'account.referrals': { max: 20, windowMs: MINUTE, enabled: true },
  // Anonymous SPA pageview beacon (per IP): each POST costs one small outbound
  // origin to the operator's Umami, so this is DoS-amplification hygiene, not
  // accuracy control — over the cap, pageviews are silently dropped. Matched to
  // config.fetch/status.fetch because the same shared-exit/CGNAT populations
  // hit all three; a real user generates well under 20 route changes a minute.
  'telemetry.send': { max: 120, windowMs: MINUTE, enabled: true },
  // The returning-member question (per IP; no session to count by). A member
  // sends two in 90 days; many share one address behind carrier NAT.
  'return-question.send': { max: 60, windowMs: HOUR, enabled: true },
  // The admin-uploaded home page image (per IP): browsers cache each version
  // for good, so a real visitor fetches it once; this bounds a reload loop
  // that would otherwise read the stored image on every request.
  'site.image.fetch': { max: 120, windowMs: MINUTE, enabled: true },
  // Admin edges surface (per actor: admin id / API token / IP). Every call behind
  // `provider-call` reaches a cloud provider's API (credential tests, option
  // discovery, inventory + live-LB pulls, backend node refresh, render preview);
  // `probe` requests measurement runs that spend third-party probe credits.
  // Interactive operator use stays far below both; a leaked admin token or a
  // hot CMS loop is what these bound.
  'admin.edges.provider-call': { max: 30, windowMs: MINUTE, enabled: true },
  'admin.edges.probe': { max: 30, windowMs: HOUR, enabled: true },
  // One part of a pasted country list (at most 40 KB each): a 4 MB paste is
  // about a hundred parts in a row; the finish that starts the parse is a
  // `provider-call`.
  'admin.edges.list-upload': { max: 300, windowMs: MINUTE, enabled: true },
  // The country view (countries/summary, countries/{CC}): each read builds the
  // fleet once per country. The page polls once a minute per open tab; this
  // bounds a hot loop or a leaked read token, not interactive use.
  'admin.edges.country-view': { max: 30, windowMs: MINUTE, enabled: true },
  // Server management: an on-demand re-read of one backend (several backend GETs
  // per call). The scheduled read rides the healthcheck and is not throttled.
  'admin.servers.panel-read': { max: 30, windowMs: MINUTE, enabled: true },
  // A management WRITE: one backend call plus read-backs. Interactive use is a
  // handful a minute; this bounds a leaked token or a looping script.
  'admin.servers.panel-write': { max: 12, windowMs: MINUTE, enabled: true },
} as const satisfies Record<string, RateLimitPolicy>;

export type RateLimitPolicyKey = keyof typeof RATE_LIMIT_DEFAULTS;

export const RATE_LIMIT_KEYS = Object.keys(RATE_LIMIT_DEFAULTS) as RateLimitPolicyKey[];

export function isRateLimitPolicyKey(key: string): key is RateLimitPolicyKey {
  return key in RATE_LIMIT_DEFAULTS;
}

const SETTINGS_PREFIX = 'ratelimit.';
export const policySettingKey = (key: RateLimitPolicyKey): string => SETTINGS_PREFIX + key;

/**
 * Coerce an admin-supplied (or stored) policy to a safe value, falling back to
 * `fallback` for any field that fails validation. Bounds: max in [1, 1e6],
 * windowMs in [1s, 7d]. Rejects non-integers, NaN, Infinity. This is also the
 * validator the admin write path uses (an invalid edit can't persist a value the
 * resolver would just discard).
 */
export function sanitizePolicy(raw: unknown, fallback: RateLimitPolicy): RateLimitPolicy {
  if (!raw || typeof raw !== 'object') return fallback;
  const o = raw as Record<string, unknown>;
  const okMax =
    typeof o.max === 'number' && Number.isInteger(o.max) && o.max >= 1 && o.max <= 1_000_000;
  const okWin =
    typeof o.windowMs === 'number' &&
    Number.isInteger(o.windowMs) &&
    o.windowMs >= 1000 &&
    o.windowMs <= 7 * DAY;
  return {
    max: okMax ? (o.max as number) : fallback.max,
    windowMs: okWin ? (o.windowMs as number) : fallback.windowMs,
    enabled: typeof o.enabled === 'boolean' ? o.enabled : fallback.enabled,
  };
}

/** Resolve a policy: stored override (validated) or the compiled default. */
export async function resolvePolicy(
  db: DatabaseReader,
  key: RateLimitPolicyKey,
): Promise<RateLimitPolicy> {
  const fallback = RATE_LIMIT_DEFAULTS[key];
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', policySettingKey(key)))
    .unique();
  if (!row) return fallback;
  try {
    return sanitizePolicy(JSON.parse(row.value), fallback);
  } catch {
    return fallback;
  }
}
