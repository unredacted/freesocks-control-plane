/**
 * Whether members' apps can fetch their configuration (docs/backends.md
 * "Public status page"). The status page's other signals (healthcheck, node
 * online bits, CPU load) say whether the FLEET is up; this one says whether
 * the CONFIG ROUTES answer: `GET /api/v1/sub/<token>` (the apps' polls) and
 * `GET /api/v1/subscription/content` (the member's copy view). A panel that
 * cannot be reached, a delivery refusal or a crash shows here even while every
 * node reports healthy.
 *
 * Privacy (docs/privacy.md): only AGGREGATE counts, per five-minute bucket,
 * and per backend server so the page can name a location. Never a token, a
 * key, a member, an app or an address. The public page gets a coarse state
 * per location (`ok | degraded | outage`), never a count.
 *
 * Cost: the subscription route is the hottest path. A failure is always
 * recorded; a success only one time in CONFIG_FETCH_OK_SAMPLE, with that
 * weight, so a healthy fleet adds a write to one poll in eight. The write is
 * scheduled (never awaited by the answer, never able to fail it) and lands on
 * one of CONFIG_FETCH_SHARDS bucket rows picked at random, so concurrent polls
 * rarely touch the same row (the rate-limit rows' OCC churn under concurrent
 * polls is the lesson). Rows older than CONFIG_FETCH_RETENTION_MS are swept
 * hourly (`config-fetch-sweep`).
 */
import type { ActionCtx, DatabaseReader } from '../_generated/server';
import type { Doc, Id } from '../_generated/dataModel';
import { internal } from '../_generated/api';
import { APP_REFUSALS } from '../deliveryRefusals';
import { collectLocationCapableServers } from './locations';

export const CONFIG_FETCH_SHARDS = 16;
export const CONFIG_FETCH_BUCKET_MS = 5 * 60_000;
/** Longest window an operator may pick, in minutes. */
export const CONFIG_FETCH_WINDOW_MAX_MIN = 60;
/** Buckets are kept a little past the longest window, then swept. */
export const CONFIG_FETCH_RETENTION_MS = 2 * 60 * 60_000;
/** One success in this many is written, counting for this many. */
export const CONFIG_FETCH_OK_SAMPLE = 8;
/** Distinct backend servers one bucket row keeps; past it a request counts in the total only. */
export const CONFIG_FETCH_SERVERS_MAX = 64;
/** Rows one window read may touch: every shard's buckets of the longest window, plus slack. */
export const CONFIG_FETCH_READ_CAP =
  CONFIG_FETCH_SHARDS * (CONFIG_FETCH_WINDOW_MAX_MIN / (CONFIG_FETCH_BUCKET_MS / 60_000) + 2);

export type ConfigFetchOutcome = 'ok' | 'fail';
/** The operator-side state: `unknown` when the window holds too few requests to judge. */
export type ConfigFetchState = 'ok' | 'degraded' | 'outage' | 'unknown';
/** The public state: `unknown` reads as `ok` (it would say how busy a location is). */
export type PublicConfigFetchState = 'ok' | 'degraded' | 'outage';

/**
 * What an answer counts as. A 5xx is a failure, except a refusal no fix on
 * our side would change (`no_entries` / `app_notice`: the member's app cannot
 * speak the node's protocol). A 2xx or 3xx (a 304 included) is a success. A
 * 4xx is neither: an unknown token, a throttle or a device limit is the
 * caller's side, not an outage.
 */
export function configFetchOutcome(
  status: number,
  refusal: string | null | undefined,
): ConfigFetchOutcome | null {
  if (status >= 500) return refusal && APP_REFUSALS.has(refusal) ? null : 'fail';
  if (status >= 200 && status < 400) return 'ok';
  return null;
}

// ---------------------------------------------------------------------------
// Thresholds (`status.configFetch`, Admin → Status)
// ---------------------------------------------------------------------------

export const CONFIG_FETCH_KEY = 'status.configFetch';

export interface ConfigFetchThresholds {
  /** Failed share of requests, in percent, from which the state is `degraded`. */
  degradedPct: number;
  /** Failed share of requests, in percent, from which the state is `outage`. */
  outagePct: number;
  /** Fewest requests in the window to judge at all (per location, and overall). */
  minRequests: number;
  /** How far back the state looks, in minutes. */
  windowMinutes: number;
}

export const CONFIG_FETCH_DEFAULTS: ConfigFetchThresholds = {
  degradedPct: 10,
  outagePct: 50,
  minRequests: 20,
  windowMinutes: 15,
};

function intIn(v: unknown, min: number, max: number): number | undefined {
  if (typeof v !== 'number' || !Number.isFinite(v)) return undefined;
  const n = Math.round(v);
  return n >= min && n <= max ? n : undefined;
}

/**
 * Coerce stored or submitted thresholds: each field that is missing or out of
 * range keeps `base`'s value; `outagePct` is never below `degradedPct`.
 */
export function sanitizeConfigFetchThresholds(
  raw: unknown,
  base: ConfigFetchThresholds = CONFIG_FETCH_DEFAULTS,
): ConfigFetchThresholds {
  const o = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const degradedPct = intIn(o.degradedPct, 1, 100) ?? base.degradedPct;
  const outagePct = Math.max(intIn(o.outagePct, 1, 100) ?? base.outagePct, degradedPct);
  return {
    degradedPct,
    outagePct,
    minRequests: intIn(o.minRequests, 1, 100_000) ?? base.minRequests,
    windowMinutes:
      intIn(o.windowMinutes, CONFIG_FETCH_BUCKET_MS / 60_000, CONFIG_FETCH_WINDOW_MAX_MIN) ??
      base.windowMinutes,
  };
}

export async function resolveConfigFetchThresholds(
  db: DatabaseReader,
): Promise<ConfigFetchThresholds> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', CONFIG_FETCH_KEY))
    .unique();
  if (!row) return CONFIG_FETCH_DEFAULTS;
  try {
    return sanitizeConfigFetchThresholds(JSON.parse(row.value));
  } catch {
    return CONFIG_FETCH_DEFAULTS;
  }
}

/** The state of `requests` (estimated: successes are sampled) of which `failures` failed. */
export function gradeConfigFetch(
  requests: number,
  failures: number,
  th: ConfigFetchThresholds,
): ConfigFetchState {
  if (requests <= 0 || requests < th.minRequests) return 'unknown';
  const pct = (failures * 100) / requests;
  if (pct >= th.outagePct) return 'outage';
  if (pct >= th.degradedPct) return 'degraded';
  return 'ok';
}

export function publicConfigFetchState(s: ConfigFetchState): PublicConfigFetchState {
  return s === 'unknown' ? 'ok' : s;
}

// ---------------------------------------------------------------------------
// Reading the window
// ---------------------------------------------------------------------------

export interface ConfigFetchCounts {
  requests: number;
  failures: number;
}

export interface ConfigFetchWindow extends ConfigFetchCounts {
  byServer: Map<string, ConfigFetchCounts>;
}

/** The bucket a moment falls in. */
export function bucketStart(at: number): number {
  return at - (at % CONFIG_FETCH_BUCKET_MS);
}

/**
 * Sum every shard's buckets that overlap the last `windowMinutes`. One bounded
 * index range read (CONFIG_FETCH_READ_CAP rows at most).
 */
export async function readConfigFetchWindow(
  db: DatabaseReader,
  now: number,
  windowMinutes: number,
): Promise<ConfigFetchWindow> {
  const since = now - windowMinutes * 60_000;
  const rows: Doc<'configFetchBuckets'>[] = await db
    .query('configFetchBuckets')
    .withIndex('by_t', (q) => q.gt('t', since - CONFIG_FETCH_BUCKET_MS))
    .take(CONFIG_FETCH_READ_CAP);
  const out: ConfigFetchWindow = { requests: 0, failures: 0, byServer: new Map() };
  for (const r of rows) {
    out.requests += r.ok + r.fail;
    out.failures += r.fail;
    for (const s of r.servers) {
      const cur = out.byServer.get(s.id) ?? { requests: 0, failures: 0 };
      cur.requests += s.ok + s.fail;
      cur.failures += s.fail;
      out.byServer.set(s.id, cur);
    }
  }
  return out;
}

export interface ConfigFetchLocation extends ConfigFetchCounts {
  code: string;
  state: ConfigFetchState;
}

export interface ConfigFetchHealth extends ConfigFetchCounts {
  thresholds: ConfigFetchThresholds;
  state: ConfigFetchState;
  /** Per location code, for every location with a located server. */
  locations: ConfigFetchLocation[];
}

/**
 * The window, graded overall and per location (a server's requests count for
 * its location). Counts are for the operator only: the public projection
 * keeps the states alone (`publicConfigFetchState`).
 */
export async function resolveConfigFetchHealth(
  db: DatabaseReader,
  now: number,
  servers?: readonly Doc<'backendServers'>[],
): Promise<ConfigFetchHealth> {
  const thresholds = await resolveConfigFetchThresholds(db);
  const [win, located] = await Promise.all([
    readConfigFetchWindow(db, now, thresholds.windowMinutes),
    servers ? Promise.resolve(servers) : collectLocationCapableServers(db),
  ]);
  const byCode = new Map<string, ConfigFetchCounts>();
  for (const s of located) {
    if (!s.location) continue;
    const cur = byCode.get(s.location) ?? { requests: 0, failures: 0 };
    const seen = win.byServer.get(s._id);
    if (seen) {
      cur.requests += seen.requests;
      cur.failures += seen.failures;
    }
    byCode.set(s.location, cur);
  }
  return {
    thresholds,
    requests: win.requests,
    failures: win.failures,
    state: gradeConfigFetch(win.requests, win.failures, thresholds),
    locations: [...byCode.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([code, c]) => ({
        code,
        ...c,
        state: gradeConfigFetch(c.requests, c.failures, thresholds),
      })),
  };
}

// ---------------------------------------------------------------------------
// Recording, from the config routes
// ---------------------------------------------------------------------------

/**
 * Tests only: which successes are written. Kept on `globalThis` (the suite
 * may load this module more than once) and never set in production, where one
 * success in CONFIG_FETCH_OK_SAMPLE is written at random. vitest.setup.ts sets
 * one that writes none before each test, so suites that pin a route's exact
 * function calls never meet a random one.
 */
export const CONFIG_FETCH_SAMPLER = Symbol.for('fcp.test.configFetchSampler');
type Sampler = () => boolean;
const samplerHost = globalThis as typeof globalThis & { [CONFIG_FETCH_SAMPLER]?: Sampler };

function sampleOk(): boolean {
  const forced = samplerHost[CONFIG_FETCH_SAMPLER];
  return forced ? forced() : Math.random() < 1 / CONFIG_FETCH_OK_SAMPLE;
}

/** Tests only: set the sampler (null = the production random one). */
export function __setConfigFetchSamplerForTests(fn: Sampler | null): void {
  if (fn) samplerHost[CONFIG_FETCH_SAMPLER] = fn;
  else delete samplerHost[CONFIG_FETCH_SAMPLER];
}

/** What a route learns while it answers: the server the key lives on, and a refusal's reason. */
export interface ConfigFetchTrack {
  server?: Id<'backendServers'> | null;
  refusal?: string | null;
}

/**
 * Count one answer: scheduled, best effort, never able to delay or fail the
 * answer it counts.
 */
export async function noteConfigFetch(
  ctx: Pick<ActionCtx, 'scheduler'>,
  outcome: ConfigFetchOutcome,
  server?: Id<'backendServers'> | null,
): Promise<void> {
  if (outcome === 'ok' && !sampleOk()) return;
  try {
    await ctx.scheduler.runAfter(0, internal.configFetchHealth.record, {
      ok: outcome === 'ok' ? CONFIG_FETCH_OK_SAMPLE : 0,
      fail: outcome === 'fail' ? 1 : 0,
      ...(server ? { server } : {}),
    });
  } catch {
    /* the counter is best effort */
  }
}

/**
 * Wrap a config route: count what it answered, a crash included (counted as a
 * failure, then thrown on unchanged).
 */
export function countedConfigFetch(
  handler: (ctx: ActionCtx, req: Request, track: ConfigFetchTrack) => Promise<Response>,
): (ctx: ActionCtx, req: Request) => Promise<Response> {
  return async (ctx, req) => {
    const track: ConfigFetchTrack = {};
    let res: Response;
    try {
      res = await handler(ctx, req, track);
    } catch (err) {
      await noteConfigFetch(ctx, 'fail', track.server);
      throw err;
    }
    const outcome = configFetchOutcome(
      res.status,
      track.refusal ?? res.headers.get('x-fcp-delivery'),
    );
    if (outcome) await noteConfigFetch(ctx, outcome, track.server);
    return res;
  };
}
