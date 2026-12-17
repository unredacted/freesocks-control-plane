/**
 * The config routes' outcome counters (lib/configFetchHealth.ts): the
 * scheduled write the routes make, the hourly sweep, and the operator's view.
 * Aggregate counts only, per five-minute bucket and backend server: never a
 * token, a key, a member or an address (docs/privacy.md).
 */
import { v } from 'convex/values';
import { internalMutation, internalQuery, type DatabaseReader } from './_generated/server';
import { recordHeartbeat } from './cronHeartbeat';
import {
  CONFIG_FETCH_OK_SAMPLE,
  CONFIG_FETCH_RETENTION_MS,
  CONFIG_FETCH_SERVERS_MAX,
  CONFIG_FETCH_SHARDS,
  bucketStart,
  resolveConfigFetchHealth,
} from './lib/configFetchHealth';
import { collectLocationCapableServers } from './lib/locations';

/** One write carries at most one sampled success or one failure. */
const MAX_WEIGHT = CONFIG_FETCH_OK_SAMPLE;
const SWEEP_PAGE = 500;

/**
 * Add one answer (`ok` = a sampled success with its weight, `fail` = one
 * failure) to a random shard's current bucket. Concurrent writes rarely share
 * a row; two that do conflict and the scheduler retries one.
 */
export const record = internalMutation({
  args: {
    ok: v.number(),
    fail: v.number(),
    server: v.optional(v.id('backendServers')),
  },
  handler: async (ctx, { ok, fail, server }) => {
    const okN = Math.max(0, Math.min(MAX_WEIGHT, Math.round(ok)));
    const failN = Math.max(0, Math.min(MAX_WEIGHT, Math.round(fail)));
    if (okN + failN === 0) return null;
    const now = Date.now();
    const shard = Math.floor(Math.random() * CONFIG_FETCH_SHARDS) % CONFIG_FETCH_SHARDS;
    const t = bucketStart(now);
    const row = await ctx.db
      .query('configFetchBuckets')
      .withIndex('by_shard_t', (q) => q.eq('shard', shard).eq('t', t))
      .unique();
    const servers = row ? [...row.servers] : [];
    if (server) {
      const i = servers.findIndex((s) => s.id === server);
      if (i >= 0)
        servers[i] = { ...servers[i]!, ok: servers[i]!.ok + okN, fail: servers[i]!.fail + failN };
      else if (servers.length < CONFIG_FETCH_SERVERS_MAX)
        servers.push({ id: server, ok: okN, fail: failN });
    }
    if (row) await ctx.db.patch(row._id, { ok: row.ok + okN, fail: row.fail + failN, servers });
    else await ctx.db.insert('configFetchBuckets', { shard, t, ok: okN, fail: failN, servers });
    return null;
  },
});

/** Drop buckets past the retention (`config-fetch-sweep`, hourly; a bounded page). */
export const sweep = internalMutation({
  args: {},
  handler: async (ctx) => {
    await recordHeartbeat(ctx, 'config-fetch-sweep');
    const old = await ctx.db
      .query('configFetchBuckets')
      .withIndex('by_t', (q) => q.lt('t', Date.now() - CONFIG_FETCH_RETENTION_MS))
      .take(SWEEP_PAGE);
    for (const r of old) await ctx.db.delete(r._id);
    return { removed: old.length };
  },
});

/**
 * Admin → Status: the window's counts and states, overall and per location,
 * with the thresholds. Operator-only (the public page gets states alone).
 */
export async function readConfigFetchAdminView(db: DatabaseReader) {
  const servers = await collectLocationCapableServers(db);
  const health = await resolveConfigFetchHealth(db, Date.now(), servers);
  const labels = new Map<string, string>();
  for (const s of servers)
    if (s.location && s.locationLabel && !labels.has(s.location))
      labels.set(s.location, s.locationLabel);
  return {
    thresholds: health.thresholds,
    sampleEvery: CONFIG_FETCH_OK_SAMPLE,
    state: health.state,
    requests: health.requests,
    failures: health.failures,
    locations: health.locations.map((l) => ({ ...l, label: labels.get(l.code) ?? l.code })),
  };
}

export const adminView = internalQuery({
  args: {},
  handler: (ctx) => readConfigFetchAdminView(ctx.db),
});
