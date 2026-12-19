/// <reference types="vite/client" />
/**
 * The config routes' outcome counters (lib/configFetchHealth.ts) and what the
 * status page makes of them: the answer classification, the sharded bucket
 * write under concurrent requests, the threshold grading, the sweep, the
 * route wiring (a 502 and a crash are counted, a 4xx is not, a success is
 * sampled with its weight) and the public projection, which carries coarse
 * states and never a count.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import {
  CONFIG_FETCH_BUCKET_MS,
  CONFIG_FETCH_DEFAULTS,
  CONFIG_FETCH_OK_SAMPLE,
  CONFIG_FETCH_READ_CAP,
  CONFIG_FETCH_RETENTION_MS,
  CONFIG_FETCH_SERVERS_MAX,
  CONFIG_FETCH_SHARDS,
  __setConfigFetchSamplerForTests,
  configFetchOutcome,
  countedConfigFetch,
  gradeConfigFetch,
  publicConfigFetchState,
  readConfigFetchWindow,
  resolveConfigFetchHealth,
  sanitizeConfigFetchThresholds,
} from './lib/configFetchHealth';
import { resolvePublicStatusPage } from './lib/statusPage';

const modules = import.meta.glob('./**/*.*s');
type T = ReturnType<typeof convexTest>;

async function seedServer(t: T, slug: string, location?: string): Promise<Id<'backendServers'>> {
  return t.run((ctx) =>
    ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: slug,
      slug,
      location,
      locationLabel: location ? `Place ${location}` : undefined,
      config: { type: 'remnawave', baseUrl: `https://${slug}.example`, apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      lastHealthOkAt: Date.now(),
      updatedAt: Date.now(),
    }),
  );
}

/** Put `ok` sampled successes' weight and `fail` failures in the current window. */
async function addOutcomes(
  t: T,
  o: { ok?: number; fail?: number; server?: Id<'backendServers'> },
): Promise<void> {
  const writes: Promise<unknown>[] = [];
  for (let i = 0; i < (o.ok ?? 0); i++)
    writes.push(
      t.mutation(internal.configFetchHealth.record, {
        ok: 1,
        fail: 0,
        ...(o.server ? { server: o.server } : {}),
      }),
    );
  for (let i = 0; i < (o.fail ?? 0); i++)
    writes.push(
      t.mutation(internal.configFetchHealth.record, {
        ok: 0,
        fail: 1,
        ...(o.server ? { server: o.server } : {}),
      }),
    );
  await Promise.all(writes);
}

/** The window, as plain JSON (a Map does not cross `t.run`). */
const readWindow = (t: T, minutes = 15) =>
  t.run(async (ctx) => {
    const w = await readConfigFetchWindow(ctx.db, Date.now(), minutes);
    return { requests: w.requests, failures: w.failures, byServer: Object.fromEntries(w.byServer) };
  });

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('what an answer counts as', () => {
  test('5xx fails, 2xx/3xx succeeds, 4xx is not counted, an app refusal is not an outage', () => {
    expect(configFetchOutcome(200, null)).toBe('ok');
    expect(configFetchOutcome(304, null)).toBe('ok');
    expect(configFetchOutcome(502, null)).toBe('fail');
    expect(configFetchOutcome(500, null)).toBe('fail');
    expect(configFetchOutcome(503, 'node_gated')).toBe('fail');
    expect(configFetchOutcome(503, 'render_failed')).toBe('fail');
    // The app cannot speak the node's protocol: nothing on our side would change it.
    expect(configFetchOutcome(503, 'no_entries')).toBeNull();
    expect(configFetchOutcome(503, 'app_notice')).toBeNull();
    for (const s of [400, 401, 404, 429]) expect(configFetchOutcome(s, null)).toBeNull();
  });
});

describe('thresholds and grading', () => {
  test('degraded / outage by failed share, unknown below the minimum sample', () => {
    const th = { degradedPct: 10, outagePct: 50, minRequests: 20, windowMinutes: 15 };
    expect(gradeConfigFetch(0, 0, th)).toBe('unknown');
    expect(gradeConfigFetch(19, 19, th)).toBe('unknown');
    expect(gradeConfigFetch(20, 0, th)).toBe('ok');
    expect(gradeConfigFetch(100, 9, th)).toBe('ok');
    expect(gradeConfigFetch(100, 10, th)).toBe('degraded');
    expect(gradeConfigFetch(100, 49, th)).toBe('degraded');
    expect(gradeConfigFetch(100, 50, th)).toBe('outage');
    expect(gradeConfigFetch(20, 20, th)).toBe('outage');
  });

  test('the public state never says unknown (it would say how busy a location is)', () => {
    expect(publicConfigFetchState('unknown')).toBe('ok');
    expect(publicConfigFetchState('degraded')).toBe('degraded');
    expect(publicConfigFetchState('outage')).toBe('outage');
  });

  test('sanitize keeps the base for a missing or out-of-range field; outage never below degraded', () => {
    expect(sanitizeConfigFetchThresholds(undefined)).toEqual(CONFIG_FETCH_DEFAULTS);
    expect(sanitizeConfigFetchThresholds({ degradedPct: 0, windowMinutes: 1000 })).toEqual(
      CONFIG_FETCH_DEFAULTS,
    );
    expect(
      sanitizeConfigFetchThresholds({
        degradedPct: 30,
        outagePct: 20,
        minRequests: 5.4,
        windowMinutes: 30,
      }),
    ).toEqual({ degradedPct: 30, outagePct: 30, minRequests: 5, windowMinutes: 30 });
    const base = { degradedPct: 5, outagePct: 40, minRequests: 50, windowMinutes: 10 };
    expect(sanitizeConfigFetchThresholds({ outagePct: 60 }, base)).toEqual({
      ...base,
      outagePct: 60,
    });
  });

  test('the admin PATCH stores the thresholds, audited, and the grading follows them', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t, 'rw-a', 'AA');
    await addOutcomes(t, { ok: 8, fail: 2, server });
    // Defaults: 10 requests are too few to judge.
    let view = await t.query(internal.configFetchHealth.adminView, {});
    expect(view.state).toBe('unknown');
    const saved = await t.mutation(internal.statusPage.setPageConfig, {
      configFetch: { minRequests: 5, degradedPct: 15, outagePct: 90 },
    });
    expect(saved.configFetch.thresholds).toEqual({
      degradedPct: 15,
      outagePct: 90,
      minRequests: 5,
      windowMinutes: CONFIG_FETCH_DEFAULTS.windowMinutes,
    });
    view = await t.query(internal.configFetchHealth.adminView, {});
    expect(view.state).toBe('degraded');
    expect(view.locations).toEqual([
      { code: 'AA', label: 'Place AA', state: 'degraded', requests: 10, failures: 2 },
    ]);
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audit.find((r) => r.action === 'status.config_fetch.update')?.payload).toEqual({
      degradedPct: 15,
      outagePct: 90,
      minRequests: 5,
      windowMinutes: CONFIG_FETCH_DEFAULTS.windowMinutes,
    });
    // A thresholds-only save leaves the matrix alone.
    expect(audit.some((r) => r.action === 'status.page.update')).toBe(false);
  });
});

describe('the sharded counter', () => {
  test('concurrent writes all count, on at most one row per shard and bucket', async () => {
    const t = convexTest(schema, modules);
    const a = await seedServer(t, 'rw-a', 'AA');
    const b = await seedServer(t, 'rw-b', 'BB');
    await Promise.all([
      addOutcomes(t, { ok: 40, fail: 9, server: a }),
      addOutcomes(t, { fail: 7, server: b }),
      addOutcomes(t, { fail: 3 }),
    ]);
    const rows = await t.run((ctx) => ctx.db.query('configFetchBuckets').collect());
    const keys = rows.map((r) => `${r.shard}:${r.t}`);
    // Never two rows for one shard and bucket, whatever the interleaving.
    expect(new Set(keys).size).toBe(rows.length);
    expect(rows.length).toBeLessThanOrEqual(CONFIG_FETCH_SHARDS * 2); // a bucket edge may split the run
    for (const r of rows) expect(r.shard).toBeGreaterThanOrEqual(0);
    for (const r of rows) expect(r.shard).toBeLessThan(CONFIG_FETCH_SHARDS);
    const win = await readWindow(t);
    expect(win).toMatchObject({ requests: 59, failures: 19 });
    expect(win.byServer[a]).toEqual({ requests: 49, failures: 9 });
    expect(win.byServer[b]).toEqual({ requests: 7, failures: 7 });
  });

  test('writes spread over the shards; one shard keeps one row per bucket', async () => {
    const t = convexTest(schema, modules);
    let n = 0;
    vi.spyOn(Math, 'random').mockImplementation(
      () => (n++ % CONFIG_FETCH_SHARDS) / CONFIG_FETCH_SHARDS,
    );
    for (let i = 0; i < CONFIG_FETCH_SHARDS * 2; i++)
      await t.mutation(internal.configFetchHealth.record, { ok: 0, fail: 1 });
    let rows = await t.run((ctx) => ctx.db.query('configFetchBuckets').collect());
    const shards = new Set(rows.map((r) => r.shard));
    expect(shards.size).toBe(CONFIG_FETCH_SHARDS);
    expect(rows.reduce((s, r) => s + r.fail, 0)).toBe(CONFIG_FETCH_SHARDS * 2);

    // All on one shard, concurrently: still one row (the conflict retries, it never duplicates).
    await t.run(async (ctx) => {
      for (const r of await ctx.db.query('configFetchBuckets').collect())
        await ctx.db.delete(r._id);
    });
    vi.spyOn(Math, 'random').mockReturnValue(0);
    await Promise.all(
      Array.from({ length: 25 }, () =>
        t.mutation(internal.configFetchHealth.record, { ok: 0, fail: 1 }),
      ),
    );
    rows = await t.run((ctx) => ctx.db.query('configFetchBuckets').collect());
    const now = Date.now();
    const current = rows.filter((r) => r.t === now - (now % CONFIG_FETCH_BUCKET_MS));
    expect(new Set(rows.map((r) => `${r.shard}:${r.t}`)).size).toBe(rows.length);
    expect(rows.reduce((s, r) => s + r.fail, 0)).toBe(25);
    expect(current.length).toBeLessThanOrEqual(1);
  });

  test('a bucket keeps a bounded server list; past it a request counts in the total only', async () => {
    const t = convexTest(schema, modules);
    vi.spyOn(Math, 'random').mockReturnValue(0);
    const ids: Id<'backendServers'>[] = [];
    for (let i = 0; i <= CONFIG_FETCH_SERVERS_MAX; i++) ids.push(await seedServer(t, `rw-${i}`));
    for (const id of ids)
      await t.mutation(internal.configFetchHealth.record, { ok: 0, fail: 1, server: id });
    const rows = await t.run((ctx) => ctx.db.query('configFetchBuckets').collect());
    const now = Date.now();
    const row = rows.find((r) => r.t === now - (now % CONFIG_FETCH_BUCKET_MS)) ?? rows[0]!;
    expect(row.servers.length).toBeLessThanOrEqual(CONFIG_FETCH_SERVERS_MAX);
    expect(rows.reduce((s, r) => s + r.fail, 0)).toBe(ids.length);
  });

  test('a write weighs at most one sample, and an empty one writes nothing', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.configFetchHealth.record, { ok: 0, fail: 0 });
    await t.mutation(internal.configFetchHealth.record, { ok: 10_000, fail: -5 });
    const rows = await t.run((ctx) => ctx.db.query('configFetchBuckets').collect());
    expect(rows.reduce((s, r) => s + r.ok + r.fail, 0)).toBe(CONFIG_FETCH_OK_SAMPLE);
  });

  test('the window read stays under its cap; the sweep drops only expired buckets', async () => {
    const t = convexTest(schema, modules);
    const now = Date.now();
    await t.run(async (ctx) => {
      for (let shard = 0; shard < CONFIG_FETCH_SHARDS; shard++)
        for (let k = 0; k < 30; k++)
          await ctx.db.insert('configFetchBuckets', {
            shard,
            t: now - (now % CONFIG_FETCH_BUCKET_MS) - k * CONFIG_FETCH_BUCKET_MS,
            ok: 1,
            fail: 0,
            servers: [],
          });
    });
    // The longest window reads every shard's 13 or 14 overlapping buckets, never more than the cap.
    const win = await readWindow(t, 60);
    expect(win.requests).toBeLessThanOrEqual(CONFIG_FETCH_READ_CAP);
    expect(win.requests).toBeGreaterThanOrEqual(CONFIG_FETCH_SHARDS * 12);

    const removed = await t.mutation(internal.configFetchHealth.sweep, {});
    const left = await t.run((ctx) => ctx.db.query('configFetchBuckets').collect());
    expect(removed.removed).toBeGreaterThan(0);
    expect(left.length + removed.removed).toBe(CONFIG_FETCH_SHARDS * 30);
    for (const r of left) expect(r.t).toBeGreaterThanOrEqual(now - CONFIG_FETCH_RETENTION_MS - 1);
    const beat = await t.run((ctx) =>
      ctx.db
        .query('cronHeartbeats')
        .filter((q) => q.eq(q.field('name'), 'config-fetch-sweep'))
        .first(),
    );
    expect(beat).not.toBeNull();
  });
});

describe('the public projection', () => {
  test('outage overall and at the failing location, states only: no count anywhere', async () => {
    const t = convexTest(schema, modules);
    const a = await seedServer(t, 'rw-a', 'AA');
    const b = await seedServer(t, 'rw-b', 'BB');
    await seedServer(t, 'rw-c', 'CC');
    // AA: 23 failed of 27. BB: 75 healthy. CC: nothing (too few to judge).
    await addOutcomes(t, { ok: 4, fail: 23, server: a });
    await addOutcomes(t, { ok: 75, server: b });
    const page = await t.run((ctx) => resolvePublicStatusPage(ctx.db));
    expect(page.configFetch).toBe('degraded'); // 23 of 102 overall: past 10%, under 50%
    expect(page.locations.map((l) => [l.code, l.configFetch])).toEqual([
      ['AA', 'outage'],
      ['BB', 'ok'],
      ['CC', 'ok'],
    ]);
    for (const l of page.locations)
      expect(Object.keys(l).sort()).toEqual(['code', 'configFetch', 'label', 'load', 'online']);
    expect(Object.keys(page).sort()).toEqual([
      'censorship',
      'configFetch',
      'generatedAt',
      'incidents',
      'locations',
    ]);
    // The operator view has the numbers; the public JSON carries none of them.
    const health = await t.run((ctx) => resolveConfigFetchHealth(ctx.db, Date.now()));
    expect(health.locations.find((l) => l.code === 'CC')?.state).toBe('unknown');
    // The timestamp aside (its digits are a clock's), no number from the window appears.
    const { generatedAt: _at, ...rest } = page;
    const json = JSON.stringify(rest);
    for (const key of ['requests', 'failures', '"ok":', '"fail":', 'thresholds', 'servers'])
      expect(json).not.toContain(key);
    for (const n of [4, 23, 27, 75, 102]) expect(json).not.toMatch(new RegExp(`[^0-9]${n}[^0-9]`));
  });

  test('GET /api/v1/status carries the states', async () => {
    const t = convexTest(schema, modules);
    const a = await seedServer(t, 'rw-a', 'AA');
    await addOutcomes(t, { fail: 25, server: a });
    const res = await t.fetch('/api/v1/status', { headers: { 'x-forwarded-for': '203.0.113.91' } });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      configFetch: string;
      locations: { code: string; configFetch: string }[];
    };
    expect(body.configFetch).toBe('outage');
    expect(body.locations).toEqual([
      expect.objectContaining({ code: 'AA', configFetch: 'outage' }),
    ]);
  });
});

describe('the subscription route is counted', () => {
  async function seedSub(t: T): Promise<{ serverId: Id<'backendServers'> }> {
    return t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      const userId = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        updatedAt: Date.now(),
      });
      const serverId = await ctx.db.insert('backendServers', {
        backend: 'remnawave',
        name: 'RW',
        slug: 'rw-1',
        location: 'AA',
        config: { type: 'remnawave', baseUrl: 'https://panel.internal', apiToken: 'tok' },
        isActive: true,
        priority: 0,
        keyCount: 0,
        updatedAt: Date.now(),
      });
      const subId = await ctx.db.insert('subscriptions', {
        userId,
        backend: 'remnawave',
        backendUserId: 'uuid-1',
        backendShortId: 'short-1',
        backendServerId: serverId,
        subscriptionUrl: 'https://panel.internal/sub/short-1',
        subscriptionMirrors: [],
        subToken: 'tok_abc',
        state: 'active',
        updatedAt: Date.now(),
      });
      await ctx.db.patch(userId, { currentSubscriptionId: subId });
      return { serverId };
    });
  }

  const poll = (t: T, token = 'tok_abc') =>
    t.fetch(`/api/v1/sub/${token}`, {
      headers: { 'user-agent': 'Clash/1', 'x-forwarded-for': '192.0.2.7' },
    });

  async function drain(t: T) {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    vi.useRealTimers();
  }

  const totals = (t: T) => readWindow(t);

  beforeEach(() => {
    vi.stubEnv('IP_HASH_SALT', 'test-salt');
    vi.stubEnv('TRUSTED_PROXY', 'true');
  });

  test('a panel that cannot be reached is a failure, at its server; nothing names the key', async () => {
    const t = convexTest(schema, modules);
    const { serverId } = await seedSub(t);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('fetch failed');
      }),
    );
    expect((await poll(t)).status).toBe(502);
    await drain(t);
    const win = await totals(t);
    expect(win).toMatchObject({ requests: 1, failures: 1 });
    expect(win.byServer[serverId]).toEqual({ requests: 1, failures: 1 });
    const rows = await t.run((ctx) => ctx.db.query('configFetchBuckets').collect());
    expect(JSON.stringify(rows)).not.toContain('tok_abc');
  });

  test('an unknown token (404) is not counted', async () => {
    const t = convexTest(schema, modules);
    await seedSub(t);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('RAW-CONFIG', { status: 200 })),
    );
    expect((await poll(t, 'nope')).status).toBe(404);
    await drain(t);
    expect(await totals(t)).toMatchObject({ requests: 0, failures: 0 });
  });

  test('a success is written only when sampled, with its weight', async () => {
    const t = convexTest(schema, modules);
    const { serverId } = await seedSub(t);
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response('RAW-CONFIG', { status: 200, headers: { 'content-type': 'text/yaml' } }),
      ),
    );
    expect((await poll(t)).status).toBe(200);
    await drain(t);
    expect((await totals(t)).requests).toBe(0); // not sampled (the suite's default)
    __setConfigFetchSamplerForTests(() => true);
    expect((await poll(t)).status).toBe(200);
    await drain(t);
    const win = await totals(t);
    expect(win).toMatchObject({ requests: CONFIG_FETCH_OK_SAMPLE, failures: 0 });
    expect(win.byServer[serverId]).toEqual({ requests: CONFIG_FETCH_OK_SAMPLE, failures: 0 });
  });
});

describe('the route wrapper', () => {
  type Scheduled = { ok: number; fail: number; server?: string };
  function fakeCtx(fails = false) {
    const scheduled: Scheduled[] = [];
    const ctx = {
      scheduler: {
        runAfter: async (_ms: number, _fn: unknown, args: Scheduled) => {
          if (fails) throw new Error('scheduler down');
          scheduled.push(args);
          return null;
        },
      },
    };
    return { ctx: ctx as never, scheduled };
  }
  const req = new Request('https://fcp.example/api/v1/sub/x');
  const server = 'server-1' as Id<'backendServers'>;

  test('a crash is counted as a failure at the server it reached, then thrown on unchanged', async () => {
    const { ctx, scheduled } = fakeCtx();
    const boom = new Error('db down');
    const handler = countedConfigFetch(async (_c, _r, track) => {
      track.server = server;
      throw boom;
    });
    await expect(handler(ctx, req)).rejects.toBe(boom);
    expect(scheduled).toEqual([{ ok: 0, fail: 1, server }]);
  });

  test('refusals: an edge refusal fails, an app refusal (header or track) does not count', async () => {
    const { ctx, scheduled } = fakeCtx();
    const answer = (status: number, header?: string, refusal?: string) =>
      countedConfigFetch(async (_c, _r, track) => {
        if (refusal) track.refusal = refusal;
        return new Response('x', { status, headers: header ? { 'x-fcp-delivery': header } : {} });
      })(ctx, req);
    await answer(503, 'node_gated');
    await answer(503, 'no_entries');
    await answer(503, undefined, 'app_notice');
    await answer(429);
    await answer(404);
    expect(scheduled).toEqual([{ ok: 0, fail: 1 }]);
  });

  test('a scheduler that fails never fails the answer', async () => {
    const { ctx } = fakeCtx(true);
    const res = await countedConfigFetch(async () => new Response('x', { status: 502 }))(ctx, req);
    expect(res.status).toBe(502);
  });
});
