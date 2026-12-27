/// <reference types="vite/client" />
/**
 * Issuance-time node placement: the least-loaded-node picker
 * (lib/remnawavePlacement.pickByNodeLoad) over the cron-fed remnawaveNodeStats
 * cache, plus the remnawaveGetNodeStats provider aggregation (mode group → nodes →
 * per-node load).
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import type { Id } from './_generated/dataModel';
import {
  pickByNodeLoad,
  resolveBoundModeCounts,
  resolveBoundModeIds,
  resolveModeSquadPool,
  resolvePlacementPool,
  knownEmptyGroups,
  resolvePlacementTarget,
} from './lib/remnawavePlacement';
import { internal } from './_generated/api';
import { remnawaveGetNodeStats } from './lib/backends/remnawave';

const modules = import.meta.glob('./**/*.*s');

async function seedServer(t: ReturnType<typeof convexTest>): Promise<Id<'backendServers'>> {
  return t.run((ctx) =>
    ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'rw',
      slug: 'rw',
      config: { type: 'remnawave', baseUrl: 'https://rw.example', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: Date.now(),
    }),
  );
}

function seedNode(
  t: ReturnType<typeof convexTest>,
  backendServerId: Id<'backendServers'>,
  o: {
    placement: string;
    usersOnline: number;
    online?: boolean;
    nodeCount?: number;
    ageMs?: number;
  },
) {
  const now = Date.now();
  const at = now - (o.ageMs ?? 0);
  return t.run((ctx) =>
    ctx.db.insert('remnawaveNodeStats', {
      backendServerId,
      placement: o.placement,
      label: o.placement,
      usersOnline: o.usersOnline,
      online: o.online ?? true,
      nodeCount: o.nodeCount ?? 1,
      nodeCountReadAt: at,
      lastStatsAt: at,
      updatedAt: at,
    }),
  );
}

describe('pickByNodeLoad', () => {
  test('fast paths: empty → null, single → that element, all-unknown → declaration order', async () => {
    const t = convexTest(schema, modules);
    expect(await t.run((ctx) => pickByNodeLoad(ctx.db, []))).toBeNull();
    expect(await t.run((ctx) => pickByNodeLoad(ctx.db, ['only']))).toBe('only');
    // No stats rows for either → all-unknown → declaration order (deterministic).
    expect(await t.run((ctx) => pickByNodeLoad(ctx.db, ['first', 'second']))).toBe('first');
  });

  test('least-loaded fresh+online node wins regardless of declaration order', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await seedNode(t, server, { placement: 'busy', usersOnline: 50 });
    await seedNode(t, server, { placement: 'idle', usersOnline: 3 });
    // With ≥2 usable candidates the pick is uniform over the top-3 (anti-herding);
    // injected rand → 0 pins the least-loaded slot.
    expect(await t.run((ctx) => pickByNodeLoad(ctx.db, ['busy', 'idle'], () => 0))).toBe('idle');
  });

  test('anti-herding (L5): the pick spreads across the top-3 usable, not always top-1', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await seedNode(t, server, { placement: 'n1', usersOnline: 1 });
    await seedNode(t, server, { placement: 'n2', usersOnline: 2 });
    await seedNode(t, server, { placement: 'n3', usersOnline: 3 });
    await seedNode(t, server, { placement: 'n4', usersOnline: 4 }); // outside the top-3
    // Injected rand (queries can't use Math.random deterministically) →
    // top-end picks the LAST of the top-3 (n3); n4 is never eligible.
    expect(
      await t.run((ctx) => pickByNodeLoad(ctx.db, ['n1', 'n2', 'n3', 'n4'], () => 0.999)),
    ).toBe('n3');
    // No rand → deterministic top-1 (the tier-push / degraded path).
    expect(await t.run((ctx) => pickByNodeLoad(ctx.db, ['n1', 'n2', 'n3', 'n4']))).toBe('n1');
  });

  test('stale / offline / unroutable / never-observed nodes lose to a fresh+online one', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    // Lowest count but STALE (>30 min) → must not win.
    await seedNode(t, server, { placement: 'stale', usersOnline: 0, ageMs: 45 * 60_000 });
    // Offline (no connected node) → must not win despite a low count.
    await seedNode(t, server, { placement: 'offline', usersOnline: 0, online: false });
    // Unroutable (maps to zero nodes) → must not win.
    await seedNode(t, server, { placement: 'unrouted', usersOnline: 0, nodeCount: 0 });
    // The one fresh+online node.
    await seedNode(t, server, { placement: 'live', usersOnline: 9 });
    expect(
      await t.run((ctx) => pickByNodeLoad(ctx.db, ['stale', 'offline', 'unrouted', 'live'])),
    ).toBe('live');
    // A never-observed placement also loses to the fresh one.
    expect(await t.run((ctx) => pickByNodeLoad(ctx.db, ['never-seen', 'live']))).toBe('live');
  });

  test('a bound-but-all-degraded pool still returns a placement (declaration order), never null', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await seedNode(t, server, { placement: 'a', usersOnline: 0, online: false });
    await seedNode(t, server, { placement: 'b', usersOnline: 0, nodeCount: 0 });
    // Neither is usable → falls back to declaration order (a), so a key still issues.
    expect(await t.run((ctx) => pickByNodeLoad(ctx.db, ['a', 'b']))).toBe('a');
  });
});

describe('remnawaveGetNodeStats (provider aggregation)', () => {
  const cfg = { baseUrl: 'https://panel.test', apiToken: 'tok' };

  afterEach(() => vi.unstubAllGlobals());

  // Route the backend's endpoints to canned JSON.
  function stubPanel(handlers: Record<string, unknown>): void {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        const path = new URL(url).pathname;
        // accessible-nodes is /api/internal-mode groups/{uuid}/accessible-nodes
        const key = path.includes('/accessible-nodes') ? `accessible:${path.split('/')[3]}` : path;
        const body = handlers[key];
        if (body === undefined) return new Response('null', { status: 404 });
        return new Response(JSON.stringify({ response: body }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }),
    );
  }

  test('aggregates per-mode group load over its accessible nodes (1:1 and 1:many)', async () => {
    stubPanel({
      '/api/internal-squads': {
        internalSquads: [
          { uuid: 'sq-a', name: 'A' },
          { uuid: 'sq-b', name: 'B' },
        ],
      },
      '/api/nodes': [
        { uuid: 'n1', isConnected: true, isDisabled: false, usersOnline: 4, trafficUsedBytes: 10 },
        { uuid: 'n2', isConnected: true, isDisabled: false, usersOnline: 6, trafficUsedBytes: 20 },
        { uuid: 'n3', isConnected: false, isDisabled: false, usersOnline: 0, trafficUsedBytes: 0 },
      ],
      'accessible:sq-a': { accessibleNodes: [{ uuid: 'n1' }] }, // 1:1
      'accessible:sq-b': { accessibleNodes: [{ uuid: 'n2' }, { uuid: 'n3' }] }, // 1:many
      '/api/bandwidth-stats/nodes/realtime': [],
    });
    const stats = await remnawaveGetNodeStats(cfg);
    const a = stats.find((s) => s.placement === 'sq-a')!;
    const b = stats.find((s) => s.placement === 'sq-b')!;
    expect(a).toMatchObject({ usersOnline: 4, online: true, nodeCount: 1, label: 'A' });
    // sq-b aggregates n2 (6) + n3 (0); online because n2 is connected.
    expect(b).toMatchObject({ usersOnline: 6, online: true, nodeCount: 2 });
  });

  test('a mode group mapping to zero known nodes is emitted as unroutable (nodeCount 0, offline)', async () => {
    stubPanel({
      '/api/internal-squads': { internalSquads: [{ uuid: 'sq-x', name: 'X' }] },
      '/api/nodes': [
        { uuid: 'n1', isConnected: true, isDisabled: false, usersOnline: 1, trafficUsedBytes: 0 },
      ],
      'accessible:sq-x': { accessibleNodes: [] },
      '/api/bandwidth-stats/nodes/realtime': [],
    });
    const stats = await remnawaveGetNodeStats(cfg);
    expect(stats).toEqual([
      expect.objectContaining({ placement: 'sq-x', usersOnline: 0, online: false, nodeCount: 0 }),
    ]);
  });

  test('counts the Hosts a key in each group receives, by the panel rule', async () => {
    const host = (inbound: string | null, extra: Record<string, unknown> = {}) => ({
      inbound: { configProfileUuid: 'p', configProfileInboundUuid: inbound },
      ...extra,
    });
    const panel = {
      '/api/internal-squads': {
        internalSquads: [
          { uuid: 'sq-a', name: 'A', inbounds: [{ uuid: 'in-1' }] },
          { uuid: 'sq-b', name: 'B', inbounds: [{ uuid: 'in-2' }] },
          { uuid: 'sq-old', name: 'Old' }, // a panel that does not list them
        ],
      },
      '/api/nodes': [{ uuid: 'n1', isConnected: true, isDisabled: false, usersOnline: 0 }],
      'accessible:sq-a': { accessibleNodes: [{ uuid: 'n1' }] },
      'accessible:sq-b': { accessibleNodes: [{ uuid: 'n1' }] },
      'accessible:sq-old': { accessibleNodes: [{ uuid: 'n1' }] },
    };
    const counts = async (hosts?: unknown) => {
      stubPanel({ ...panel, ...(hosts ? { '/api/hosts': hosts } : {}) });
      return Object.fromEntries(
        (await remnawaveGetNodeStats(cfg)).map((s) => [s.placement, s.hostCount]),
      );
    };
    expect(
      await counts([
        host('in-1'),
        host('in-1', { internalSquads: { mode: 'EXCLUDE', squads: ['sq-b'] } }),
        host('in-1', { internalSquads: { mode: 'ALLOW_ONLY', squads: ['sq-a'] } }),
        // Off, hidden, on no transport, or kept from this group: none reaches a key.
        host('in-2', { isDisabled: true }),
        host('in-2', { isHidden: true }),
        host('in-2', { internalSquads: { mode: 'EXCLUDE', squads: ['sq-b'] } }),
        host('in-2', { internalSquads: { mode: 'ALLOW_ONLY', squads: ['sq-a'] } }),
        host(null),
      ]),
    ).toEqual({ 'sq-a': 3, 'sq-b': 0, 'sq-old': undefined });
    // A rule this build does not know never proves a group empty.
    expect(
      await counts([host('in-2', { internalSquads: { mode: 'NEW', squads: [] } })]),
    ).toMatchObject({ 'sq-b': 1 });
    // The Host list unreadable: no count, and the rest of the snapshot still comes.
    expect(await counts()).toEqual({ 'sq-a': undefined, 'sq-b': undefined, 'sq-old': undefined });
  });

  test('a disabled node does not count as online', async () => {
    stubPanel({
      '/api/internal-squads': { internalSquads: [{ uuid: 'sq-a', name: 'A' }] },
      '/api/nodes': [
        { uuid: 'n1', isConnected: true, isDisabled: true, usersOnline: 5, trafficUsedBytes: 0 },
      ],
      'accessible:sq-a': { accessibleNodes: [{ uuid: 'n1' }] },
      '/api/bandwidth-stats/nodes/realtime': [],
    });
    const [a] = await remnawaveGetNodeStats(cfg);
    expect(a).toMatchObject({ usersOnline: 5, online: false, nodeCount: 1 });
  });
});

describe('resolveBoundModeCounts', () => {
  test('returns per-mode pool sizes (never UUIDs); unbound = 0', async () => {
    const t = convexTest(schema, modules);
    await t.run((ctx) =>
      ctx.db.insert('modePlacements', {
        modeSlug: 'freedom-ws',
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: ['sq-1', 'sq-2', 'sq-3'] }),
        updatedAt: Date.now(),
      }),
    );
    const counts = await t.run((ctx) => resolveBoundModeCounts(ctx.db));
    expect(counts).toEqual({
      'freedom-ws': 3,
      'freedom-reality': 0,
      'freedom-xhttp': 0,
      'privacy-reality': 0,
      'privacy-hysteria': 0,
    });
  });

  test('a stale pre-refactor appSettings pool is IGNORED (the table is the only store)', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      await ctx.db.insert('appSettings', {
        key: 'remnawave.modePlacement.freedom-ws.squads',
        value: JSON.stringify(['sq-1', 'sq-2', 'sq-3']),
        updatedAt: Date.now(),
      });
    });
    const counts = await t.run((ctx) => resolveBoundModeCounts(ctx.db));
    expect(counts).toEqual({
      'freedom-ws': 0,
      'freedom-reality': 0,
      'freedom-xhttp': 0,
      'privacy-reality': 0,
      'privacy-hysteria': 0,
    });
    expect(await t.run((ctx) => resolveModeSquadPool(ctx.db, 'freedom-ws'))).toEqual([]);
    const bound = await t.run(async (ctx) => [...(await resolveBoundModeIds(ctx.db))]);
    expect(bound).toEqual([]);
  });
});

// --- resolvePlacementTarget (multi-backend: placement + backend picked together) --

async function seedLocatedServer(
  t: ReturnType<typeof convexTest>,
  o: {
    slug: string;
    location?: string;
    locationLabel?: string;
    isActive?: boolean;
    keyCount?: number;
    maxKeys?: number;
  },
): Promise<Id<'backendServers'>> {
  return t.run((ctx) =>
    ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: o.slug,
      slug: o.slug,
      location: o.location,
      locationLabel: o.locationLabel,
      config: { type: 'remnawave', baseUrl: `https://${o.slug}.example`, apiToken: 'tok' },
      isActive: o.isActive ?? true,
      priority: 0,
      keyCount: o.keyCount ?? 0,
      maxKeys: o.maxKeys,
      updatedAt: Date.now(),
    }),
  );
}

async function bindPool(t: ReturnType<typeof convexTest>, modeId: string, squads: string[]) {
  await t.run((ctx) =>
    ctx.db.insert('modePlacements', {
      modeSlug: modeId,
      backend: 'remnawave',
      config: JSON.stringify({ squadUuids: squads }),
      updatedAt: Date.now(),
    }),
  );
}

describe('resolvePlacementTarget', () => {
  test('pairs the placement with its own backend (least-loaded across backends)', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ams']);
    await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 50 });
    await seedNode(t, ams, { placement: 'sq-ams', usersOnline: 1 });
    // rand → 0 pins the least-loaded of the top-3 (anti-herding spread).
    const target = await t.run((ctx) =>
      resolvePlacementTarget(ctx.db, 'freedom-ws', { rand: () => 0 }),
    );
    expect(target).toEqual({ placement: 'sq-ams', serverId: ams });
  });

  test('excludePlacement skips the mode group the key is already on (switch server)', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ams']);
    // The least-loaded mode group is the one the member is ALREADY on, so without the
    // exclusion the "switch" would return them to the same server.
    await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 1 });
    await seedNode(t, ams, { placement: 'sq-ams', usersOnline: 50 });
    const target = await t.run((ctx) =>
      resolvePlacementTarget(ctx.db, 'freedom-ws', {
        excludePlacement: 'sq-mci',
        rand: () => 0,
      }),
    );
    expect(target).toEqual({ placement: 'sq-ams', serverId: ams });
  });

  test('never offers a placement that lives on an INACTIVE backend', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS', isActive: false });
    await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ams']);
    await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 1 });
    await seedNode(t, ams, { placement: 'sq-ams', usersOnline: 0 });
    // Excluding the only live mode group leaves one attributed to a deactivated backend.
    // Handing it back unpinned would let issueUser pick the ACTIVE backend on its
    // own, minting a (mode group, wrong-backend) key that cannot route — and a
    // switch-server would tombstone the working key to create it.
    const target = await t.run((ctx) =>
      resolvePlacementTarget(ctx.db, 'freedom-ws', { excludePlacement: 'sq-mci' }),
    );
    expect(target).toEqual({ placement: null, serverId: null });
  });

  test('still fails soft for a genuinely UNATTRIBUTED mode group on a single backend', async () => {
    // The fail-soft this branch exists for: no stats row at all (bring-up), one
    // active backend, so the (mode group, backend) pair cannot mismatch.
    const t = convexTest(schema, modules);
    await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    await bindPool(t, 'freedom-ws', ['sq-new']);
    const target = await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws', {}));
    expect(target).toEqual({ placement: 'sq-new', serverId: null });
  });

  test('excludePlacement fails soft on a single-mode group pool (still resolves it)', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    await bindPool(t, 'freedom-ws', ['sq-mci']);
    await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 1 });
    // Emptying the pool would break issuance; the CALLER compares the result
    // against the current placement to see that nothing moved.
    const target = await t.run((ctx) =>
      resolvePlacementTarget(ctx.db, 'freedom-ws', { excludePlacement: 'sq-mci' }),
    );
    expect(target).toEqual({ placement: 'sq-mci', serverId: mci });
  });

  test('a location pick narrows to that backend even when another is less loaded', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ams']);
    await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 50 });
    await seedNode(t, ams, { placement: 'sq-ams', usersOnline: 1 });
    const target = await t.run((ctx) =>
      resolvePlacementTarget(ctx.db, 'freedom-ws', { location: 'MCI' }),
    );
    expect(target).toEqual({ placement: 'sq-mci', serverId: mci });
  });

  test('an unknown/stale location code fails soft to any backend, never blocks issuance', async () => {
    const t = convexTest(schema, modules);
    const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-ams']);
    await seedNode(t, ams, { placement: 'sq-ams', usersOnline: 1 });
    const target = await t.run((ctx) =>
      resolvePlacementTarget(ctx.db, 'freedom-ws', { location: 'GONE' }),
    );
    expect(target).toEqual({ placement: 'sq-ams', serverId: ams });
  });

  test('an at-capacity backend is excluded for NEW keys (location pick falls elsewhere)', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, {
      slug: 'mci',
      location: 'MCI',
      keyCount: 10,
      maxKeys: 10,
    });
    const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ams']);
    await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 1 });
    await seedNode(t, ams, { placement: 'sq-ams', usersOnline: 50 });
    const target = await t.run((ctx) =>
      resolvePlacementTarget(ctx.db, 'freedom-ws', { location: 'MCI' }),
    );
    expect(target).toEqual({ placement: 'sq-ams', serverId: ams });
  });

  describe('exit locations (a member on Automatic who chose a country)', () => {
    async function threeLocations(opts: { bFull?: boolean } = {}) {
      const t = convexTest(schema, modules);
      const a = await seedLocatedServer(t, { slug: 'a', location: 'loc-a' });
      const b = await seedLocatedServer(t, {
        slug: 'b',
        location: 'loc-b',
        ...(opts.bFull ? { keyCount: 10, maxKeys: 10 } : {}),
      });
      const c = await seedLocatedServer(t, { slug: 'c', location: 'loc-c' });
      await bindPool(t, 'freedom-ws', ['sq-a', 'sq-b', 'sq-c']);
      await seedNode(t, a, { placement: 'sq-a', usersOnline: 1 });
      await seedNode(t, b, { placement: 'sq-b', usersOnline: 50 });
      await seedNode(t, c, { placement: 'sq-c', usersOnline: 50 });
      return { t, a, b, c };
    }

    test('tried in order: the first that can take the key wins over a less loaded one', async () => {
      const { t, b } = await threeLocations();
      const target = await t.run((ctx) =>
        resolvePlacementTarget(ctx.db, 'freedom-ws', {
          exitLocations: ['loc-gone', 'loc-b', 'loc-c'],
        }),
      );
      expect(target).toEqual({ placement: 'sq-b', serverId: b });
    });

    test("the member's own location pick wins over them", async () => {
      const { t, c } = await threeLocations();
      const target = await t.run((ctx) =>
        resolvePlacementTarget(ctx.db, 'freedom-ws', {
          location: 'loc-c',
          exitLocations: ['loc-b'],
        }),
      );
      expect(target).toEqual({ placement: 'sq-c', serverId: c });
    });

    test("none of them can take it (full, unknown): today's least-loaded choice", async () => {
      const { t, a } = await threeLocations({ bFull: true });
      const target = await t.run((ctx) =>
        resolvePlacementTarget(ctx.db, 'freedom-ws', {
          exitLocations: ['loc-b', 'loc-gone'],
          rand: () => 0,
        }),
      );
      expect(target).toEqual({ placement: 'sq-a', serverId: a });
    });
  });

  test('onlyServerId pins to that backend; a mode with no mode group there resolves null', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ams']);
    await bindPool(t, 'privacy-reality', ['sq-ams-priv']);
    await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 5 });
    await seedNode(t, ams, { placement: 'sq-ams', usersOnline: 1 });
    await seedNode(t, ams, { placement: 'sq-ams-priv', usersOnline: 1 });
    // Pinned to MCI: the evade mode group on MCI wins despite AMS being idler.
    expect(
      await t.run((ctx) =>
        resolvePlacementTarget(ctx.db, 'freedom-ws', { onlyServerId: mci as string }),
      ),
    ).toEqual({ placement: 'sq-mci', serverId: mci });
    // Privacy has no mode group on MCI (its only mode group is attributed to AMS) → null,
    // the caller falls back to a re-issue that may move backends.
    expect(
      await t.run((ctx) =>
        resolvePlacementTarget(ctx.db, 'privacy-reality', { onlyServerId: mci as string }),
      ),
    ).toEqual({ placement: null, serverId: null });
  });

  test('onlyServerId keeps UNATTRIBUTED mode groups eligible (bring-up / single backend)', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    await bindPool(t, 'privacy-reality', ['sq-unobserved']);
    // No stats row for sq-unobserved: can't be proven foreign → still usable.
    expect(
      await t.run((ctx) =>
        resolvePlacementTarget(ctx.db, 'privacy-reality', { onlyServerId: mci as string }),
      ),
    ).toEqual({ placement: 'sq-unobserved', serverId: mci });
  });

  describe('a location whose group for the mode no node serves', () => {
    // Shape: a second location is set up for a mode (its group is in the pool)
    // but none of its nodes carries the mode yet. The healthcheck reads that
    // group as nodeCount 0 (offline), a known zero.
    async function seedTwoLocations(t: ReturnType<typeof convexTest>) {
      const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
      const ord = await seedLocatedServer(t, { slug: 'ord', location: 'ORD' });
      await bindPool(t, 'freedom-xhttp', ['sq-mci-xhttp', 'sq-ord-xhttp']);
      await seedNode(t, mci, { placement: 'sq-mci-xhttp', usersOnline: 40 });
      return { mci, ord };
    }

    test('a location pick skips a known-empty group and falls soft to another location', async () => {
      const t = convexTest(schema, modules);
      const { mci, ord } = await seedTwoLocations(t);
      await seedNode(t, ord, {
        placement: 'sq-ord-xhttp',
        usersOnline: 0,
        online: false,
        nodeCount: 0,
      });
      // Not at ORD: "Switch location" compares the pick's location and refuses.
      expect(
        await t.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-xhttp', { location: 'ORD', rand: () => 0 }),
        ),
      ).toEqual({ placement: 'sq-mci-xhttp', serverId: mci });
    });

    test('exit locations skip a known-empty location for the next one', async () => {
      const t = convexTest(schema, modules);
      const { mci, ord } = await seedTwoLocations(t);
      await seedNode(t, ord, {
        placement: 'sq-ord-xhttp',
        usersOnline: 0,
        online: false,
        nodeCount: 0,
      });
      expect(
        await t.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-xhttp', {
            exitLocations: ['ORD', 'MCI'],
            rand: () => 0,
          }),
        ),
      ).toEqual({ placement: 'sq-mci-xhttp', serverId: mci });
    });

    test('a group not KNOWN empty still takes the location pick (unread count, stale zero)', async () => {
      // Unread membership: the panel could not list the group's nodes.
      const unread = convexTest(schema, modules);
      const a = await seedTwoLocations(unread);
      await unread.run((ctx) =>
        ctx.db.insert('remnawaveNodeStats', {
          backendServerId: a.ord,
          placement: 'sq-ord-xhttp',
          label: 'sq-ord-xhttp',
          usersOnline: 0,
          online: false,
          nodeCount: 0,
          nodeCountUnknown: true,
          lastStatsAt: Date.now(),
          updatedAt: Date.now(),
        }),
      );
      expect(
        await unread.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-xhttp', { location: 'ORD', rand: () => 0 }),
        ),
      ).toEqual({ placement: 'sq-ord-xhttp', serverId: a.ord });

      // A zero read longer ago than the freshness window: a node may have joined.
      const stale = convexTest(schema, modules);
      const b = await seedTwoLocations(stale);
      await seedNode(stale, b.ord, {
        placement: 'sq-ord-xhttp',
        usersOnline: 0,
        online: false,
        nodeCount: 0,
        ageMs: 31 * 60_000,
      });
      expect(
        await stale.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-xhttp', { location: 'ORD', rand: () => 0 }),
        ),
      ).toEqual({ placement: 'sq-ord-xhttp', serverId: b.ord });
    });

    test('failed membership reads never refresh an old zero into proof of empty', async () => {
      vi.useFakeTimers();
      try {
        const t = convexTest(schema, modules);
        const { ord } = await seedTwoLocations(t);
        vi.setSystemTime(Date.UTC(2026, 11, 21, 6, 0, 0));
        const read = (nodeCountUnknown?: boolean) =>
          t.mutation(internal.remnawaveNodes.markNodeStats, {
            backendServerId: ord,
            nodes: [
              {
                placement: 'sq-ord-xhttp',
                label: 'sq-ord-xhttp',
                usersOnline: 0,
                online: false,
                nodeCount: 0,
                ...(nodeCountUnknown ? { nodeCountUnknown } : {}),
              },
            ],
          });
        const empty = () =>
          t.run(async (ctx) => [...(await knownEmptyGroups(ctx.db, ['sq-ord-xhttp']))]);
        const stored = () =>
          t.run((ctx) =>
            ctx.db
              .query('remnawaveNodeStats')
              .withIndex('by_placement', (q) => q.eq('placement', 'sq-ord-xhttp'))
              .unique(),
          );
        await read();
        expect(await empty()).toEqual(['sq-ord-xhttp']);
        const readAt = (await stored())!.nodeCountReadAt!;
        // Every later read fails: the row refreshes, the zero keeps its old read time.
        vi.setSystemTime(readAt + 31 * 60_000);
        await read(true);
        const row = await stored();
        expect(row!.lastStatsAt).toBeGreaterThan(readAt + 30 * 60_000);
        expect(row!.nodeCountReadAt).toBe(readAt);
        expect(await empty()).toEqual([]);
        // A row from before the read time was recorded is no proof either.
        await t.run((ctx) =>
          ctx.db.patch(row!._id, { nodeCountReadAt: undefined, lastStatsAt: Date.now() }),
        );
        expect(await empty()).toEqual([]);
      } finally {
        vi.useRealTimers();
      }
    });

    test('onlyServerId: a key never moves into a known-empty group, but FCP checks still may', async () => {
      const t = convexTest(schema, modules);
      const { ord } = await seedTwoLocations(t);
      await seedNode(t, ord, {
        placement: 'sq-ord-xhttp',
        usersOnline: 0,
        online: false,
        nodeCount: 0,
      });
      // An in-place mode switch (or an Automatic key's other mode) on ORD: no
      // usable group there, so the caller re-issues or leaves that mode out.
      expect(
        await t.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-xhttp', { onlyServerId: ord as string }),
        ),
      ).toEqual({ placement: null, serverId: null });
      // FCP's own check runs while a node may still be joining the group.
      expect(
        await t.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-xhttp', {
            onlyServerId: ord as string,
            includeInactive: true,
          }),
        ),
      ).toEqual({ placement: 'sq-ord-xhttp', serverId: ord });
    });
  });

  describe('a group observed on another panel (no stats row there)', () => {
    // Prod shape: each mode's pool lists one group per panel, the second panel
    // is inactive, so the healthcheck cron never writes stats for its groups.
    // Only the panel reading (`panelSquads`) knows where they live.
    function observe(
      t: ReturnType<typeof convexTest>,
      backendServerId: Id<'backendServers'>,
      squadUuid: string,
    ) {
      return t.run((ctx) =>
        ctx.db.insert('panelSquads', {
          backendServerId,
          squadUuid,
          name: squadUuid,
          inboundUuids: [],
          observedAt: Date.now(),
        }),
      );
    }

    async function twoPanels() {
      const t = convexTest(schema, modules);
      const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
      const ord = await seedLocatedServer(t, { slug: 'ord', location: 'ORD', isActive: false });
      await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ord']);
      await seedNode(t, mci, { placement: 'sq-mci', usersOnline: 40 });
      await observe(t, mci, 'sq-mci');
      await observe(t, ord, 'sq-ord');
      return { t, mci, ord };
    }

    test('an in-place switch pinned to this panel never picks it', async () => {
      const { t, mci } = await twoPanels();
      for (const r of [0, 0.5, 0.99]) {
        expect(
          await t.run((ctx) =>
            resolvePlacementTarget(ctx.db, 'freedom-ws', {
              onlyServerId: mci as string,
              rand: () => r,
            }),
          ),
        ).toEqual({ placement: 'sq-mci', serverId: mci });
      }
    });

    test('switch server with nothing else on this panel resolves null (re-issue decides)', async () => {
      const { t, mci } = await twoPanels();
      expect(
        await t.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-ws', {
            onlyServerId: mci as string,
            excludePlacement: 'sq-mci',
          }),
        ),
      ).toEqual({ placement: null, serverId: null });
    });

    test('a new key is never issued into it', async () => {
      const { t, mci } = await twoPanels();
      expect(
        await t.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'freedom-ws', { excludePlacement: 'sq-mci' }),
        ),
      ).toEqual({ placement: null, serverId: null });
      expect(
        await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws', { rand: () => 0.99 })),
      ).toEqual({ placement: 'sq-mci', serverId: mci });
    });

    test('a group observed on THIS panel without stats stays eligible', async () => {
      const { t, mci } = await twoPanels();
      await bindPool(t, 'privacy-reality', ['sq-mci-new']);
      await observe(t, mci, 'sq-mci-new');
      expect(
        await t.run((ctx) =>
          resolvePlacementTarget(ctx.db, 'privacy-reality', { onlyServerId: mci as string }),
        ),
      ).toEqual({ placement: 'sq-mci-new', serverId: mci });
    });

    test('two active panels with no stats yet pair through the observation', async () => {
      const t = convexTest(schema, modules);
      const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
      const ams = await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
      await bindPool(t, 'freedom-ws', ['sq-mci', 'sq-ams']);
      await observe(t, mci, 'sq-mci');
      await observe(t, ams, 'sq-ams');
      expect(
        await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws', { location: 'AMS' })),
      ).toEqual({ placement: 'sq-ams', serverId: ams });
    });
  });

  test('bring-up (no stats rows at all): global pick, no backend pin', async () => {
    const t = convexTest(schema, modules);
    await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    await bindPool(t, 'freedom-ws', ['sq-a', 'sq-b']);
    const target = await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws'));
    expect(target).toEqual({ placement: 'sq-a', serverId: null });
  });

  test('MULTI-backend with zero attributable mode groups signals fail-loud (no dead keys)', async () => {
    const t = convexTest(schema, modules);
    await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-a', 'sq-b']);
    // No stats rows: the (mode group, backend) pair can't be resolved, and an unpinned
    // pick could mint a mode group onto the wrong backend — a dead key. The caller
    // (account.resolveIssueTarget) turns this flag into a 503 instead.
    const target = await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws'));
    expect(target).toEqual({ placement: null, serverId: null, unattributedMultiPanel: true });
  });

  test('multi-backend WITH attribution still pairs normally', async () => {
    const t = convexTest(schema, modules);
    const mci = await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    await seedLocatedServer(t, { slug: 'ams', location: 'AMS' });
    await bindPool(t, 'freedom-ws', ['sq-a']);
    await seedNode(t, mci, { placement: 'sq-a', usersOnline: 3 });
    const target = await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws'));
    expect(target).toEqual({ placement: 'sq-a', serverId: mci });
  });

  test('no pool bound anywhere: null placement (caller audits the mode group-less key)', async () => {
    const t = convexTest(schema, modules);
    await seedLocatedServer(t, { slug: 'mci', location: 'MCI' });
    expect(await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws'))).toEqual({
      placement: null,
      serverId: null,
    });
  });
});

describe('admin enablement gates placement', () => {
  async function setEnabled(
    t: ReturnType<typeof convexTest>,
    slug: string,
    value: boolean,
  ): Promise<void> {
    await t.mutation(internal.connectionModes.updateMode, { slug, enabled: value });
  }

  test('the fallback ladder never lands a key on a DISABLED mode', async () => {
    const t = convexTest(schema, modules);
    // Only freedom-reality has a pool, and it ships disabled. An unbound member
    // must NOT be silently homed onto its nodes just because it is the only pool.
    await bindPool(t, 'freedom-reality', ['sq-reality']);
    expect(await t.run((ctx) => resolvePlacementPool(ctx.db, 'privacy-reality'))).toEqual([]);

    // Enable it and the same call now resolves through the ladder.
    await setEnabled(t, 'freedom-reality', true);
    expect(await t.run((ctx) => resolvePlacementPool(ctx.db, 'privacy-reality'))).toEqual([
      'sq-reality',
    ]);
  });

  test('a mode with its OWN pool still resolves even when another is disabled', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'privacy-reality', ['sq-priv']);
    await bindPool(t, 'freedom-reality', ['sq-reality']); // disabled by default
    expect(await t.run((ctx) => resolvePlacementPool(ctx.db, 'privacy-reality'))).toEqual([
      'sq-priv',
    ]);
  });

  test('effectivePlacementGate: blocks when the member’s mode is disabled but another is usable', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'freedom-ws', ['sq-ws']);
    await bindPool(t, 'freedom-reality', ['sq-reality']);
    // freedom-reality is bound but DISABLED, and freedom-ws is usable → refuse
    // rather than silently re-home the member into the CDN pool.
    expect(
      await t.query(internal.connectionModes.effectiveGate, {
        backend: 'remnawave',
        modeId: 'freedom-reality',
      }),
    ).toEqual({ blocked: true });

    // Once enabled, the same member proceeds.
    await setEnabled(t, 'freedom-reality', true);
    expect(
      await t.query(internal.connectionModes.effectiveGate, {
        backend: 'remnawave',
        modeId: 'freedom-reality',
      }),
    ).toEqual({ blocked: false });
  });

  test('effectivePlacementGate: nothing usable anywhere → not blocked (bring-up)', async () => {
    const t = convexTest(schema, modules);
    expect(
      await t.query(internal.connectionModes.effectiveGate, {
        backend: 'remnawave',
        modeId: 'freedom-ws',
      }),
    ).toEqual({ blocked: false });
  });
});
