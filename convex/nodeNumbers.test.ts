/// <reference types="vite/client" />
/**
 * Node numbers end to end (docs/servers.md "Node numbers"): the keys-per-node
 * counter moves with every write that moves a key and the daily recount
 * rebuilds it exactly; the healthcheck's inventory keeps traffic today and the
 * online peak; app checks and probe runs land in the 24-hour bars where they
 * are recorded; the tree and `nodeNumbers.forServer` carry it all; the sweep
 * forgets a series nothing wrote to for a day.
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { ServerTree } from '../src/shared/contracts/servers';
import { ProbeHistoryResponse } from '../src/shared/contracts/edges';
import { realityListener, registerRelay } from './lib/edges/testing/fixtures';
import { NODE_KEY_COUNTER } from './lib/nodeKeyCounts';
import { readCounter, patchCounterCounts } from './lib/statusCounters';
import { CHECK_HISTORY_KEEP_MS } from './checkHistory';

const modules = import.meta.glob('./**/*.*s');
type T = ReturnType<typeof convexTest>;

const NODE = 'node-one';
const G1 = '11111111-2222-3333-4444-000000000001';
const G2 = '11111111-2222-3333-4444-000000000002';

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function world() {
  const t = convexTest(schema, modules);
  const serverId = await t.run(async (ctx) => {
    await ctx.db.insert('tiers', {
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
    const id = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'panel-a',
      slug: 'panel-a',
      config: { type: 'remnawave', baseUrl: 'https://panel.example', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: Date.now(),
    });
    await ctx.db.insert('panelNodes', {
      backendServerId: id,
      nodeUuid: 'uuid-1',
      name: NODE,
      online: true,
      isDisabled: false,
      usersOnline: 4,
      activeInboundUuids: [],
      tags: [],
      observedAt: Date.now(),
    });
    return id;
  });
  return { t, serverId };
}

let seq = 0;
async function key(t: T, serverId: Id<'backendServers'>, fields: Record<string, unknown> = {}) {
  const n = ++seq;
  return t.run(async (ctx) => {
    const tier = (await ctx.db.query('tiers').first())!;
    const userId = await ctx.db.insert('users', {
      tierId: tier._id,
      status: 'active',
      updatedAt: Date.now(),
    });
    return ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendUserId: `uuid-${n}`,
      backendShortId: `short-${n}`,
      backendServerId: serverId,
      backendPlacement: G1,
      subscriptionUrl: `https://panel.example/sub/short-${n}`,
      subscriptionMirrors: [],
      subToken: `tok_${n}`,
      state: 'active',
      updatedAt: Date.now(),
      ...fields,
    });
  });
}

const counts = async (t: T) =>
  t.run(async (ctx) => (await readCounter(ctx.db, NODE_KEY_COUNTER)).counts);

describe('keys per node', () => {
  test('every write that moves a key moves the count, and the recount agrees', async () => {
    const { t, serverId } = await world();
    const a = await key(t, serverId, { pinnedNode: NODE });
    await key(t, serverId); // never fetched: on no node
    await t.action(internal.nodeKeyCounts.reconcile, {});
    const b1 = `${serverId}|${G1}|${NODE}`;
    expect(await counts(t)).toEqual({ [b1]: 1 });

    // A second key's app fetches and is pinned here.
    const b = await key(t, serverId);
    await t.mutation(internal.subscriptions.recordPinnedNode, { subscriptionId: b, node: NODE });
    expect((await counts(t))[b1]).toBe(2);

    // The first key moves to another mode group in place: it leaves G1 for G2.
    await t.mutation(internal.subscriptions.setPlacementAndClearCache, {
      subscriptionId: a,
      placement: G2,
    });
    const b2 = `${serverId}|${G2}|${NODE}`;
    expect(await counts(t)).toMatchObject({ [b1]: 1, [b2]: 1 });

    // Switch server: the pin is dropped, the key is on no node until it fetches.
    await t.mutation(internal.subscriptions.rotateNodePin, { subscriptionId: a });
    expect((await counts(t))[b2]).toBe(0);

    // Replaced (grace) and deleted: neither counts.
    await t.mutation(internal.subscriptions.tombstoneWithGrace, {
      backendUserId: (await t.run((ctx) => ctx.db.get(b)))!.backendUserId,
      graceMs: 60_000,
    });
    expect((await counts(t))[b1]).toBe(0);

    // The recount lands on the same numbers (a dropped key is not kept at 0).
    await t.action(internal.nodeKeyCounts.reconcile, {});
    expect(await counts(t)).toEqual({});
  });

  test('a missed bump heals at the recount', async () => {
    const { t, serverId } = await world();
    await key(t, serverId, { pinnedNode: NODE });
    await t.action(internal.nodeKeyCounts.reconcile, {});
    const bucket = `${serverId}|${G1}|${NODE}`;
    await t.run((ctx) => patchCounterCounts(ctx, NODE_KEY_COUNTER, { [bucket]: 40 }));
    expect((await counts(t))[bucket]).toBe(40);
    await t.action(internal.nodeKeyCounts.reconcile, {});
    expect((await counts(t))[bucket]).toBe(1);
  });

  test('before the first recount the number is unknown on the view', async () => {
    const { t, serverId } = await world();
    await key(t, serverId, { pinnedNode: NODE });
    const [row] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    expect(row!.numbers.keys).toBeNull();
    await t.action(internal.nodeKeyCounts.reconcile, {});
    const [after] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    expect(after!.numbers.keys).toMatchObject({ total: 1, byGroup: [{ groupUuid: G1, keys: 1 }] });
  });
});

describe('inventory numbers', () => {
  test('traffic today, people online and their peak, CPU', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(Date.UTC(2026, 11, 7, 9, 0));
    const { t, serverId } = await world();
    const today = '2026-12-07';
    const mark = (usersOnline: number, traffic?: number) =>
      t.mutation(internal.backendNodes.markNodeInventory, {
        backendServerId: serverId,
        nodes: [
          {
            nodeUuid: 'uuid-1',
            name: NODE,
            usersOnline,
            online: true,
            cpuLoad5: 1,
            cpuCores: 4,
            ...(traffic !== undefined ? { trafficToday: { bytes: traffic, day: today } } : {}),
          },
        ],
      });
    await mark(120, 1_000);
    vi.setSystemTime(Date.UTC(2026, 11, 7, 11, 0));
    await mark(30); // a cycle without a traffic report keeps the last one
    const [row] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    expect(row!.numbers.online).toMatchObject({
      now: 30,
      peak24h: 120,
      peakAt: new Date(Date.UTC(2026, 11, 7, 9, 0)).toISOString(),
    });
    expect(row!.numbers.trafficToday).toMatchObject({ bytes: 1_000, day: today });
    expect(row!.numbers.cpu).toEqual({ load5: 1, cores: 4, percent: 25 });

    // Next day: yesterday's traffic is not today's.
    vi.setSystemTime(Date.UTC(2026, 11, 8, 0, 5));
    const [later] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    expect(later!.numbers.trafficToday).toBeNull();
  });

  test('a node the backend never listed: every figure unknown', async () => {
    const { t, serverId } = await world();
    const [row] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    expect(row!.numbers).toMatchObject({ online: null, trafficToday: null, cpu: null });
    expect(row!.checks.bars).toBeNull();
  });
});

describe('check bars', () => {
  async function fronted() {
    const w = await world();
    const { relayId, listenerId } = await registerRelay(w.t, {
      listeners: [
        realityListener({
          listenerKey: 'u',
          tlsNames: ['a.example'],
          providerScope: { provider: 'upcloud' },
          panelBinding: {
            inboundTag: 'VLESS_RELAY_U',
            configProfileUuid: '11111111-1111-4111-8111-111111111111',
            configProfileInboundUuid: '22222222-2222-4222-8222-222222222222',
          },
        }),
      ],
    });
    const { edgeId } = await w.t.mutation(internal.relays.adoptEdge, {
      relayId,
      listenerId,
      ipv4: '198.51.100.9',
      publish: true,
      verified: true,
    });
    return { ...w, relayId, edgeId: edgeId as Id<'edges'> };
  }

  const probe = async (
    t: T,
    a: { kind: 'edge' | 'relay'; ref: string; target: string; ipVersion?: 4 | 6 },
    country: string,
    ok: boolean[],
  ) => {
    const runId = await t.run((ctx) =>
      ctx.db.insert('probeRuns', {
        targetKind: a.kind,
        targetRef: a.ref,
        source: 'globalping',
        target: a.target,
        ipVersion: a.ipVersion ?? 4,
        status: 'running',
        trigger: 'cron',
        requestedAt: Date.now(),
        results: [],
      }),
    );
    await t.mutation(internal.probes.finishRun, {
      runId,
      results: ok.map((o, i) => ({
        country,
        asn: `AS${100 + i}`,
        network: `net-${i}`,
        vantageClass: 'eyeball' as const,
        ok: o,
      })),
    });
  };

  test('probe runs and app checks land in the node, transport and address bars', async () => {
    const { t, serverId, relayId, edgeId } = await fronted();
    await probe(t, { kind: 'edge', ref: edgeId, target: '198.51.100.9:443' }, 'IR', [false, false]);
    await probe(t, { kind: 'relay', ref: relayId, target: '203.0.113.10:443' }, 'RU', [true, true]);
    // An IPv6 path is a side reading: not in the bars.
    await probe(t, { kind: 'edge', ref: edgeId, target: '[2001:db8::9]:443', ipVersion: 6 }, 'RU', [
      false,
    ]);
    await t.mutation(internal.edgeClientCheck.record, {
      edgeId,
      result: {
        at: Date.now(),
        verdict: 'passed',
        ok: true,
        engines: [],
        control: false,
        by: 'system',
        listenerRevision: 1,
        configHash: 'h',
      },
    });

    const [row] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    const checks = row!.checks;
    expect(checks.transports).toHaveLength(1);
    const tr = checks.transports[0]!;
    expect(tr.tag).toBe('VLESS_RELAY_U');
    expect(tr.app!.at(-1)).toBe('ok');
    expect(tr.countries.map((c) => [c.country, c.bars.at(-1)])).toEqual([
      ['IR', 'bad'],
      ['RU', 'ok'],
    ]);
    const edge = checks.addresses.find((x) => x.targetKind === 'edge')!;
    expect(edge.countries.map((c) => c.country)).toEqual(['IR']);
    const origin = checks.addresses.find((x) => x.targetKind === 'relay')!;
    expect(origin.port).toBe(443);
    // The node as a whole: app ok + IR bad + RU ok in one half hour -> warn.
    expect(checks.bars!.at(-1)).toBe('warn');

    // The tree the pages call carries the same, and parses under the contract.
    const tree = ServerTree.parse(await t.query(internal.serverAdmin.tree, { slug: 'panel-a' }));
    expect(tree.nodes[0]!.checks).toEqual(checks);
    expect(tree.nodes[0]!.numbers).toEqual(row!.numbers);
  });

  test('an IPv6-only address: its IPv6 checks are its path and land in the bars', async () => {
    const { t, serverId, edgeId } = await fronted();
    await t.run(async (ctx) => {
      const edge = await ctx.db.get(edgeId);
      await ctx.db.patch(edgeId, {
        addresses: { ...edge!.addresses, v4: undefined, v6: '2001:db8::9' },
      });
    });
    await probe(t, { kind: 'edge', ref: edgeId, target: '[2001:db8::9]:443', ipVersion: 6 }, 'IR', [
      false,
      false,
    ]);
    const [row] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    const edge = row!.checks.addresses.find((x) => x.targetKind === 'edge')!;
    expect(edge.countries.map((c) => [c.country, c.bars.at(-1)])).toEqual([['IR', 'bad']]);
  });

  test('the by-country read (GET probes/history) sums every address per country and parses', async () => {
    const { t, relayId, edgeId } = await fronted();
    await probe(t, { kind: 'edge', ref: edgeId, target: '198.51.100.9:443' }, 'IR', [false, false]);
    await probe(t, { kind: 'relay', ref: relayId, target: '203.0.113.10:443' }, 'IR', [true, true]);
    await probe(t, { kind: 'edge', ref: edgeId, target: '198.51.100.9:443' }, 'RU', [true]);
    const h = ProbeHistoryResponse.parse(await t.query(internal.checkHistory.byCountry, {}));
    // IR: one address blocked, one reached, in the same half hour -> half bad -> bad.
    expect(h.countries.map((c) => [c.country, c.bars.at(-1)])).toEqual([
      ['IR', 'bad'],
      ['RU', 'ok'],
    ]);
    const edge = h.targets.find((x) => x.targetKind === 'edge')!;
    expect(edge.targetRef).toBe(edgeId);
    expect(edge.countries.map((c) => [c.country, c.bars.at(-1)])).toEqual([
      ['IR', 'bad'],
      ['RU', 'ok'],
    ]);
    expect(h.truncated).toBe(false);
  });

  test('a node whose backend name has capitals still finds its bars (origins keep it lowercased)', async () => {
    const { t, serverId, edgeId } = await fronted();
    await t.run((ctx) =>
      ctx.db
        .query('panelNodes')
        .first()
        .then((n) => ctx.db.patch(n!._id, { name: 'Node-One' })),
    );
    await probe(t, { kind: 'edge', ref: edgeId, target: '198.51.100.9:443' }, 'IR', [true]);
    const [row] = await t.query(internal.nodeNumbers.forServer, { backendServerId: serverId });
    expect(row!.name).toBe('Node-One');
    expect(row!.checks.bars!.at(-1)).toBe('ok');
  });

  test('a series nothing wrote to for a day is swept; a fresh one stays', async () => {
    vi.useFakeTimers();
    const { t, relayId, edgeId } = await fronted();
    await probe(t, { kind: 'edge', ref: edgeId, target: '198.51.100.9:443' }, 'IR', [true]);
    vi.setSystemTime(Date.now() + CHECK_HISTORY_KEEP_MS + 60_000);
    await probe(t, { kind: 'relay', ref: relayId, target: '203.0.113.10:443' }, 'IR', [true]);
    const res = await t.mutation(internal.checkHistory.sweep, {});
    expect(res.removed).toBe(1);
    const left = await t.run((ctx) => ctx.db.query('checkHistory').collect());
    expect(left.map((r) => r.targetKind)).toEqual(['relay']);
  });
});
