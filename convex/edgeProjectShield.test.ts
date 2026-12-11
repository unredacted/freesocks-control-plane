// @vitest-environment node
/// <reference types="vite/client" />
/**
 * A Project Shield front through the real machinery: the rotation machine
 * names it from the account's hostname pool, writes its address records
 * through the location's DNS account, waits for the site to serve the name,
 * qualifies and publishes it, and the reconcile cron destroys it. Shield has
 * no API to build anything with, so the only fakes are the DNS zone, the
 * serving probe and the front check.
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { jsonRes, mockFetch, type Captured } from './lib/edges/testing/mockFetch';
import { __setFrontChecker } from './frontQualifyOps';
import {
  __setProjectShieldDnsClientFactory,
  __setProjectShieldServingProbe,
} from './lib/edges/providers/projectShield';
import { fakeDnsZone, type FakeDnsZone } from './lib/edges/testing/fakeCloudFront';
import { hostnamePoolProblemOf, placeProblemOf } from './lib/edges/l7Place';
import { setPicksOf, setStateOf } from './lib/edges/setState';
import { countGapsOf } from './edgePickWants';
import {
  FIXTURE_CONFIG_PROFILE,
  insertPanelServer,
  registerRelay,
  wsListener,
} from './lib/edges/testing/fixtures';

const modules = import.meta.glob('./**/*.*s');

const ORIGIN = 'node-one.origin.example';
const HOST_UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const INBOUND = '22222222-2222-4222-8222-222222222222';
const QUALIFY_UUID = '99999999-9999-4999-8999-999999999999';
const ZONE = 'fronts.example.org';
const DNS_ZONE_ID = 'a'.repeat(32);
const V4 = '203.0.113.10';
const V6 = '2001:db8::10';
const POOL = [`one.${ZONE}`, `two.${ZONE}`];

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  __setProjectShieldDnsClientFactory(null);
  __setProjectShieldServingProbe(null);
  __setFrontChecker(null);
});

/** A backend panel holding the node's one Host. */
function fakePanel() {
  const hosts = [
    {
      uuid: HOST_UUID,
      remark: 'node-one-relay-w',
      address: '198.51.100.1',
      port: 443,
      sni: 'a.example',
      host: '',
      inbound: { configProfileUuid: FIXTURE_CONFIG_PROFILE, configProfileInboundUuid: INBOUND },
    },
  ];
  mockFetch((c: Captured): Response => {
    if (c.path === '/api/hosts' && c.method === 'GET') return jsonRes({ response: hosts });
    if (c.path === '/api/hosts' && c.method === 'PATCH') {
      const b = c.body as { uuid: string };
      const h = hosts.find((x) => x.uuid === b.uuid);
      if (h) Object.assign(h, b);
      return jsonRes({ response: h ?? null });
    }
    return jsonRes({ message: 'not found' }, 404);
  });
  return hosts;
}

function world(): { zone: FakeDnsZone; probed: string[] } {
  const zone = fakeDnsZone({
    apiToken: 'SECRET_CF_TOKEN_0123',
    zoneId: DNS_ZONE_ID,
    zoneName: ZONE,
    accountId: 'dns',
  });
  __setProjectShieldDnsClientFactory((cfg) => {
    expect(cfg.zoneId).toBe(DNS_ZONE_ID);
    return zone;
  });
  const probed: string[] = [];
  // The site serves a name once its A record points at it.
  __setProjectShieldServingProbe(async ({ address, hostname }) => {
    probed.push(hostname);
    return zone.rows.some((r) => r.name === hostname && r.content === address)
      ? 'ready'
      : 'pending';
  });
  __setFrontChecker(async (args) => {
    expect(args.proto).toEqual({ protocol: 'vless', streamTransport: 'ws', security: 'tls' });
    return { ok: true, steps: [], checkedAt: Date.now() };
  });
  return { zone, probed };
}

async function seed(hostnames: unknown = POOL.join(', ')) {
  const t = convexTest(schema, modules);
  await insertPanelServer(t);
  await t.run(async (ctx) => {
    for (const [key, value] of [
      ['edge.enabled', 'true'],
      ['edge.l7.autoSelect', 'false'],
    ] as const)
      await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
  });
  const dns = await t.mutation(internal.edgeProviderAccounts.create, {
    provider: 'cloudflare',
    name: 'acct-dns',
    settings: { zoneId: DNS_ZONE_ID, zoneName: ZONE },
    credentials: { apiToken: 'SECRET_CF_TOKEN_0123' },
  });
  const { id: accountId } = await t.mutation(internal.edgeProviderAccounts.create, {
    provider: 'projectShield',
    name: 'acct-shield',
    settings: {
      siteId: '1234567890123456',
      hostnames,
      dnsAccountId: dns.id as string,
      zoneId: DNS_ZONE_ID,
      zoneName: ZONE,
      ipv4: V4,
      ipv6: V6,
    } as never,
    credentials: { apiKey: 'SECRET_SHIELD_KEY' } as never,
  });
  await t.mutation(internal.edgeProviderAccounts.setQualified, { id: accountId, qualified: true });
  const { relayId, listenerId } = await registerRelay(t, {
    originAddress: ORIGIN,
    listeners: [
      wsListener({
        listenerKey: 'w',
        tlsNames: ['a.example'],
        originTransport: {
          scheme: 'https',
          certPublic: true,
          certNames: [ORIGIN],
          acceptsHostHeader: 'any',
        },
        transportParams: { path: '/ws' },
        panelBinding: {
          inboundTag: 'VLESS_RELAY_W',
          configProfileUuid: FIXTURE_CONFIG_PROFILE,
          configProfileInboundUuid: INBOUND,
        },
      }),
    ],
  });
  await t.run((ctx) => ctx.db.patch(relayId, { qualificationUserId: QUALIFY_UUID }));
  return { t, accountId, dnsAccountId: dns.id as string, relayId, listenerId };
}

async function drain(t: ReturnType<typeof convexTest>, rotationId: Id<'edgeRotations'>) {
  for (let i = 0; i < 400; i++) {
    await vi.runAllTimersAsync();
    await t.finishInProgressScheduledFunctions();
    const r = await t.query(internal.edgeRotations.get, { id: rotationId });
    if (r && ['done', 'failed', 'rolled_back', 'quarantined', 'cancelled'].includes(r.phase)) {
      await vi.runAllTimersAsync();
      await t.finishInProgressScheduledFunctions();
      return;
    }
  }
  throw new Error('drain: the rotation did not settle');
}

async function provision(
  t: ReturnType<typeof convexTest>,
  relayId: Id<'relays'>,
  listenerId: Id<'relayListeners'>,
  publishOnDone = true,
) {
  const { rotationId } = await t.mutation(internal.edgeRotations.start, {
    relayId,
    kind: 'provision',
    trigger: 'manual',
    listenerId,
    publishOnDone,
  });
  await drain(t, rotationId);
  return (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
}

async function destroy(t: ReturnType<typeof convexTest>, edgeId: Id<'edges'>) {
  await t.run((ctx) => ctx.db.patch(edgeId, { publication: 'unpublished' }));
  await t.mutation(internal.edgeReconcileMutations.retryDestroy, { edgeId });
  for (let passes = 0; passes < 20; passes++) {
    await t.action(internal.edgeReconcile.run, {});
    const now = (await t.query(internal.edges.get, { id: edgeId }))!;
    if (now.status === 'destroyed') break;
  }
  return (await t.query(internal.edges.get, { id: edgeId }))!;
}

const accountRow = (t: ReturnType<typeof convexTest>, id: Id<'edgeProviderAccounts'>) =>
  t.run((ctx) => ctx.db.get(id));

describe('edgeRotations + edgeReconcile: a Project Shield front', () => {
  test('takes the next pool name, points it at the site, publishes, and leaves no record behind', async () => {
    vi.useFakeTimers();
    const { zone, probed } = world();
    const hosts = fakePanel();
    const { t, accountId, dnsAccountId, relayId, listenerId } = await seed();

    const r = await provision(t, relayId, listenerId);
    expect(r.phase).toBe('done');
    expect(r.outcome).toBe('published');
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(edge).toMatchObject({
      layer: 'l7',
      provider: 'projectShield',
      publication: 'published',
    });
    expect(edge.readiness).toMatchObject({ dns: 'ready', certificate: 'ready', front: 'ready' });
    // The first listed name, not one FCP made up.
    expect(edge.addresses.hostname).toBe(POOL[0]);
    expect(hosts[0]).toMatchObject({ address: POOL[0], sni: POOL[0], host: POOL[0] });
    expect(JSON.parse(edge.provisionIntent!)).toMatchObject({
      hostname: POOL[0],
      zoneId: DNS_ZONE_ID,
      zoneName: ZONE,
      dnsAccountId,
    });
    // The site's addresses are frozen on the edge with its placement.
    expect(edge.placement).toMatchObject({ type: 'projectShield', ipv4: V4, ipv6: V6 });
    expect(zone.rows).toEqual([
      expect.objectContaining({ type: 'A', name: POOL[0], content: V4, proxied: false }),
      expect.objectContaining({ type: 'AAAA', name: POOL[0], content: V6, proxied: false }),
    ]);
    expect(probed).toContain(POOL[0]);
    expect((await accountRow(t, accountId))!.hostnamesTaken).toEqual([POOL[0]]);

    const gone = await destroy(t, edge._id);
    expect(gone.status).toBe('destroyed');
    expect(zone.rows).toEqual([]);
    // A name is handed out once: the destroyed front's name stays taken.
    expect((await accountRow(t, accountId))!.hostnamesTaken).toEqual([POOL[0]]);
  });

  test('each front takes another name; with none left the run stops before anything is written', async () => {
    vi.useFakeTimers();
    const { zone } = world();
    fakePanel();
    const { t, accountId, relayId, listenerId } = await seed();

    const first = await provision(t, relayId, listenerId, false);
    const second = await provision(t, relayId, listenerId, false);
    const names = [];
    for (const r of [first, second]) {
      expect(r.phase).toBe('done');
      names.push((await t.query(internal.edges.get, { id: r.toEdgeId! }))!.addresses.hostname);
    }
    expect(names).toEqual(POOL);
    expect((await accountRow(t, accountId))!.hostnamesTaken).toEqual(POOL);
    const recordsBefore = zone.rows.length;

    const third = await provision(t, relayId, listenerId, false);
    expect(third.phase).toBe('failed');
    expect(third.outcome).toBe('hostname_pool_empty');
    expect(third.toEdgeId).toBeUndefined();
    expect(zone.rows).toHaveLength(recordsBefore);
  });

  test('the account page sees the pool; a pool edit keeps the trust; a name is offered again only once free', async () => {
    vi.useFakeTimers();
    world();
    fakePanel();
    const { t, accountId, relayId, listenerId } = await seed();
    const view = async () =>
      (await t.query(internal.edgeProviderAccounts.getForAdmin, { id: accountId }))!;
    expect((await view()).hostnamePool).toEqual([
      { hostname: POOL[0], state: 'free' },
      { hostname: POOL[1], state: 'free' },
    ]);
    // The list is stored as a list, whatever the form sent.
    expect((await view()).settings).toMatchObject({ siteId: '1234567890123456', hostnames: POOL });

    const r = await provision(t, relayId, listenerId, false);
    const edgeId = r.toEdgeId!;
    expect((await view()).hostnamePool![0]).toEqual({ hostname: POOL[0], state: 'taken' });

    // Adding a name is not a change of what was proven: the location stays trusted.
    const third = `three.${ZONE}`;
    await t.mutation(internal.edgeProviderAccounts.update, {
      id: accountId,
      settings: { siteId: '1234567890123456', hostnames: [...POOL, third] },
    });
    const after = await view();
    expect(after.qualified).toBe(true);
    expect(after.lastTestError).toBeNull();
    expect(after.hostnamePool!.map((p) => p.state)).toEqual(['taken', 'free', 'free']);

    // A name a live front has cannot be offered again, nor forgotten by unlisting it.
    await expect(
      t.mutation(internal.edgeProviderAccounts.update, {
        id: accountId,
        releaseHostnames: [POOL[0]!],
      }),
    ).rejects.toThrow(/hostname_in_use|still has/);
    await t.mutation(internal.edgeProviderAccounts.update, {
      id: accountId,
      settings: { siteId: '1234567890123456', hostnames: [POOL[1]!, third] },
    });
    expect((await accountRow(t, accountId))!.hostnamesTaken).toEqual([POOL[0]]);

    // Once the front is gone, listing the name again and releasing it offers it again.
    expect((await destroy(t, edgeId)).status).toBe('destroyed');
    await t.mutation(internal.edgeProviderAccounts.update, {
      id: accountId,
      settings: { siteId: '1234567890123456', hostnames: [...POOL, third] },
      releaseHostnames: [POOL[0]!],
    });
    expect((await accountRow(t, accountId))!.hostnamesTaken).toBeUndefined();
    expect((await view()).hostnamePool!.map((p) => p.state)).toEqual(['free', 'free', 'free']);
  });

  test('the last listed name still builds and publishes its front, and stays in use', async () => {
    vi.useFakeTimers();
    const { zone } = world();
    fakePanel();
    const { t, accountId, relayId, listenerId } = await seed(POOL[0]);
    const r = await provision(t, relayId, listenerId);
    expect(r.phase).toBe('done');
    expect(r.outcome).toBe('published');
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(edge).toMatchObject({ publication: 'published', status: 'active' });
    expect(edge.addresses.hostname).toBe(POOL[0]);
    // Nothing is left to name another front with: the reconcile cron leaves
    // the one in use alone.
    expect(
      (await t.query(internal.edgeProviderAccounts.getForAdmin, { id: accountId }))!.hostnamePool,
    ).toEqual([{ hostname: POOL[0], state: 'taken' }]);
    for (let i = 0; i < 3; i++) await t.action(internal.edgeReconcile.run, {});
    await vi.runAllTimersAsync();
    await t.finishInProgressScheduledFunctions();
    const later = (await t.query(internal.edges.get, { id: edge._id }))!;
    expect(later).toMatchObject({ publication: 'published', status: 'active' });
    expect(zone.rows).toHaveLength(2);
  });

  test('a used-up list holds back only new fronts: the location keeps its place in the node’s coverage', async () => {
    vi.useFakeTimers();
    world();
    fakePanel();
    const { t, accountId, relayId, listenerId } = await seed(POOL[0]);
    const r = await provision(t, relayId, listenerId);
    expect(r.outcome).toBe('published');
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    const seen = await t.run(async (ctx) => {
      // The node asks for two addresses at the Shield location.
      await ctx.db.patch(relayId, {
        providerSet: [{ locationId: edge.locationId!, addedAt: Date.now(), want: 2 }],
      });
      // Its credential test passed (a pick of an untested account carries nothing).
      await ctx.db.patch(accountId, { lastTestOkAt: Date.now() });
      const relay = (await ctx.db.get(relayId))!;
      const account = (await ctx.db.get(accountId))!;
      const location = (await ctx.db.get(edge.locationId!))!;
      const state = await setStateOf(ctx.db, relay, Date.now());
      return {
        placeProblem: await placeProblemOf(ctx.db, account, location),
        poolProblem: await hostnamePoolProblemOf(ctx.db, account, location),
        usable: (await setPicksOf(ctx.db, relay))!.map((p) => p.usable),
        gaps: (await countGapsOf(ctx.db, relay, Date.now(), state)).map((g) => ({
          want: g.want,
          inUse: g.inUse,
          cause: g.cause,
        })),
      };
    });
    // The place is fine and still carries the transport: what the node asks
    // for is unchanged, so nothing reads the front in use as surplus.
    expect(seen.placeProblem).toBeNull();
    expect(seen.usable).toEqual([true]);
    // Only another front is held back, and upkeep is told why instead of buying.
    expect(seen.poolProblem).toBe('hostname_pool_empty');
    expect(seen.gaps).toEqual([{ want: 2, inUse: 1, cause: 'hostname_pool_empty' }]);
  });

  test('an account with no name listed plans nothing', async () => {
    vi.useFakeTimers();
    const { zone } = world();
    fakePanel();
    const { t, relayId, listenerId } = await seed('');
    const r = await provision(t, relayId, listenerId, false);
    expect(r.phase).toBe('failed');
    expect(r.outcome).toBe('hostname_pool_empty');
    expect(zone.rows).toEqual([]);
  });
});
