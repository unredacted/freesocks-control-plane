// @vitest-environment node
/// <reference types="vite/client" />
/**
 * The rotation machine over an L7 (CDN) edge: provision → verify (with the
 * authenticated front qualification) → publish → Host flip, plus the rules that
 * only exist for that layer: the frozen intent, the automatic-selection gate
 * and the qualification binding.
 *
 * The node environment is required because the front qualification's action is
 * a `"use node"` module (it speaks TLS and HTTP/2); the session itself is
 * replaced by a stub, so nothing here opens a socket.
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { __setEdgePlumbingForTests } from './lib/edgeConfig';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { z } from 'zod';
import { jsonRes, mockFetch } from './lib/edges/testing/mockFetch';
import { __setEdgeProviderForTests } from './lib/edges/providers/registry';
import { __setFrontChecker } from './frontQualifyOps';
import { checkPublishable } from './relays';
import type { EdgeProvider, EdgeSpec, Ledger, LedgerResource } from './lib/edges/providers/types';
import {
  FIXTURE_CONFIG_PROFILE,
  insertPanelServer,
  registerRelay,
  setFrontsTraffic,
  wsListener,
  type ListenerSpecFixture,
} from './lib/edges/testing/fixtures';

import { stepLockKey } from './edgeRotations';

const modules = import.meta.glob('./**/*.*s');

const ORIGIN = 'node-one.origin.example';
const HOST_UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const INBOUND = '22222222-2222-4222-8222-222222222222';
const QUALIFY_UUID = '99999999-9999-4999-8999-999999999999';
const ZONE = 'example.org';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  __setEdgeProviderForTests('cloudflare', null);
  __setEdgePlumbingForTests(null);
  __setFrontChecker(null);
});

/**
 * A fake L7 adapter: one DNS record, then a hostname. It records what the
 * machine asked it for, which is what these tests are about; the vendor's own
 * wire format is pinned by its contract tests, not here.
 */
function fakeL7() {
  const seen: Array<{ call: string; hostname?: string; originPort?: number }> = [];
  let minted: string | null = null;
  const provider = {
    id: 'cloudflare',
    templateSchema: z.object({}).passthrough(),
    templateFields: [],
    defaultTemplate: {},
    testCredentials: async () => ({ ok: true }),
    planProvision: (_cfg: unknown, spec: EdgeSpec) => {
      seen.push({ call: 'plan', hostname: spec.hostname });
      return [
        {
          id: 'dns',
          kind: 'create_dns_record',
          resourceName: spec.name,
          discoverability: 'by_name',
        },
      ];
    },
    runStep: async (_cfg: unknown, _step: unknown, spec: EdgeSpec) => {
      seen.push({
        call: 'runStep',
        hostname: spec.hostname,
        originPort: spec.listeners[0]?.members[0]?.port,
      });
      minted = spec.hostname ?? null;
      return {
        status: 'done',
        resources: [{ kind: 'dns_record', resourceId: 'rec-1', ownership: 'created' }],
        addresses: { hostname: spec.hostname },
      };
    },
    discover: async () => ({ status: 'unresolved' }),
    describe: async (_cfg: unknown, ledger: Ledger) => {
      seen.push({ call: 'describe' });
      const present = ledger.resources.some(
        (r: LedgerResource) => r.deleteState !== 'confirmed_gone',
      );
      return {
        state: present && minted ? 'active' : 'pending',
        addresses: minted ? { hostname: minted } : {},
        health: 'unknown',
        readiness: { dns: 'ready', certificate: 'ready' },
      };
    },
    inspect: async () => ({ summary: { addresses: {}, members: [], listeners: [] }, raw: {} }),
    inventory: async () => ({ loadBalancers: [], ips: [], flavors: [] }),
    planDestroy: (_cfg: unknown, ledger: Ledger) =>
      ledger.resources.filter((r: LedgerResource) => r.deleteState !== 'confirmed_gone'),
    runDestroy: async () => ({ status: 'confirmed_gone' }),
  } as unknown as EdgeProvider;
  __setEdgeProviderForTests('cloudflare', provider);
  return { seen };
}

/** A backend that stores the full Host tuple, so the flip is observable. */
function fakePanel() {
  const hosts = [
    {
      uuid: HOST_UUID,
      remark: 'node-one-relay-w',
      address: '198.51.100.1',
      port: 443,
      sni: 'a.example',
      host: '',
      inbound: {
        configProfileUuid: FIXTURE_CONFIG_PROFILE,
        configProfileInboundUuid: INBOUND,
      },
    },
  ];
  mockFetch((c) => {
    if (c.path === '/api/hosts' && c.method === 'GET') return jsonRes({ response: hosts });
    if (c.path === '/api/hosts' && c.method === 'PATCH') {
      const b = c.body as {
        uuid: string;
        address: string;
        port: number;
        sni?: string;
        host?: string;
      };
      const h = hosts.find((x) => x.uuid === b.uuid);
      if (h) {
        h.address = b.address;
        h.port = b.port;
        if (b.sni !== undefined) h.sni = b.sni;
        if (b.host !== undefined) h.host = b.host;
      }
      return jsonRes({ response: h ?? null });
    }
    return jsonRes({ message: 'not found' }, 404);
  });
  return hosts;
}

const originTransport = {
  scheme: 'https' as const,
  certPublic: true,
  certNames: [ORIGIN],
  acceptsHostHeader: 'any' as const,
};

/** The VLESS-over-WebSocket listener `w` behind the HTTPS origin (remark `node-one-origin-w`). */
function listenerW(over: Partial<ListenerSpecFixture> = {}): ListenerSpecFixture {
  return wsListener({
    listenerKey: 'w',
    tlsNames: ['a.example'],
    originTransport,
    transportParams: { path: '/ws' },
    panelBinding: {
      inboundTag: 'VLESS_RELAY_W',
      configProfileUuid: FIXTURE_CONFIG_PROFILE,
      configProfileInboundUuid: INBOUND,
    },
    ...over,
  });
}

/** Register (or re-register) node-one with one listener body, the way the role does. */
async function register(t: ReturnType<typeof convexTest>, listeners: ListenerSpecFixture[]) {
  return registerRelay(t, { originAddress: ORIGIN, listeners });
}

async function seed(opts: { autoSelect?: boolean; zoneSslMode?: string } = {}) {
  const t = convexTest(schema, modules);
  await insertPanelServer(t);
  await t.run(async (ctx) => {
    for (const [key, value] of [
      ['edge.enabled', 'true'],
      ['edge.l7.autoSelect', opts.autoSelect ? 'true' : 'false'],
    ] as const) {
      await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
    }
  });
  const { id: accountId } = await t.mutation(internal.edgeProviderAccounts.create, {
    provider: 'cloudflare',
    name: 'acct-cf',
    settings: { zoneId: 'a'.repeat(32), zoneName: ZONE },
    credentials: { apiToken: 'cf' },
    // The front here is a Cloudflare account, a DNS provider: let it front.
    frontsTraffic: true,
  });
  await t.mutation(internal.edgeProviderAccounts.setQualified, { id: accountId, qualified: true });
  // The zone's encryption mode is what the zone location's check OBSERVED;
  // planning refuses without it (`zone_mode_unknown`), never guesses one.
  await t.run(async (ctx) => {
    const [zone] = await ctx.db
      .query('edgeLocations')
      .withIndex('by_account', (q) => q.eq('accountId', accountId))
      .collect();
    await ctx.db.patch(zone._id, {
      observed: JSON.stringify({ zoneSslMode: opts.zoneSslMode ?? 'full' }),
      observedAt: Date.now(),
    });
  });
  const { relayId, listenerId } = await register(t, [listenerW()]);
  // The credential the qualification session authenticates with.
  await t.run((ctx) => ctx.db.patch(relayId, { qualificationUserId: QUALIFY_UUID }));
  return { t, accountId, relayId, listenerId };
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

/** An adopted, published L7 (or L4) front on the origin's listener. */
async function insertPublishedFront(
  t: ReturnType<typeof convexTest>,
  relayId: Id<'relays'>,
  listenerId: Id<'relayListeners'>,
  over: Record<string, unknown> = {},
) {
  return t.run((ctx) =>
    ctx.db.insert('edges', {
      relayId,
      listenerId,
      managed: false,
      name: 'adopted-x',
      steps: [],
      resources: [],
      listeners: [],
      addresses: { hostname: 'old.example.org' },
      layer: 'l7',
      publication: 'published',
      poolIndex: 0,
      status: 'active',
      statusChangedAt: Date.now(),
      health: 'unknown',
      destroyAttempts: 0,
      updatedAt: Date.now(),
      ...over,
    }),
  );
}

describe('edgeRotations: an L7 edge end to end', () => {
  test('provision → qualify → publish → flip writes the hostname into address, SNI and Host', async () => {
    vi.useFakeTimers();
    const adapter = fakeL7();
    const hosts = fakePanel();
    __setFrontChecker(async (args) => {
      // The session is handed the minted hostname and the listener's protocol
      // triple + transport parameters, never a guess.
      expect(args.proto).toEqual({ protocol: 'vless', streamTransport: 'ws', security: 'tls' });
      expect(args.params.path).toBe('/ws');
      expect(args.credential).toEqual({ kind: 'vless', uuid: QUALIFY_UUID });
      return { ok: true, steps: [], checkedAt: Date.now() };
    });
    const { t, relayId, listenerId } = await seed();
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      publishOnDone: true,
    });
    await drain(t, rotationId);

    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('done');
    expect(r.outcome).toBe('published');
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(edge.layer).toBe('l7');
    expect(edge.listenerId).toBe(listenerId);
    expect(edge.addresses.hostname).toMatch(new RegExp(`^[a-z0-9]+\\.${ZONE}$`));
    expect(edge.addresses.v4).toBeUndefined();
    expect(edge.publication).toBe('published');
    expect(edge.poolIndex).toBe(0);
    // The proof is stored against exactly what was published: the hostname and
    // the listener's protocol / revision / transport parameters.
    expect(edge.frontQualification?.ok).toBe(true);
    expect(edge.frontQualification?.binding).toMatchObject({
      hostname: edge.addresses.hostname,
      listenerId,
      protocol: 'vless',
      streamTransport: 'ws',
      security: 'tls',
    });
    expect(edge.readiness).toMatchObject({ dns: 'ready', certificate: 'ready', front: 'ready' });
    // The flip wrote the WHOLE tuple: behind a CDN the hostname is the address,
    // the SNI and the Host header.
    expect(hosts[0]).toMatchObject({
      address: edge.addresses.hostname,
      port: 443,
      sni: edge.addresses.hostname,
      host: edge.addresses.hostname,
    });
    // The listener records the Host the plan found (adopted: the role made it)
    // and its template edge is the new front.
    const listener = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(listener.host).toMatchObject({
      state: 'present',
      uuid: HOST_UUID,
      ownership: 'adopted',
    });
    expect(listener.templateEdgeId).toBe(edge._id);
    // The adapter was driven with the hostname from the frozen intent.
    expect(adapter.seen.find((s) => s.call === 'runStep')?.hostname).toBe(edge.addresses.hostname);
    // What the node role reads: the hostname is the address, the SNI and the
    // Host header, and the listener's own names are not offered (they are never
    // sent behind a front).
    const view = (await t.query(internal.edgeAdmin.relayBySlugView, { slug: 'node-one' }))!;
    expect(view.relay).toMatchObject({ hostMode: 'fcp', delivery: 'edge-required' });
    expect(view.publishedEndpoints).toHaveLength(1);
    expect(view.publishedEndpoints[0]).toMatchObject({
      listenerKey: 'w',
      poolIndex: 0,
      layer: 'l7',
      port: 443,
      addresses: { hostname: edge.addresses.hostname },
      sni: edge.addresses.hostname,
      hostHeader: edge.addresses.hostname,
    });

    // An expired proof takes the endpoint OUT of the role-usable list: the role
    // keeps waiting instead of configuring a front nobody has passed through.
    await t.run((ctx) =>
      ctx.db.patch(edge._id, {
        frontQualification: { ...edge.frontQualification!, expiresAt: Date.now() - 1 },
      }),
    );
    const stale = (await t.query(internal.edgeAdmin.relayBySlugView, { slug: 'node-one' }))!;
    expect(stale.publishedEndpoints).toEqual([]);
  });

  test('an L7 edge whose front qualification FAILS is never published', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({
      // A CDN error page instead of the transport: not a front, whatever DNS says.
      ok: false,
      code: 'front_error',
      steps: [],
      checkedAt: Date.now(),
    }));
    const { t, relayId, listenerId } = await seed();
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      publishOnDone: true,
    });
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('failed');
    expect(r.outcome).toBe('front_unqualified');
    const origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.publishedEdgeIds).toEqual([]);
  });

  test('the intent is FROZEN: the location may move mid-rotation and the edge does not', async () => {
    vi.useFakeTimers();
    const adapter = fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, accountId, relayId, listenerId } = await seed();
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      publishOnDone: false,
    });
    // One step: enough to plan and freeze the intent.
    await t.action(internal.edgeRotations.step, { rotationId });
    const planned = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    const frozen = JSON.parse(
      (await t.query(internal.edges.get, { id: planned.toEdgeId! }))!.provisionIntent!,
    ) as { hostname: string; zoneId: string; zoneName: string };
    expect(frozen.zoneName).toBe(ZONE);
    // The account's place moves to another zone while the run is in flight
    // (written straight to the row: the API never edits a placement). Nothing
    // about this edge may follow: its records live in the old one.
    await t.run(async (ctx) => {
      const [zone] = await ctx.db
        .query('edgeLocations')
        .withIndex('by_account', (q) => q.eq('accountId', accountId))
        .collect();
      await ctx.db.patch(zone._id, {
        placement: { type: 'cloudflare', zoneId: 'b'.repeat(32), zoneName: 'moved.example' },
        updatedAt: Date.now(),
      });
    });
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('done');
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(edge.addresses.hostname).toBe(frozen.hostname);
    expect(JSON.parse(edge.provisionIntent!).zoneName).toBe(ZONE);
    // Every provider call after the edit still used the frozen hostname.
    expect(
      adapter.seen
        .filter((s) => s.hostname !== undefined)
        .every((s) => s.hostname === frozen.hostname),
    ).toBe(true);
  });

  test('a stale binding is not a qualification: a listener re-registration expires the proof', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId } = await seed();
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      publishOnDone: false,
    });
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    const edgeId = r.toEdgeId!;
    const before = (await t.run((ctx) => ctx.db.get(listenerId)))!.revision;
    expect((await t.query(internal.edges.get, { id: edgeId }))!.frontQualification?.ok).toBe(true);
    // The node role redeploys the transport on a different path: what the proof
    // exercised is no longer what a member would speak. (Not a rebind: the
    // standby may stay bound; the listener's revision moves.)
    const reg = await register(t, [listenerW({ transportParams: { path: '/other' } })]);
    expect(reg.changed).toBe(true);
    expect((await t.run((ctx) => ctx.db.get(listenerId)))!.revision).toBeGreaterThan(before);
    // No Host flip is owed on an operator-managed origin, so the direct publish
    // reaches the publishability check, which refuses the stale proof.
    await t.mutation(internal.relays.update, { id: relayId, hostMode: 'operator' });
    await expect(t.mutation(internal.relays.publishEdge, { relayId, edgeId })).rejects.toThrow(
      /front_qualification_stale/,
    );
  });
});

describe('edgeRotations: every zone the account reaches is a place; automatic work stays in the picked one', () => {
  afterEach(() => {
    __setEdgeProviderForTests('cloudflare', null);
    __setFrontChecker(null);
    vi.useRealTimers();
  });

  test("an automatic provision mints its name in the zone the node's set picked, never in another trusted zone", async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, accountId, relayId, listenerId } = await seed();
    const [first] = await t.query(internal.edgeLocations.listForAccount, { accountId });
    // A second zone the same token reaches, checked and trusted too.
    const second = await t.mutation(internal.edgeLocations.create, {
      accountId,
      placement: { zoneId: 'b'.repeat(32), zoneName: 'example.net' },
      observed: { zoneSslMode: 'full', websockets: 'on' },
    });
    await t.mutation(internal.edgeLocations.setQualified, {
      id: second.id as Id<'edgeLocations'>,
      qualified: true,
    });
    const provisionIn = async (locationId: string) => {
      await t.run((ctx) =>
        ctx.db.patch(relayId, {
          providerSet: [{ locationId: locationId as Id<'edgeLocations'>, addedAt: Date.now() }],
        }),
      );
      const { rotationId } = await t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'provision',
        trigger: 'reconcile',
        listenerId,
        publishOnDone: false,
      });
      await drain(t, rotationId);
      const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
      expect(r.phase).toBe('done');
      const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
      return {
        locationId: edge.locationId as string,
        zoneName: JSON.parse(edge.provisionIntent!).zoneName as string,
        hostname: edge.addresses.hostname!,
      };
    };
    expect(await provisionIn(first.id)).toMatchObject({
      locationId: first.id,
      zoneName: ZONE,
    });
    const other = await provisionIn(second.id);
    expect(other).toMatchObject({ locationId: second.id, zoneName: 'example.net' });
    expect(other.hostname.endsWith('.example.net')).toBe(true);
  });

  test('automatic selection passes over a zone whose encryption mode was never read', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, accountId, relayId, listenerId } = await seed();
    await t.mutation(internal.edgeProviderAccounts.recordTest, { id: accountId, ok: true });
    const [first] = await t.query(internal.edgeLocations.listForAccount, { accountId });
    // A second zone, trusted, whose check could not read the mode.
    const unread = await t.mutation(internal.edgeLocations.create, {
      accountId,
      placement: { zoneId: 'b'.repeat(32), zoneName: 'example.net' },
      observed: { websockets: 'on' },
    });
    await t.mutation(internal.edgeLocations.setQualified, {
      id: unread.id as Id<'edgeLocations'>,
      qualified: true,
    });
    await t.run((ctx) =>
      ctx.db.patch(relayId, {
        providerSet: [
          { locationId: unread.id as Id<'edgeLocations'>, addedAt: Date.now() },
          { locationId: first.id as Id<'edgeLocations'>, addedAt: Date.now() },
        ],
      }),
    );
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'reconcile',
      listenerId,
      publishOnDone: false,
    });
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('done');
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(edge.locationId).toBe(first.id);
  });

  test('a zone whose last check refused it gets no new edge, named or not', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, accountId, relayId, listenerId } = await seed();
    await t.mutation(internal.edgeProviderAccounts.recordTest, { id: accountId, ok: true });
    const [zone] = await t.query(internal.edgeLocations.listForAccount, { accountId });
    await t.mutation(internal.edgeLocations.recordCheck, {
      id: zone.id as Id<'edgeLocations'>,
      ok: false,
      code: 'zone_paused',
    });
    const named = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      requestedLocationId: zone.id as Id<'edgeLocations'>,
    });
    await drain(t, named.rotationId);
    expect(await t.query(internal.edgeRotations.get, { id: named.rotationId })).toMatchObject({
      phase: 'failed',
      outcome: 'location_check_failed',
    });
  });
});

describe('edgeRotations: the L7 automatic-selection gate', () => {
  test('a detector replacement for an L7-only listener is vetoed while the gate is off', async () => {
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId } = await seed();
    // A plaintext origin makes the listener L7-only: an L4 forwarder cannot add
    // the TLS the front terminated, so there is no L4 fallback to route to.
    // (Port + transport change = a rebind; nothing is bound to `w` yet.)
    const { listenerId } = await register(t, [
      listenerW({
        originPort: 80,
        tlsNames: [],
        originTransport: {
          scheme: 'http',
          certPublic: false,
          certNames: [],
          acceptsHostHeader: 'any',
        },
      }),
    ]);
    const edgeId = await insertPublishedFront(t, relayId, listenerId);
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [edgeId], autoRotate: true }));
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', 'edge.autoRotate'))
        .unique();
      if (!row)
        await ctx.db.insert('appSettings', {
          key: 'edge.autoRotate',
          value: 'true',
          updatedAt: Date.now(),
        });
    });
    await expect(
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: edgeId,
      }),
    ).rejects.toThrow(/l7_auto_select_disabled/);
    // An operator's own request is never gated by it.
    await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'manual',
      targetEdgeId: edgeId,
    });
  });

  test('a DNS account fronts nothing while DNS accounts may not front, even when named', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId, accountId } = await seed();
    await t.mutation(internal.edgeProviderAccounts.recordTest, {
      id: accountId,
      ok: true,
      observed: { zoneSslMode: 'full', websockets: 'on' },
    });
    // The default: Cloudflare is a DNS provider, not a front.
    await setFrontsTraffic(t, accountId, false);
    const named = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      requestedAccountId: accountId,
    });
    await drain(t, named.rotationId);
    expect(await t.query(internal.edgeRotations.get, { id: named.rotationId })).toMatchObject({
      phase: 'failed',
      outcome: 'dns_account_not_fronting',
    });
    // Unnamed, there is simply no account for the layer.
    const unnamed = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
    });
    await drain(t, unnamed.rotationId);
    expect(await t.query(internal.edgeRotations.get, { id: unnamed.rotationId })).toMatchObject({
      phase: 'failed',
      outcome: 'no_account_for_layer',
    });
    // Nothing was created at the provider.
    expect(await t.run((ctx) => ctx.db.query('edges').collect())).toEqual([]);
  });

  test("a DNS account's spare never goes live while DNS accounts may not front; a published one stays", async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId, accountId } = await seed();
    const published = await insertPublishedFront(t, relayId, listenerId, {
      provider: 'cloudflare',
      accountId,
    });
    const spare = await insertPublishedFront(t, relayId, listenerId, {
      provider: 'cloudflare',
      accountId,
      name: 'adopted-spare',
      addresses: { hostname: 'spare.example.org' },
      publication: 'unpublished',
      poolIndex: undefined,
    });
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [published] }));
    const check = () =>
      t.run(async (ctx) => checkPublishable(ctx, (await ctx.db.get(spare))!, false));
    // DNS and fronting (this seed): the spare is judged on its own merits (it has no proof yet).
    expect((await check()).code).not.toBe('dns_account_not_fronting');
    await setFrontsTraffic(t, accountId, false);
    expect(await check()).toEqual({ ok: false, code: 'dns_account_not_fronting' });
    // A direct publish is refused at the start, never at the provider.
    await expect(
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'publish',
        trigger: 'manual',
        toEdgeId: spare,
      }),
    ).rejects.toThrow(/dns_account_not_fronting/);
    // A replace does not take the spare either: with no other L7 account it has nothing to use.
    const r = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'manual',
      targetEdgeId: published,
    });
    await drain(t, r.rotationId);
    const done = (await t.query(internal.edgeRotations.get, { id: r.rotationId }))!;
    expect(done.toEdgeId).not.toBe(spare);
    expect(done.phase).toBe('failed');
    expect((await t.query(internal.edges.get, { id: spare }))?.publication).toBe('unpublished');
    // The published front is left as it is.
    expect((await t.query(internal.edges.get, { id: published }))?.publication).toBe('published');
  });

  test('the daily bound stops repeated same-provider L7 replacements', async () => {
    fakeL7();
    fakePanel();
    const { t, relayId, listenerId } = await seed({ autoSelect: true });
    const edgeId = await insertPublishedFront(t, relayId, listenerId);
    const today = new Date().toISOString().slice(0, 10);
    await t.run((ctx) =>
      ctx.db.patch(relayId, {
        publishedEdgeIds: [edgeId],
        autoRotate: true,
        // The default bound is two per origin per day.
        l7ReplacementsDayKey: today,
        l7ReplacementsToday: 2,
      }),
    );
    await t.run(async (ctx) => {
      await ctx.db.insert('appSettings', {
        key: 'edge.autoRotate',
        value: 'true',
        updatedAt: Date.now(),
      });
    });
    await expect(
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: edgeId,
      }),
    ).rejects.toThrow(/l7_replacement_cap/);
    // `force` is the operator's override, as everywhere else.
    await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'detector',
      targetEdgeId: edgeId,
      force: true,
    });
  });

  /** A published L7 (or L4) front on the origin, as the detector's target. */
  async function publishedFront(
    t: ReturnType<typeof convexTest>,
    relayId: Id<'relays'>,
    listenerId: Id<'relayListeners'>,
    over: Record<string, unknown> = {},
  ) {
    const edgeId = await insertPublishedFront(t, relayId, listenerId, {
      provider: 'cloudflare',
      name: 'adopted-old',
      listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
      ...over,
    });
    await t.run(async (ctx) => {
      await ctx.db.patch(relayId, { publishedEdgeIds: [edgeId], autoRotate: true });
      await ctx.db.insert('appSettings', {
        key: 'edge.autoRotate',
        value: 'true',
        updatedAt: Date.now(),
      });
    });
    return edgeId;
  }

  test('a SUCCESSFUL same-provider L7 replacement counts against the daily bound too', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId } = await seed({ autoSelect: true });
    const oldEdge = await publishedFront(t, relayId, listenerId);
    // The affected-country evidence is waived here (audited); everything else
    // about the replacement is the ordinary detector path.
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'detector',
      targetEdgeId: oldEdge,
      forceGeoEvidence: true,
    });
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect([r.phase, r.outcome]).toEqual(['done', 'published']);
    const to = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(to.provider).toBe('cloudflare');
    // A new hostname on the SAME CDN is not a new frontend address, so the
    // successful replacement is bounded exactly like a blocked one.
    const origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.l7ReplacementsToday).toBe(1);
    expect(origin.l7ReplacementsDayKey).toBe(new Date().toISOString().slice(0, 10));
    vi.useRealTimers();
  });

  test('a replacement that CHANGED layer, or one the operator asked for, is not counted', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId } = await seed({ autoSelect: true });
    // An L4 forwarder replaced by a front IS a new frontend address.
    const oldEdge = await publishedFront(t, relayId, listenerId, {
      layer: 'l4',
      addresses: { v4: '198.51.100.9' },
      provider: undefined,
    });
    const first = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'detector',
      targetEdgeId: oldEdge,
      forceGeoEvidence: true,
    });
    await drain(t, first.rotationId);
    expect((await t.query(internal.edgeRotations.get, { id: first.rotationId }))!.phase).toBe(
      'done',
    );
    let origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.l7ReplacementsToday ?? 0).toBe(0);
    // And an operator's own rotation is never rationed.
    await t.run((ctx) => ctx.db.patch(relayId, { cooldownUntil: undefined, rotationsToday: 0 }));
    const second = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'manual',
      targetEdgeId: origin.publishedEdgeIds[0]!,
    });
    await drain(t, second.rotationId);
    expect((await t.query(internal.edgeRotations.get, { id: second.rotationId }))!.phase).toBe(
      'done',
    );
    origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.l7ReplacementsToday ?? 0).toBe(0);
    vi.useRealTimers();
  });
});

describe('edgeRotations: affected-country evidence must be FRESH', () => {
  /** The stored per-country verdicts, with the freshness the gate reads. */
  test('a verdict older than the freshness window reports `stale`, never its old value', async () => {
    const { t, relayId, listenerId } = await seed();
    const edgeId = await insertPublishedFront(t, relayId, listenerId, {
      publication: 'unpublished',
      poolIndex: undefined,
    });
    const weeksAgo = Date.now() - 21 * 24 * 60 * 60_000;
    await t.run((ctx) =>
      ctx.db.patch(edgeId, {
        reachability: {
          byCountry: [
            {
              country: 'IR',
              verdict: 'reachable',
              okVantages: 3,
              failVantages: 0,
              lastAt: weeksAgo,
            },
            {
              country: 'RU',
              verdict: 'reachable',
              okVantages: 3,
              failVantages: 0,
              lastAt: Date.now(),
            },
          ],
          updatedAt: weeksAgo,
        },
      }),
    );
    const verdicts = await t.query(internal.edgeRotations.edgeReachability, {
      edgeId,
      countries: ['IR', 'RU', 'CN'],
    });
    expect(verdicts).toEqual([
      { country: 'IR', verdict: 'stale', lastAt: weeksAgo },
      { country: 'RU', verdict: 'reachable', lastAt: expect.any(Number) },
      { country: 'CN', verdict: 'absent', lastAt: null },
    ]);
  });

  test('a detector replacement never passes on a stale `reachable`; a fresh one lets it through', async () => {
    // Drive the same run twice: once with the new hostname's only evidence
    // weeks old, once fresh. Nothing but the freshness differs.
    for (const fresh of [false, true]) {
      vi.useFakeTimers();
      fakeL7();
      fakePanel();
      __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
      // Short enough that the gate's wait is observable step by step.
      __setEdgePlumbingForTests({ pollMs: 5_000, l7QualifyTimeoutMs: 2 * 60_000 });
      const { t, relayId, listenerId } = await seed({ autoSelect: true });
      await t.run(async (ctx) => {
        for (const [key, value] of [
          ['edge.autoRotate', 'true'],
          ['edge.probe.enabled', 'true'],
        ] as const) {
          await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
        }
      });
      const oldEdge = await insertPublishedFront(t, relayId, listenerId, {
        name: 'adopted-old',
        listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
      });
      await t.run((ctx) =>
        ctx.db.patch(relayId, {
          publishedEdgeIds: [oldEdge],
          autoRotate: true,
          suspicion: {
            state: 'suspected',
            hintLevel: 'probes',
            score: 1,
            reportScore: 0,
            loadScore: 0,
            probeScore: 1,
            scope: 'regional',
            countries: [{ code: 'IR', count: 3 }],
            edgeEvidence: [{ edgeId: oldEdge, source: 'probes', countries: ['IR'] }],
            firstSeenAt: Date.now(),
            lastEvalAt: Date.now(),
            quietEvals: 0,
            baselineWarm: true,
            veto: null,
          },
        }),
      );
      const { rotationId } = await t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: oldEdge,
      });
      // As soon as the run has minted its new edge, give that hostname the only
      // country verdict it will ever have: `reachable`, but measured weeks ago
      // in the first pass and just now in the second.
      const stamped = new Set<string>();
      for (let i = 0; i < 300; i++) {
        // Step the clock rather than draining every timer at once: the stamp
        // below has to land WHILE the run is waiting on the gate.
        await vi.advanceTimersByTimeAsync(2_000);
        await t.finishInProgressScheduledFunctions();
        const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
        const newEdge = r.toEdgeId ?? r.createdEdgeId ?? null;
        if (newEdge && !stamped.has(newEdge as string)) {
          stamped.add(newEdge as string);
          const at = fresh ? Date.now() : Date.now() - 21 * 24 * 60 * 60_000;
          await t.run((ctx) =>
            ctx.db.patch(newEdge, {
              reachability: {
                byCountry: [
                  {
                    country: 'IR',
                    verdict: 'reachable',
                    okVantages: 3,
                    failVantages: 0,
                    lastAt: at,
                  },
                ],
                updatedAt: at,
              },
            }),
          );
        }
        if (['done', 'failed', 'rolled_back', 'quarantined', 'cancelled'].includes(r.phase)) break;
      }
      const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
      const origin = (await t.query(internal.relays.get, { id: relayId }))!;
      // The verdict really was stamped on the NEW hostname: without this the
      // assertions below would hold for a run that simply never measured it.
      expect(stamped.size).toBe(1);
      if (fresh) {
        expect([r.phase, r.outcome]).toEqual(['done', 'published']);
        expect(origin.publishedEdgeIds[0]).toBe(r.toEdgeId);
      } else {
        // The gate never accepted the stale verdict, so the replacement did not
        // reach members; it asked for a fresh round instead.
        expect(r.phase).not.toBe('done');
        expect(origin.publishedEdgeIds[0]).toBe(oldEdge);
        const runs = await t.run((ctx) => ctx.db.query('probeRuns').collect());
        expect(runs.some((x) => x.targetRef === (r.toEdgeId as string))).toBe(true);
      }
      vi.useRealTimers();
    }
  }, 20_000);
});

describe('edgeReconcile: a published front whose proof failed is re-proven soon', () => {
  test('the failed proof expires within a few poll intervals and the next tick re-runs the session', async () => {
    fakeL7();
    fakePanel();
    let sessions = 0;
    __setFrontChecker(async () => {
      sessions++;
      return { ok: false, code: 'front_error', steps: [], checkedAt: Date.now() };
    });
    const { t, accountId, relayId, listenerId } = await seed();
    const edgeId = await t.run((ctx) =>
      ctx.db.insert('edges', {
        relayId,
        listenerId,
        accountId,
        provider: 'cloudflare',
        managed: true,
        name: 'fcp-relay-node-one-1',
        steps: [],
        resources: [
          {
            stepId: 'dns',
            kind: 'dns_record',
            resourceId: 'rec-1',
            ownership: 'created' as const,
            deleteState: 'present' as const,
          },
        ],
        listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
        addresses: { hostname: `front.${ZONE}` },
        layer: 'l7',
        provisionIntent: JSON.stringify({
          hostname: `front.${ZONE}`,
          zoneId: 'a'.repeat(32),
          zoneName: ZONE,
          originTransport,
          originPort: 443,
          zoneSslMode: 'full',
          templateHash: 'h1',
          templateParams: {},
        }),
        publication: 'published',
        poolIndex: 0,
        status: 'active',
        statusChangedAt: Date.now(),
        health: 'unknown',
        destroyAttempts: 0,
        updatedAt: Date.now(),
      }),
    );
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [edgeId] }));
    await t.action(internal.edgeReconcile.run, {});
    expect(sessions).toBe(1);
    const edge = (await t.run((ctx) => ctx.db.get(edgeId)))!;
    expect(edge.frontQualification!.ok).toBe(false);
    // A few poll intervals, not a whole qualification TTL: the very next tick
    // past that point re-runs the session instead of leaving the pool carrying
    // an unverified front for an hour.
    const q = edge.frontQualification!;
    expect(q.expiresAt - q.checkedAt).toBeLessThanOrEqual(60 * 60_000);
    await t.run((ctx) =>
      ctx.db.patch(edgeId, { lastHealthAt: 0, frontQualification: { ...q, expiresAt: 1 } }),
    );
    await t.action(internal.edgeReconcile.run, {});
    expect(sessions).toBe(2);
  });
});

describe('edgeRotations: a detector replacement answers to the countries of its START', () => {
  test('later passes rewrite the suspicion; the snapshot still proves the new front where the block was seen', async () => {
    // The same run twice, the origin's evidence wiped right after the start (a
    // later detector pass with nothing real to say): with the snapshot the new
    // front is proven in IR and goes out; a row from before the snapshot, which
    // reads the live suspicion, has no country left to prove it in.
    for (const snapshot of [true, false]) {
      vi.useFakeTimers();
      fakeL7();
      fakePanel();
      __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
      __setEdgePlumbingForTests({ pollMs: 5_000, l7QualifyTimeoutMs: 2 * 60_000 });
      const { t, relayId, listenerId } = await seed({ autoSelect: true });
      await t.run(async (ctx) => {
        for (const [key, value] of [
          ['edge.autoRotate', 'true'],
          ['edge.probe.enabled', 'true'],
          // No probe source answers here: the stamp below is the only verdict
          // the new hostname ever gets. A real round (the internal probe looks
          // the minted name up from this host) would rewrite it whenever it
          // lands after the stamp, and how far one clock step carries the run
          // depends on which modules earlier tests already loaded.
          ['edge.probe.sources.globalping', 'false'],
          ['edge.probe.sources.checkhost', 'false'],
          ['edge.probe.sources.internal', 'false'],
        ] as const) {
          await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
        }
      });
      const oldEdge = await insertPublishedFront(t, relayId, listenerId, {
        name: 'adopted-old',
        listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
      });
      const suspicion = (countries: string[]) => ({
        state: 'suspected' as const,
        hintLevel: 'probes' as const,
        score: 1,
        reportScore: 0,
        loadScore: 0,
        probeScore: 1,
        scope: 'regional' as const,
        countries: countries.map((code) => ({ code, count: 3 })),
        edgeEvidence: countries.length
          ? [{ edgeId: oldEdge, source: 'probes' as const, countries }]
          : [],
        firstSeenAt: Date.now(),
        lastEvalAt: Date.now(),
        quietEvals: 0,
        baselineWarm: true,
        veto: null,
      });
      await t.run((ctx) =>
        ctx.db.patch(relayId, {
          publishedEdgeIds: [oldEdge],
          autoRotate: true,
          suspicion: suspicion(['IR']),
        }),
      );
      const { rotationId } = await t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: oldEdge,
        ...(snapshot ? { affectedCountries: ['IR'] } : {}),
      });
      // The next pass found nothing: the suspicion now names no country.
      await t.run((ctx) => ctx.db.patch(relayId, { suspicion: suspicion([]) }));
      const stamped = new Set<string>();
      for (let i = 0; i < 300; i++) {
        await vi.advanceTimersByTimeAsync(2_000);
        await t.finishInProgressScheduledFunctions();
        const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
        const newEdge = r.toEdgeId ?? r.createdEdgeId ?? null;
        if (newEdge && !stamped.has(newEdge as string)) {
          stamped.add(newEdge as string);
          const at = Date.now();
          await t.run((ctx) =>
            ctx.db.patch(newEdge, {
              reachability: {
                byCountry: [
                  {
                    country: 'IR',
                    verdict: 'reachable',
                    okVantages: 3,
                    failVantages: 0,
                    lastAt: at,
                  },
                ],
                updatedAt: at,
              },
            }),
          );
        }
        if (['done', 'failed', 'rolled_back', 'quarantined', 'cancelled'].includes(r.phase)) break;
      }
      const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
      expect(stamped.size).toBe(1);
      if (snapshot) {
        expect(r.affectedCountries).toEqual(['IR']);
        expect([r.phase, r.outcome]).toEqual(['done', 'published']);
      } else {
        expect(r.affectedCountries).toBeUndefined();
        expect(r.phase).toBe('failed');
        expect(r.events.some((e) => (e.detail ?? '').includes('no affected country'))).toBe(true);
      }
      vi.useRealTimers();
    }
  }, 20_000);

  test('only a detector start carries a snapshot', async () => {
    const { t, relayId, listenerId } = await seed({ autoSelect: true });
    const oldEdge = await insertPublishedFront(t, relayId, listenerId, {
      name: 'adopted-old',
      listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
    });
    await expect(
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'manual',
        targetEdgeId: oldEdge,
        affectedCountries: ['IR'],
      }),
    ).rejects.toThrow(/detector start/);
  });
});

describe('edgeRotations: a certificate that waits says what it waits on', () => {
  /**
   * An L7 adapter whose certificate wait reports these codes, one per look
   * (`'issued'` ends the wait); a DNS record step follows.
   */
  function waitingL7(looks: Array<string | null>) {
    let look = 0;
    const next = () => looks[Math.min(look++, looks.length - 1)] ?? null;
    const outcome = (code: string | null) =>
      code === 'issued'
        ? { status: 'done', resources: [] }
        : { status: 'requested', opRef: 'sub-1', resources: [], ...(code ? { code } : {}) };
    const provider = {
      id: 'cloudflare',
      templateSchema: z.object({}).passthrough(),
      templateFields: [],
      defaultTemplate: {},
      testCredentials: async () => ({ ok: true }),
      planProvision: (_cfg: unknown, spec: EdgeSpec) => [
        {
          id: 'await-tls',
          kind: 'await_tls',
          resourceName: spec.hostname,
          discoverability: 'by_name',
        },
        {
          id: 'dns',
          kind: 'create_dns_record',
          resourceName: spec.name,
          discoverability: 'by_name',
        },
      ],
      runStep: async (_cfg: unknown, step: { kind: string }, spec: EdgeSpec) =>
        step.kind === 'await_tls'
          ? outcome(next())
          : {
              status: 'done',
              resources: [{ kind: 'dns_record', resourceId: 'rec-1', ownership: 'created' }],
              addresses: { hostname: spec.hostname },
            },
      pollStep: async () => outcome(next()),
      discover: async () => ({ status: 'unresolved' }),
      describe: async (_cfg: unknown, ledger: Ledger) => ({
        state: ledger.resources.length > 0 ? 'active' : 'pending',
        addresses: { hostname: 'x.example.org' },
        health: 'unknown',
        readiness: { dns: 'ready', certificate: 'ready' },
      }),
      inspect: async () => ({ summary: { addresses: {}, members: [], listeners: [] }, raw: {} }),
      inventory: async () => ({ loadBalancers: [], ips: [], flavors: [] }),
      planDestroy: () => [],
      runDestroy: async () => ({ status: 'confirmed_gone' }),
    } as unknown as EdgeProvider;
    __setEdgeProviderForTests('cloudflare', provider);
  }

  async function startProvision(
    t: ReturnType<typeof convexTest>,
    relayId: Id<'relays'>,
    listenerId: Id<'relayListeners'>,
  ) {
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      publishOnDone: false,
    });
    return rotationId;
  }

  /** Step the rotation until the predicate holds on it (and its new edge). */
  async function stepUntil(
    t: ReturnType<typeof convexTest>,
    rotationId: Id<'edgeRotations'>,
    until: (edge: Awaited<ReturnType<typeof edgeOf>>) => boolean,
  ) {
    for (let i = 0; i < 40; i++) {
      await t.action(internal.edgeRotations.step, { rotationId });
      const edge = await edgeOf(t, rotationId);
      if (until(edge)) return edge;
    }
    throw new Error('stepUntil: never held');
  }
  async function edgeOf(t: ReturnType<typeof convexTest>, rotationId: Id<'edgeRotations'>) {
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    return r.toEdgeId ? await t.query(internal.edges.get, { id: r.toEdgeId }) : null;
  }

  test('the code is kept on the edge, logged once per change, raised as attention, and cleared when issued', async () => {
    vi.useFakeTimers();
    waitingL7([
      'tls_caa_conflict',
      'tls_caa_conflict',
      'tls_caa_conflict',
      'tls_challenge_missing',
      'issued',
    ]);
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId } = await seed();
    const rotationId = await startProvision(t, relayId, listenerId);

    const held = (await stepUntil(t, rotationId, (e) => !!e?.waiting))!;
    expect(held.waiting).toMatchObject({ step: 'await-tls', code: 'tls_caa_conflict' });
    const since = held.waiting!.since;
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'certificate_waiting')).toMatchObject({
      edgeId: held._id,
      code: 'tls_caa_conflict',
      action: 'open_relay',
      severity: 'warning',
    });

    // Two more looks with the same code: the same `since`, no new log line.
    const changed = (await stepUntil(
      t,
      rotationId,
      (e) => e?.waiting?.code === 'tls_challenge_missing',
    ))!;
    expect(changed.waiting!.since).toBeGreaterThanOrEqual(since);
    const done = await stepUntil(
      t,
      rotationId,
      (e) => !!e && e.steps.every((s) => s.state === 'done'),
    );
    expect(done!.waiting).toBeUndefined();

    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    const warned = r.events.filter((e) => e.level === 'warn').map((e) => e.code);
    expect(warned).toEqual(['tls_caa_conflict', 'tls_challenge_missing']);
    // One line for the step reaching `requested`, not one per look.
    expect(r.events.filter((e) => e.detail === 'step await-tls requested')).toHaveLength(1);
    const after = await t.query(internal.edgeOperator.attention, {});
    expect(after.items.some((i) => i.kind === 'certificate_waiting')).toBe(false);
  });

  test('a provision that times out while held up fails with what held it up', async () => {
    vi.useFakeTimers();
    waitingL7(['tls_caa_conflict']);
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId } = await seed();
    const rotationId = await startProvision(t, relayId, listenerId);
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('failed');
    expect(r.outcome).toBe('tls_caa_conflict');
    expect(r.events.find((e) => e.level === 'error')).toMatchObject({
      code: 'tls_caa_conflict',
      detail: 'provision_timeout',
    });
    // The failed edge carries it as its failure, and waits on nothing any more.
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(edge.failure).toMatchObject({ code: 'tls_caa_conflict' });
    expect(edge.waiting).toBeUndefined();
  });

  /**
   * An L7 adapter whose steps are all done at once and whose DESCRIBE waits on
   * the zone's certificate (a Cloudflare zone's edge certificate): these codes,
   * one per look, then active.
   */
  function describeWaitingL7(looks: Array<string | null>) {
    let look = 0;
    const provider = {
      id: 'cloudflare',
      templateSchema: z.object({}).passthrough(),
      templateFields: [],
      defaultTemplate: {},
      testCredentials: async () => ({ ok: true }),
      planProvision: (_cfg: unknown, spec: EdgeSpec) => [
        {
          id: 'dns',
          kind: 'create_dns_record',
          resourceName: spec.name,
          discoverability: 'by_name',
        },
      ],
      runStep: async (_cfg: unknown, _step: unknown, spec: EdgeSpec) => ({
        status: 'done',
        resources: [{ kind: 'dns_record', resourceId: 'rec-1', ownership: 'created' }],
        addresses: { hostname: spec.hostname },
      }),
      discover: async () => ({ status: 'unresolved' }),
      describe: async () => {
        const code = looks[Math.min(look++, looks.length - 1)] ?? null;
        return code
          ? {
              state: 'pending',
              addresses: { hostname: 'x.example.org' },
              health: 'unknown',
              code,
              readiness: { dns: 'ready', certificate: 'pending' },
            }
          : {
              state: 'active',
              addresses: { hostname: 'x.example.org' },
              health: 'unknown',
              readiness: { dns: 'ready', certificate: 'ready' },
            };
      },
      inspect: async () => ({ summary: { addresses: {}, members: [], listeners: [] }, raw: {} }),
      inventory: async () => ({ loadBalancers: [], ips: [], flavors: [] }),
      planDestroy: () => [],
      runDestroy: async () => ({ status: 'confirmed_gone' }),
    } as unknown as EdgeProvider;
    __setEdgeProviderForTests('cloudflare', provider);
  }

  test('a certificate the zone still issues once every step is done waits the same way', async () => {
    vi.useFakeTimers();
    describeWaitingL7(['edge_certificate_pending', 'edge_certificate_pending', null]);
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId } = await seed();
    const rotationId = await startProvision(t, relayId, listenerId);
    const held = (await stepUntil(t, rotationId, (e) => !!e?.waiting))!;
    expect(held.waiting).toMatchObject({ step: 'certificate', code: 'edge_certificate_pending' });
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'certificate_waiting')).toMatchObject({
      edgeId: held._id,
      code: 'edge_certificate_pending',
    });
    const active = await stepUntil(t, rotationId, (e) => e?.status !== 'provisioning');
    expect(active!.waiting).toBeUndefined();
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    // Logged once, not once per look.
    expect(r.events.filter((e) => e.code === 'edge_certificate_pending')).toHaveLength(1);
  });

  test('a front that never gets its certificate times out with that reason', async () => {
    vi.useFakeTimers();
    describeWaitingL7(['edge_certificate_missing']);
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    const { t, relayId, listenerId } = await seed();
    const rotationId = await startProvision(t, relayId, listenerId);
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('failed');
    expect(r.outcome).toBe('edge_certificate_missing');
  });
});

describe('edgeRotations: a configuration the provider refuses ends the run on its code', () => {
  test('one refusal fails the run with that code at once, keeps what was built, and says so', async () => {
    vi.useFakeTimers();
    const ran: string[] = [];
    const provider = {
      id: 'cloudflare',
      templateSchema: z.object({}).passthrough(),
      templateFields: [],
      defaultTemplate: {},
      testCredentials: async () => ({ ok: true }),
      planProvision: (_cfg: unknown, spec: EdgeSpec) => [
        {
          id: 'service',
          kind: 'create_service',
          resourceName: spec.name,
          discoverability: 'by_name',
        },
        {
          id: 'activate',
          kind: 'activate_version',
          resourceName: spec.name,
          discoverability: 'none',
        },
      ],
      runStep: async (_cfg: unknown, step: { id: string }) => {
        ran.push(step.id);
        return step.id === 'service'
          ? {
              status: 'done',
              resources: [{ kind: 'service', resourceId: 'svc-1', ownership: 'created' }],
            }
          : { status: 'partial', resources: [], code: 'version_invalid', refused: true };
      },
      discover: async () => ({ status: 'confirmed_absent' }),
      describe: async () => ({ state: 'pending', addresses: {}, health: 'unknown' }),
      inspect: async () => ({ summary: { addresses: {}, members: [], listeners: [] }, raw: {} }),
      inventory: async () => ({ loadBalancers: [], ips: [], flavors: [] }),
      planDestroy: () => [],
      runDestroy: async () => ({ status: 'confirmed_gone' }),
    } as unknown as EdgeProvider;
    __setEdgeProviderForTests('cloudflare', provider);
    fakePanel();
    const { t, relayId, listenerId } = await seed();
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      publishOnDone: false,
    });
    await drain(t, rotationId);

    // Validated once, never again: the same draft would be refused the same way.
    expect(ran).toEqual(['service', 'activate']);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('failed');
    expect(r.outcome).toBe('version_invalid');
    expect(r.events.find((e) => e.level === 'error')).toMatchObject({
      code: 'version_invalid',
      detail: 'activate',
    });
    expect(r.events.some((e) => e.code === 'step_retries_exhausted')).toBe(false);
    // What was built stays, for the operator to read the provider's reason there.
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    // The edge itself needs the operator (not merely `failed`), so its billed
    // resources stay raised after the run's own item ages out.
    expect(edge.status).toBe('needs_operator');
    expect(edge.failure).toEqual({ step: 'activate', code: 'version_invalid' });
    expect(edge.resources.map((x) => x.resourceId)).toEqual(['svc-1']);
    expect(edge.steps.find((s) => s.stepId === 'activate')?.state).toBe('needs_operator');
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'rotation_failed')).toMatchObject({
      code: 'version_invalid',
    });
    expect(attention.items.find((i) => i.kind === 'needs_operator')).toMatchObject({
      edgeId: edge._id,
      code: 'version_invalid',
    });
  });
});

describe('edgeRotations: a front that could get no certificate is never planned', () => {
  async function refuseCertificates(
    t: ReturnType<typeof convexTest>,
    accountId: Id<'edgeProviderAccounts'>,
  ) {
    // The account's last credential test ended on the CAA preflight.
    await t.run((ctx) =>
      ctx.db.patch(accountId, {
        lastTestOkAt: Date.now() - 60_000,
        lastTestError: 'caa_forbids_ca',
      }),
    );
  }

  test('naming the account is refused at the start, and the preflight says why once', async () => {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    const { t, accountId, relayId, listenerId } = await seed();
    await refuseCertificates(t, accountId);
    await expect(
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'provision',
        trigger: 'manual',
        listenerId,
        requestedAccountId: accountId,
        publishOnDone: false,
      }),
    ).rejects.toThrow(/caa_forbids_ca/);
    const dry = await t.query(internal.edgeOperator.preflight, {
      relayId,
      kind: 'provision',
      listenerKey: 'w',
      accountId,
      publish: false,
    });
    expect(dry.ok).toBe(false);
    expect(dry.blockers.filter((b) => b.code === 'caa_forbids_ca')).toHaveLength(1);
  });

  test('an automatic pick passes the account over, and names the reason when nothing else is left', async () => {
    vi.useFakeTimers();
    const adapter = fakeL7();
    fakePanel();
    const { t, accountId, relayId, listenerId } = await seed();
    await refuseCertificates(t, accountId);
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'provision',
      trigger: 'manual',
      listenerId,
      publishOnDone: false,
    });
    await drain(t, rotationId);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    expect(r.phase).toBe('failed');
    expect(r.outcome).toBe('caa_forbids_ca');
    expect(adapter.seen.filter((s) => s.call === 'runStep')).toEqual([]);
  });
});

describe('edgeRotations: the zone lock of a Cloudflare rule', () => {
  test('both rules (origin port, header removals) serialise on the zone', () => {
    const intent = { hostname: `front.${ZONE}`, zoneId: 'z1', originTransport: {} };
    const edge = { provisionIntent: JSON.stringify(intent), accountId: 'a1' } as never;
    expect(stepLockKey(edge, 'create_origin_rule')).toBe('cloudflare-zone:z1');
    expect(stepLockKey(edge, 'create_header_rule')).toBe('cloudflare-zone:z1');
    expect(stepLockKey(edge, 'create_dns_record')).toBeNull();
  });
});

describe('edgeRotations: a new name blocked before anyone received it pauses, never cycles', () => {
  /** A detector replacement for IR whose new hostname the IR round finds blocked. */
  async function blockedFreshName(over: { tryOne?: true } = {}) {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
    __setEdgePlumbingForTests({ pollMs: 5_000, l7QualifyTimeoutMs: 2 * 60_000 });
    const { t, relayId, listenerId } = await seed({ autoSelect: true });
    await t.run(async (ctx) => {
      for (const [key, value] of [
        ['edge.autoRotate', 'true'],
        ['edge.probe.enabled', 'true'],
      ] as const) {
        await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
      }
    });
    const oldEdge = await insertPublishedFront(t, relayId, listenerId, {
      name: 'adopted-old',
      listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
    });
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [oldEdge], autoRotate: true }));
    const { rotationId } = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'detector',
      targetEdgeId: oldEdge,
      affectedCountries: ['IR'],
      ...over,
    });
    let stamped = false;
    for (let i = 0; i < 300; i++) {
      await vi.advanceTimersByTimeAsync(2_000);
      await t.finishInProgressScheduledFunctions();
      const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
      const newEdge = r.toEdgeId ?? r.createdEdgeId ?? null;
      if (newEdge && !stamped) {
        stamped = true;
        const at = Date.now();
        await t.run((ctx) =>
          ctx.db.patch(newEdge, {
            reachability: {
              byCountry: [
                {
                  country: 'IR',
                  verdict: 'unreachable',
                  okVantages: 0,
                  failVantages: 3,
                  lastAt: at,
                },
              ],
              updatedAt: at,
            },
          }),
        );
      }
      if (['done', 'failed', 'rolled_back', 'quarantined', 'cancelled'].includes(r.phase)) break;
    }
    expect(stamped).toBe(true);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    return { t, relayId, listenerId, oldEdge, r };
  }

  test('the one address tried when every one is blocked: a front needs no country checks, and its pause explains the block', async () => {
    const { t, relayId, r } = await blockedFreshName({ tryOne: true });
    expect(r).toMatchObject({ phase: 'failed', outcome: 'replacement_blocked', tryOne: true });
    // The CDN is paused, not the transport: another provider may still be tried.
    expect(
      (await t.query(internal.relays.get, { id: relayId }))!.autoReplaceHolds!.map((h) => h.code),
    ).toEqual(['fresh_name_blocked']);
  });

  test('the run fails, the address in use stays, and the transport is paused for that country', async () => {
    const { t, relayId, listenerId, oldEdge, r } = await blockedFreshName();
    expect([r.phase, r.outcome]).toEqual(['failed', 'replacement_blocked']);
    const origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.publishedEdgeIds[0]).toBe(oldEdge);
    const old = (await t.query(internal.edges.get, { id: oldEdge }))!;
    expect(old.burnedAt).toBeUndefined();
    expect(old.drainUntil).toBeUndefined();
    expect(origin.autoReplaceHolds).toEqual([
      {
        listenerId,
        code: 'fresh_name_blocked',
        at: expect.any(Number),
        edgeId: oldEdge,
        countries: ['IR'],
        until: expect.any(Number),
        provider: 'cloudflare',
      },
    ]);
    const hold = origin.autoReplaceHolds![0]!;
    expect(hold.until! - hold.at).toBe(24 * 3_600_000);
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audit.find((a) => a.action === 'edge.fresh_name_blocked')?.payload).toMatchObject({
      countries: 'IR',
      hours: 24,
    });
    // A warning, not the critical re-block hold: replacing could not help.
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'auto_replace_held')).toBeUndefined();
    expect(attention.items.find((i) => i.kind === 'fresh_name_blocked')).toMatchObject({
      severity: 'warning',
      code: 'fresh_name_blocked',
      facts: { countries: ['IR'], nextTryInMs: expect.any(Number) },
    });
    vi.useRealTimers();
  }, 20_000);

  test('a start for that country is refused until the pause ends; another country goes on', async () => {
    const { t, relayId, oldEdge } = await blockedFreshName();
    const start = (affectedCountries: string[]) =>
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: oldEdge,
        affectedCountries,
      });
    await expect(start(['IR'])).rejects.toThrow(/fresh_name_blocked/);
    // The re-block guard does not stack a critical hold on top of it.
    expect(
      await t.mutation(internal.edgeRotations.holdAutoReplace, {
        relayId,
        edgeId: oldEdge,
        code: 'replacement_reblocked',
        ifReblocked: true,
        affectedCountries: ['IR'],
      }),
    ).toEqual({ held: false });
    // A block seen in another country too is a reason of its own.
    const other = await start(['IR', 'CN']);
    expect(other.rotationId).toBeTruthy();
    await t.run((ctx) =>
      ctx.db.patch(other.rotationId, { phase: 'cancelled', finishedAt: Date.now() }),
    );
    await t.run((ctx) =>
      ctx.db.patch(relayId, {
        activeRotationId: undefined,
        cooldownUntil: undefined,
        rotationsToday: 0,
        l7ReplacementsToday: 0,
      }),
    );
    // Once the pause has ended, one new name is tried again.
    vi.setSystemTime(Date.now() + 25 * 3_600_000);
    const again = await start(['IR']);
    expect(again.rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('a pause is about the provider whose name failed: a replacement going elsewhere goes on', async () => {
    const { t, relayId, oldEdge } = await blockedFreshName();
    // The pause names another provider than the one selection would use now.
    await t.run(async (ctx) => {
      const relay = (await ctx.db.get(relayId))!;
      await ctx.db.patch(relayId, {
        autoReplaceHolds: relay.autoReplaceHolds!.map((h) => ({ ...h, provider: 'elsewhere' })),
      });
    });
    const r = await t.mutation(internal.edgeRotations.start, {
      relayId,
      kind: 'replace',
      trigger: 'detector',
      targetEdgeId: oldEdge,
      affectedCountries: ['IR'],
    });
    expect(r.rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('resuming the pauses keeps a re-block hold of the same transport', async () => {
    const { t, relayId, listenerId } = await blockedFreshName();
    await t.run(async (ctx) => {
      const relay = (await ctx.db.get(relayId))!;
      await ctx.db.patch(relayId, {
        autoReplaceHolds: [
          ...relay.autoReplaceHolds!,
          { listenerId, code: 'replacement_reblocked', at: Date.now() },
        ],
      });
    });
    expect(
      await t.mutation(internal.edgeRotations.resumeAutoReplace, { relayId, scope: 'fresh' }),
    ).toEqual({ ok: true, lifted: 1 });
    expect((await t.query(internal.relays.get, { id: relayId }))!.autoReplaceHolds).toEqual([
      expect.objectContaining({ code: 'replacement_reblocked' }),
    ]);
    vi.useRealTimers();
  }, 20_000);
});

describe('edgeRotations: a country that refuses the CDN outright spends no new name', () => {
  type Row = { country: string; verdict: 'reachable' | 'unreachable'; ageMs?: number };
  /** A published front, autoRotate on, and a reference site for its provider. */
  async function withReference(rows: Row[], referenceFor: 'cloudflare' | 'fastly' = 'cloudflare') {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    const { t, relayId, listenerId } = await seed({ autoSelect: true });
    await t.run(async (ctx) => {
      for (const [key, value] of [
        ['edge.autoRotate', 'true'],
        ['edge.probe.enabled', 'true'],
      ] as const)
        await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
    });
    const oldEdge = await insertPublishedFront(t, relayId, listenerId, {
      name: 'adopted-old',
      listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
    });
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [oldEdge], autoRotate: true }));
    const now = Date.now();
    const siteId = await t.run((ctx) =>
      ctx.db.insert('probeTargets', {
        label: 'Reference',
        address: 'reference.example',
        port: 443,
        probeProtocol: 'tls',
        enabled: true,
        referenceFor,
        reachability: {
          byCountry: rows.map((r) => ({
            country: r.country,
            verdict: r.verdict,
            okVantages: r.verdict === 'reachable' ? 3 : 0,
            failVantages: r.verdict === 'reachable' ? 0 : 3,
            lastAt: now - (r.ageMs ?? 0),
          })),
          updatedAt: now,
        },
        updatedAt: now,
      }),
    );
    const start = (affectedCountries: string[]) =>
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: oldEdge,
        affectedCountries,
      });
    return { t, relayId, listenerId, oldEdge, siteId, start };
  }
  const REFUSED: Row[] = [
    { country: 'IR', verdict: 'unreachable' },
    { country: 'DE', verdict: 'reachable' },
  ];

  test('refused when every country it answers to refuses the reference site; the address stays', async () => {
    const { t, relayId, listenerId, oldEdge, start } = await withReference(REFUSED);
    await expect(start(['IR'])).rejects.toThrow(/cdn_refused/);
    const old = (await t.query(internal.edges.get, { id: oldEdge }))!;
    expect(old.burnedAt).toBeUndefined();
    expect(old.drainUntil).toBeUndefined();
    // The detector's note: shown, audited once, renewed without a second audit.
    for (let i = 0; i < 2; i++)
      expect(
        await t.mutation(internal.edgeRotations.noteCdnRefused, {
          relayId,
          edgeId: oldEdge,
          affectedCountries: ['IR'],
        }),
      ).toEqual({ noted: true });
    const origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.autoReplaceHolds).toEqual([
      expect.objectContaining({
        listenerId,
        code: 'cdn_refused',
        countries: ['IR'],
        provider: 'cloudflare',
      }),
    ]);
    // It lasts the evidence's freshness window (two 15-minute probe intervals).
    const note = origin.autoReplaceHolds![0]!;
    expect(note.until! - Date.now()).toBeGreaterThan(29 * 60_000);
    expect(note.until! - Date.now()).toBeLessThanOrEqual(30 * 60_000 + 1_000);
    // A resume (all, or the pauses only) never lifts it: it holds nothing.
    for (const scope of ['fresh', undefined] as const)
      expect(
        await t.mutation(internal.edgeRotations.resumeAutoReplace, { relayId, scope }),
      ).toEqual({ ok: true, lifted: 0 });
    expect((await t.query(internal.relays.get, { id: relayId }))!.autoReplaceHolds).toHaveLength(1);
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audit.filter((a) => a.action === 'edge.cdn_refused')).toHaveLength(1);
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'cdn_refused')).toMatchObject({
      severity: 'warning',
      facts: { countries: ['IR'] },
    });
    // The note holds nothing: once the site gets through, the start goes on.
    await t.run(async (ctx) => {
      for (const s of await ctx.db.query('probeTargets').collect())
        await ctx.db.patch(s._id, { enabled: false });
    });
    expect((await start(['IR'])).rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('a start that also answers to a country reaching the site goes on', async () => {
    const { start } = await withReference(REFUSED);
    expect((await start(['IR', 'DE'])).rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('a site nobody reaches is broken, not a refusal', async () => {
    const { start } = await withReference([
      { country: 'IR', verdict: 'unreachable' },
      { country: 'DE', verdict: 'unreachable' },
    ]);
    expect((await start(['IR'])).rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('stale evidence, or a reference site of another provider, refuses nothing', async () => {
    const stale = await withReference([
      { country: 'IR', verdict: 'unreachable', ageMs: 3 * 3_600_000 },
      { country: 'DE', verdict: 'reachable' },
    ]);
    expect((await stale.start(['IR'])).rotationId).toBeTruthy();
    vi.useRealTimers();
    const other = await withReference(REFUSED, 'fastly');
    expect((await other.start(['IR'])).rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('a reference site is a CDN name checked over TLS or HTTPS', async () => {
    const { t } = await withReference([]);
    const create = (over: Record<string, unknown>) =>
      t.mutation(internal.probeTargets.create, {
        label: 'Ref',
        address: 'site.example',
        probeProtocol: 'tls',
        referenceFor: 'cloudflare',
        ...over,
      } as never);
    await expect(create({ probeProtocol: 'tcp' })).rejects.toThrow(/TLS or HTTPS/);
    await expect(create({ address: '198.51.100.9' })).rejects.toThrow(/hostname/);
    await expect(create({ referenceFor: 'gcore' })).rejects.toThrow(/CDN provider/);
    const { id } = await create({});
    // Switching the check to a bare connect is refused on the stored row too.
    await expect(
      t.mutation(internal.probeTargets.update, { id, probeProtocol: 'tcp' }),
    ).rejects.toThrow(/TLS or HTTPS/);
    // Clearing it makes an ordinary target again.
    await t.mutation(internal.probeTargets.update, { id, referenceFor: null });
    expect((await t.run((ctx) => ctx.db.get(id)))!.referenceFor).toBeUndefined();
    vi.useRealTimers();
  }, 20_000);
});

describe("edgeRotations: a front's whole domain refused spends no new name under it", () => {
  type Row = { country: string; verdict: 'reachable' | 'unreachable'; ageMs?: number };
  /** A published front under the zone, autoRotate on, and its base domain's own check. */
  async function withBaseDomain(rows: Row[]) {
    vi.useFakeTimers();
    fakeL7();
    fakePanel();
    const { t, accountId, relayId, listenerId } = await seed({ autoSelect: true });
    await t.run(async (ctx) => {
      for (const [key, value] of [
        ['edge.autoRotate', 'true'],
        ['edge.probe.enabled', 'true'],
      ] as const)
        await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
    });
    const oldEdge = await insertPublishedFront(t, relayId, listenerId, {
      name: 'adopted-old',
      addresses: { hostname: `old.${ZONE}` },
      listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
    });
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [oldEdge], autoRotate: true }));
    // The probe cron's own step: one row per base domain.
    expect(await t.mutation(internal.probeDomains.sync, {})).toMatchObject({ domains: 1 });
    const now = Date.now();
    await t.run(async (ctx) => {
      const [row] = await ctx.db.query('probeDomains').collect();
      await ctx.db.patch(row!._id, {
        reachability: {
          byCountry: rows.map((r) => ({
            country: r.country,
            verdict: r.verdict,
            okVantages: r.verdict === 'reachable' ? 3 : 0,
            failVantages: r.verdict === 'reachable' ? 0 : 3,
            lastAt: now - (r.ageMs ?? 0),
          })),
          updatedAt: now,
        },
      });
    });
    const start = (affectedCountries: string[]) =>
      t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: oldEdge,
        affectedCountries,
      });
    return { t, accountId, relayId, listenerId, oldEdge, start };
  }
  const REFUSED: Row[] = [
    { country: 'IR', verdict: 'unreachable' },
    { country: 'DE', verdict: 'reachable' },
  ];

  test('refused when every country it answers to refuses the base domain; the address stays', async () => {
    const { t, oldEdge, start } = await withBaseDomain(REFUSED);
    await expect(start(['IR'])).rejects.toThrow(/domain_blocked/);
    const old = (await t.query(internal.edges.get, { id: oldEdge }))!;
    expect(old.burnedAt).toBeUndefined();
    expect(old.drainUntil).toBeUndefined();
    vi.useRealTimers();
  }, 20_000);

  test('a zone under another domain takes the new name instead', async () => {
    const { t, accountId, relayId, start } = await withBaseDomain(REFUSED);
    const second = await t.mutation(internal.edgeLocations.create, {
      accountId,
      placement: { zoneId: 'b'.repeat(32), zoneName: 'example.net' },
      observed: { zoneSslMode: 'full', websockets: 'on' },
    });
    await t.mutation(internal.edgeLocations.setQualified, {
      id: second.id as Id<'edgeLocations'>,
      qualified: true,
    });
    const { rotationId } = await start(['IR']);
    const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
    const origin = (await t.query(internal.relays.get, { id: relayId }))!;
    const target = (await t.query(internal.edges.get, { id: r.targetEdgeId! }))!;
    // What the run will select: the other domain's zone, never the refused one.
    const sel = await t.run(async (ctx) => {
      const { selectionContext } = await import('./edgeRotations');
      const { resolveEdgeConfig } = await import('./lib/edgeConfig');
      return selectionContext(ctx, r, origin, target, await resolveEdgeConfig(ctx.db));
    });
    expect(sel.accountFailure).toBeNull();
    expect(sel.account?.locationId).toBe(second.id);
    vi.useRealTimers();
  }, 20_000);

  test("refused too when only the replacement's domain is refused, not the target's own", async () => {
    const { t, oldEdge, start } = await withBaseDomain(REFUSED);
    // The front in use sits under another domain; the only zone left is the refused one.
    await t.run((ctx) => ctx.db.patch(oldEdge, { addresses: { hostname: 'old.example.net' } }));
    await expect(start(['IR'])).rejects.toThrow(/domain_blocked/);
    vi.useRealTimers();
  }, 20_000);

  test('a start that also answers to a country reaching the domain goes on', async () => {
    const { start } = await withBaseDomain(REFUSED);
    expect((await start(['IR', 'DE'])).rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('a base domain nobody reaches, or stale evidence, refuses nothing', async () => {
    const broken = await withBaseDomain([
      { country: 'IR', verdict: 'unreachable' },
      { country: 'DE', verdict: 'unreachable' },
    ]);
    expect((await broken.start(['IR'])).rotationId).toBeTruthy();
    vi.useRealTimers();
    const stale = await withBaseDomain([
      { country: 'IR', verdict: 'unreachable', ageMs: 3 * 3_600_000 },
      { country: 'DE', verdict: 'reachable' },
    ]);
    expect((await stale.start(['IR'])).rotationId).toBeTruthy();
    vi.useRealTimers();
  }, 20_000);

  test('the edge read and the attention row say whether the name or the whole domain is blocked', async () => {
    const { t, oldEdge, relayId } = await withBaseDomain([
      { country: 'IR', verdict: 'unreachable' },
      { country: 'RU', verdict: 'reachable' },
      { country: 'DE', verdict: 'reachable' },
    ]);
    const now = Date.now();
    await t.run((ctx) =>
      ctx.db.patch(oldEdge, {
        reachability: {
          byCountry: ['IR', 'RU'].map((country) => ({
            country,
            verdict: 'unreachable' as const,
            okVantages: 0,
            failVantages: 3,
            lastAt: now,
          })),
          updatedAt: now,
        },
      }),
    );
    const edges = await t.query(internal.edges.listByRelayForAdmin, { relayId });
    expect(edges[0]).toMatchObject({
      baseDomain: ZONE,
      nameBlocks: [
        { country: 'IR', block: 'domain_blocked' },
        { country: 'RU', block: 'subdomain_blocked' },
      ],
    });
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'edge_unreachable')?.facts).toMatchObject({
      countries: ['IR', 'RU'],
      nameBlockedIn: ['RU'],
      domainBlockedIn: ['IR'],
    });
    vi.useRealTimers();
  }, 20_000);
});

describe("probes: a front's base domain is checked once for every front under it", () => {
  test('two fronts under one domain make one base-domain target; it goes when they do', async () => {
    const { t, relayId, listenerId } = await seed();
    await t.run(async (ctx) => {
      for (const [key, value] of [
        ['edge.probe.enabled', 'true'],
        ['edge.probe.sources.globalping', 'false'],
        ['edge.probe.sources.checkhost', 'false'],
      ] as const)
        await ctx.db.insert('appSettings', { key, value, updatedAt: Date.now() });
    });
    const port = [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }];
    const a = await insertPublishedFront(t, relayId, listenerId, {
      addresses: { hostname: `one.${ZONE}` },
      listeners: port,
    });
    const b = await insertPublishedFront(t, relayId, listenerId, {
      name: 'adopted-y',
      poolIndex: 1,
      addresses: { hostname: `two.${ZONE}` },
      listeners: port,
    });
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [a, b] }));
    expect(await t.mutation(internal.probeDomains.sync, {})).toEqual({
      domains: 1,
      added: 1,
      removed: 0,
    });
    const rows = await t.run((ctx) => ctx.db.query('probeDomains').collect());
    expect(rows).toEqual([expect.objectContaining({ domain: ZONE, names: 2 })]);
    const plan = await t.query(internal.probes.due, { now: Date.now() });
    const kinds = plan.dueTargets.map((d) => d.target.kind).sort();
    expect(kinds).toEqual(['domain', 'edge', 'edge']);
    // The base domain is checked by name over TLS on the HTTPS port.
    const domainRef = plan.dueTargets.find((d) => d.target.kind === 'domain')!.target;
    const { runIds } = await t.mutation(internal.probes.requestProbes, {
      target: domainRef,
      trigger: 'manual',
    });
    const run = (await t.run((ctx) => ctx.db.get(runIds[0]!)))!;
    expect(run).toMatchObject({
      target: `${ZONE}:443`,
      addressKind: 'name',
      probeProtocol: 'tls',
      targetKind: 'domain',
    });
    // No front under it any more: no longer probed, then gone after the keep window.
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [] }));
    await t.mutation(internal.probeDomains.sync, {});
    expect((await t.run((ctx) => ctx.db.query('probeDomains').collect()))[0]!.names).toBe(0);
    const later = Date.now() + 15 * 24 * 3_600_000;
    expect(await t.mutation(internal.probeDomains.sync, { now: later })).toMatchObject({
      removed: 1,
    });
    expect(await t.run((ctx) => ctx.db.query('probeDomains').collect())).toEqual([]);
  });

  test('"Probe now" makes the row of a front published since the last tick', async () => {
    const { t, relayId, listenerId } = await seed();
    const a = await insertPublishedFront(t, relayId, listenerId, {
      addresses: { hostname: `one.${ZONE}` },
      listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
    });
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [a] }));
    const refs = await t.mutation(internal.probeDomains.domainTargetsOf, { relayId });
    const rows = await t.run((ctx) => ctx.db.query('probeDomains').collect());
    expect(rows).toEqual([expect.objectContaining({ domain: ZONE, names: 1 })]);
    expect(refs).toEqual([rows[0]!._id]);
    // Asked again: the same row, never a second one.
    expect(await t.mutation(internal.probeDomains.domainTargetsOf, { relayId })).toEqual(refs);
    expect(await t.run((ctx) => ctx.db.query('probeDomains').collect())).toHaveLength(1);
  });

  test('the rollback purge leaves nothing a build without base domains cannot read', async () => {
    const { t, relayId, listenerId } = await seed();
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'edge.probe.enabled',
        value: 'true',
        updatedAt: Date.now(),
      }),
    );
    const a = await insertPublishedFront(t, relayId, listenerId, {
      addresses: { hostname: `one.${ZONE}` },
      listeners: [{ edgePort: 443, originAddress: ORIGIN, originPort: 443 }],
    });
    await t.run((ctx) => ctx.db.patch(relayId, { publishedEdgeIds: [a] }));
    await t.mutation(internal.probeDomains.sync, {});
    const [row] = await t.run((ctx) => ctx.db.query('probeDomains').collect());
    await t.mutation(internal.probes.requestProbes, {
      target: { kind: 'domain', ref: row!._id },
      trigger: 'manual',
    });
    await t.run(async (ctx) => {
      const relay = (await ctx.db.get(relayId))!;
      await ctx.db.patch(relayId, {
        suspicion: {
          state: 'suspected',
          hintLevel: 'probes',
          score: 1,
          reportScore: 0,
          loadScore: 0,
          probeScore: 1,
          scope: 'regional',
          countries: [],
          edgeEvidence: [{ edgeId: a, source: 'probes', countries: ['IR'], domainBlocked: ['IR'] }],
          firstSeenAt: null,
          lastEvalAt: Date.now(),
          quietEvals: 0,
          baselineWarm: false,
          veto: null,
          hint: '',
          ...(relay.suspicion ?? {}),
        } as never,
      });
    });
    let out: { done: boolean } = { done: false };
    for (let i = 0; i < 5 && !out.done; i++)
      out = await t.mutation(internal.probeDomains.purgeForRollback, {});
    expect(out).toMatchObject({ done: true, stripped: 1 });
    await t.run(async (ctx) => {
      expect(await ctx.db.query('probeDomains').collect()).toEqual([]);
      expect(
        (await ctx.db.query('probeRuns').collect()).filter((r) => r.targetKind === 'domain'),
      ).toEqual([]);
      const ev = (await ctx.db.get(relayId))!.suspicion!.edgeEvidence[0]!;
      expect(ev).toEqual({ edgeId: a, source: 'probes', countries: ['IR'] });
    });
  });
});
