/// <reference types="vite/client" />
/**
 * A transport's cover-site router (convex/sniRouter.ts) as explicit states:
 *
 *  - dormant: no router list and no convert while `edge.sni.router.enabled` is off;
 *  - convert is its own op: ONE write puts the router block and the target in,
 *    the binding records it (its pieces are FCP's), names rollouts wait while
 *    it proves itself, and the provisional carry-over is audited;
 *  - `active` only once every node proved every held name through the node and
 *    authenticated; the deadline reverts it, and a revert from `converting`
 *    writes at once: target back, block out, nothing else touched;
 *  - repeated through failures retire a name on that node only;
 *  - receipts are checked against the transport's own scope: a write elsewhere
 *    on the profile (egress, logging) leaves them valid; Re-prove issues fresh
 *    ones when the transport's own entry moved.
 *
 * Fixtures use RFC 5737 / RFC 3849 addresses and `*.example` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import {
  FIXTURE_CONFIG_PROFILE as PROFILE,
  FIXTURE_INBOUND as INBOUND,
  adoptL4Edge,
  createAccount,
  insertPanelServer,
  markBackendSetUp,
  realityListener,
  registerRelay,
} from './lib/edges/testing/fixtures';
import { RETIRE_AFTER_MS } from './lib/edges/sni/router';
import { routerPending } from './sniRouter';
import { patchDefaultLocation } from './lib/edges/testing/reads';

/** Where names resolve in the `guard` tests (null: the real sockets). */
const dns = vi.hoisted(() => ({ answers: null as Record<string, string[]> | null }));
vi.mock('./lib/edges/sockets', async (importOriginal) => {
  const real = await importOriginal<typeof import('./lib/edges/sockets')>();
  return {
    ...real,
    socketsOf: (ctx: Parameters<typeof real.socketsOf>[0]) =>
      dns.answers
        ? {
            ...real.socketsOf(ctx),
            answersOf: async (n: string) => dns.answers![n] ?? [],
            resolveNames: async (names: string[]) =>
              names.map((n) => ({ v4: dns.answers![n] ?? [], v6: [] })),
            dial: async () => ({ ok: false, code: 'q_unreachable' }),
            inspect: async () => ({ ok: false, code: 'q_unreachable' }),
          }
        : real.socketsOf(ctx),
  };
});

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;
const TAG = 'VLESS_RELAY_A';
/** A second REALITY transport of the same profile (`seed({ twin: true })`). */
const TWIN = { tag: 'VLESS_RELAY_B', uuid: '33333333-3333-4333-8333-333333333333', port: 8443 };

beforeEach(() => {
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  dns.answers = null;
});

interface Panel {
  config: Record<string, any>;
  patches: number;
  node: { lastStatusChange: string };
}

function installPanel(twin = false): Panel {
  const panel: Panel = {
    patches: 0,
    node: { lastStatusChange: 't0' },
    config: {
      log: { loglevel: 'none' },
      inbounds: [
        {
          tag: TAG,
          port: 443,
          protocol: 'vless',
          settings: { clients: [], decryption: 'none' },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              target: 'target.example:443',
              serverNames: ['a.example', 'b.example'],
              privateKey: 'PRIVATE_KEY_VALUE',
              shortIds: ['deadbeef00112233'],
            },
          },
        },
      ],
      outbounds: [{ protocol: 'freedom', tag: 'DIRECT' }],
    },
  };
  if (twin) {
    const b = structuredClone(panel.config.inbounds[0]);
    panel.config.inbounds.push({ ...b, tag: TWIN.tag, port: TWIN.port });
  }
  const inbounds = [
    { uuid: INBOUND, tag: TAG },
    ...(twin ? [{ uuid: TWIN.uuid, tag: TWIN.tag }] : []),
  ];
  const json = (o: unknown) =>
    new Response(JSON.stringify({ response: o }), {
      headers: { 'content-type': 'application/json' },
    });
  const profile = () => ({
    uuid: PROFILE,
    name: 'Default',
    config: structuredClone(panel.config),
    inbounds,
  });
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL, init: RequestInit = {}) => {
      const path = new URL(typeof input === 'string' ? input : input.toString()).pathname;
      if ((init.method ?? 'GET').toUpperCase() === 'PATCH') {
        panel.config = JSON.parse(init.body as string).config;
        panel.patches++;
        // The node applied it (the ledger's node tracking sees it move).
        panel.node.lastStatusChange = `t${panel.patches}`;
        return json({});
      }
      if (path === '/api/nodes')
        return json([
          {
            uuid: 'n-1',
            name: 'node-one',
            isConnected: true,
            isDisabled: false,
            lastStatusChange: panel.node.lastStatusChange,
            configProfile: {
              activeConfigProfileUuid: PROFILE,
              activeInbounds: inbounds,
            },
          },
        ]);
      if (path === '/api/hosts') return json([]);
      if (path === '/api/internal-squads') return json({ internalSquads: [] });
      if (path === '/api/config-profiles') return json({ configProfiles: [profile()] });
      if (path === `/api/config-profiles/${PROFILE}`) return json(profile());
      return json({});
    }),
  );
  return panel;
}

async function seed(opts: { router?: boolean; twin?: boolean } = {}) {
  const router = opts.router ?? true;
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  const panel = installPanel(opts.twin);
  await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  await markBackendSetUp(t, serverId);
  await t.mutation(internal.sniFamilies.patchConfig, {
    patch: { enabled: true, routerEnabled: router },
  });
  const { relayId, listenerIds } = await registerRelay(t, {
    listeners: [
      realityListener(),
      ...(opts.twin
        ? [
            realityListener({
              listenerKey: 'b',
              originPort: TWIN.port,
              panelBinding: {
                inboundTag: TWIN.tag,
                configProfileUuid: PROFILE,
                configProfileInboundUuid: TWIN.uuid,
              },
            }),
          ]
        : []),
    ],
  });
  const listenerId = listenerIds.a as Id<'relayListeners'>;
  const { edgeId } = await adoptL4Edge(t, relayId, listenerId, { publish: true });
  await t.mutation(internal.sniFamilies.create, {
    slug: 'fam',
    label: 'Fam',
    targetAddress: 'target.example',
    targetPort: 443,
    ...(router ? { targetKind: 'sni-router' as const } : {}),
  });
  await t.mutation(internal.sniFamilies.importNames, {
    slug: 'fam',
    lines: ['a.example', 'b.example', 'fresh-1.example'],
  });
  const due = await t.query(internal.sniFamilies.dueForQualification, {});
  for (const n of due.names) {
    if (router) expect(n.own).toBe(true);
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: n.id,
      ok: true,
      tlsVersion: 'TLSv1.3',
    });
  }
  const { id } = await t.mutation(internal.sniFamilies.bind, {
    slug: 'fam',
    backendSlug: 'panel-a',
    inboundTag: TAG,
  });
  return {
    t,
    panel,
    serverId,
    relayId,
    listenerId,
    listenerIds,
    edgeId: edgeId as Id<'edges'>,
    bindingId: id as Id<'sniInboundBindings'>,
  };
}

const bindingOf = (t: T, id: Id<'sniInboundBindings'>) => t.run((ctx) => ctx.db.get(id));
const audits = (t: T, prefix: string) =>
  t.run(async (ctx) =>
    (await ctx.db.query('auditLog').collect()).filter((r) => r.action.startsWith(prefix)),
  );

/** Both proofs for a name on the listener, as the checks and a receipt would leave them. */
async function prove(
  t: T,
  bindingId: Id<'sniInboundBindings'>,
  listenerId: Id<'relayListeners'>,
  name: string,
) {
  await t.mutation(internal.sniRouter.recordChecks, {
    results: [{ bindingId, listenerId, name, ok: true }],
  });
  await t.run(async (ctx) => {
    const p = (await ctx.db
      .query('sniRouterProofs')
      .withIndex('by_binding_listener_name', (q) =>
        q.eq('bindingId', bindingId).eq('listenerId', listenerId).eq('name', name),
      )
      .unique())!;
    await ctx.db.patch(p._id, { auth: true, authAt: Date.now() });
  });
}

describe('dormant', () => {
  test('no router list and no convert while the switch is off', async () => {
    const { t, bindingId } = await seed({ router: false });
    await expect(
      t.mutation(internal.sniFamilies.create, {
        slug: 'r',
        label: 'R',
        targetAddress: 'target.example',
        targetPort: 443,
        targetKind: 'sni-router',
      }),
    ).rejects.toThrow(/router_disabled/);
    await expect(
      t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true }),
    ).rejects.toThrow(/router_disabled/);
  });

  test('a router list is not rolled out without its router', async () => {
    const { t, bindingId } = await seed();
    await expect(t.query(internal.sniRollouts.plan, { bindingId })).rejects.toThrow(
      /router_needed/,
    );
  });
});

describe('a send that waits for the router', () => {
  const freshOf = async (t: T) =>
    (await t.query(internal.sniFamilies.detail, { slug: 'fam' })).names.find(
      (n) => n.name === 'fresh-1.example',
    )!;
  const listOf = async (t: T) =>
    (await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' })).transports[0]!.list!;

  test('each name says so per transport, and so does the transport, until the router is written', async () => {
    const { t, bindingId } = await seed();
    expect((await freshOf(t)).delivery.ports).toEqual([
      {
        bindingId,
        backendSlug: 'panel-a',
        tag: TAG,
        state: 'to_send',
        inUseOn: 0,
        nodes: 1,
        needsRouter: true,
      },
    ]);
    expect((await listOf(t)).needsRouter).toBe(true);
    await t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true });
    expect((await freshOf(t)).delivery.ports![0]!.needsRouter).toBe(false);
    expect((await listOf(t)).needsRouter).toBe(false);
  });

  test('a list with one cover site never waits for one', async () => {
    const { t } = await seed({ router: false });
    expect((await freshOf(t)).delivery.ports![0]).toMatchObject({
      state: 'to_send',
      needsRouter: false,
    });
    expect((await listOf(t)).needsRouter).toBe(false);
  });
});

describe('convert', () => {
  test('held names on another network than a front need an off-network allow first', async () => {
    const { t, bindingId, edgeId } = await seed();
    const net = (slug: string) =>
      t.run((ctx) =>
        ctx.db.insert('edgeNetworks', {
          slug,
          label: slug,
          asns: [],
          announced: { v4: [], v6: [] },
          manualPrefixes: [],
          prefixes: { v4: [], v6: [] },
          updatedAt: Date.now(),
        } as never),
      );
    const front = await net('front-net');
    const site = await net('site-net');
    // The front's location is on one network, the held names' own site on another.
    const accountId = await createAccount(t);
    const locationId = await patchDefaultLocation(t, accountId, { networkId: front });
    await t.run((ctx) => ctx.db.patch(edgeId, { locationId }));
    await t.run(async (ctx) => {
      for (const n of await ctx.db.query('sniNames').collect())
        await ctx.db.patch(n._id, { qualification: { ...n.qualification, networks: [site] } });
    });
    const detail = await t.query(internal.sniFamilies.detail, { slug: 'fam' });
    expect(detail.names.find((n) => n.name === 'a.example')!.site).toMatchObject({
      fronts: 1,
      offNetwork: 1,
    });
    await expect(
      t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true }),
    ).rejects.toThrow(/router_held_off_network/);
    await t.mutation(internal.sniFamilies.setUseAnyway, {
      slug: 'fam',
      names: ['a.example', 'b.example'],
      on: true,
    });
    await expect(
      t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true }),
    ).resolves.toMatchObject({ state: 'converting' });
  });

  test('a port nothing fronts is refused: the router could never be proven there', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.run((ctx) => ctx.db.patch(listenerId, { deployed: false }));
    await expect(
      t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true }),
    ).rejects.toThrow(/router_unfronted/);
  });

  test('a node that cannot report the port needs an acknowledgement', async () => {
    const { t, bindingId } = await seed();
    await expect(t.action(internal.sniRouter.convert, { bindingId })).rejects.toThrow(
      /router_unverified_nodes/,
    );
  });

  test('one write: the router block and the target, recorded as FCP own, audited carry-over', async () => {
    const { t, panel, bindingId, listenerId } = await seed();
    const out = await t.action(internal.sniRouter.convert, {
      bindingId,
      acknowledgeUnverified: true,
    });
    expect(out).toEqual({ state: 'converting', port: 10400 });
    expect(panel.patches).toBe(1);
    const rs = panel.config.inbounds[0].streamSettings.realitySettings;
    expect(rs.target).toBe('127.0.0.1:10400');
    expect(rs.serverNames).toEqual(['a.example', 'b.example']);
    expect(rs.privateKey).toBe('PRIVATE_KEY_VALUE');
    const router = panel.config.inbounds.find((i: { tag: string }) => i.tag === `fcp-sni-${TAG}`);
    expect(router).toMatchObject({
      protocol: 'dokodemo-door',
      listen: '127.0.0.1',
      port: 10400,
      settings: { address: 'target.example', port: 443, network: 'tcp' },
    });
    expect(panel.config.outbounds[0].tag).toBe('DIRECT');
    expect(panel.config.routing.rules[0].domain).toEqual(['full:a.example', 'full:b.example']);
    // The guard holds the backend's edge address.
    const direct = panel.config.outbounds.find(
      (o: { tag: string }) => o.tag === `fcpsni-${TAG}-direct`,
    );
    expect(JSON.stringify(direct.settings.finalRules)).toContain('127.0.0.0/8');

    const b = (await bindingOf(t, bindingId))!;
    expect(b.router).toMatchObject({
      state: 'converting',
      port: 10400,
      written: true,
      originalTarget: 'target.example:443',
      heldNames: ['a.example', 'b.example'],
      acknowledgedNodes: ['n-1'],
    });
    const rollout = (await t.run((ctx) => ctx.db.get(b.router!.rolloutId!)))!;
    expect(rollout).toMatchObject({ kind: 'router_on', phase: 'panel_confirmed' });
    expect(rollout.expectedScope).toBeTruthy();
    // The listener's site (what a prober sees off the list) did not move: no lapse.
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.realityTarget).toEqual({ address: 'target.example', port: 443 });
    expect((await audits(t, 'edge.sni.router.')).map((r) => r.action).sort()).toEqual([
      'edge.sni.router.carryover',
      'edge.sni.router.convert',
    ]);
    // A names rollout waits for the conversion.
    await expect(t.action(internal.sniRollouts.start, { bindingId })).rejects.toThrow(
      /router_converting/,
    );
    // The read cache shows the router target, and the router never as a transport.
    const cached = (await t.run((ctx) => ctx.db.query('panelProfiles').first()))!;
    await t.action(internal.backendObserve.refresh, { backendServerId: cached.backendServerId });
    const fresh = (await t.run((ctx) => ctx.db.query('panelProfiles').first()))!;
    expect(fresh.inbounds.map((i) => i.tag)).toEqual([TAG]);
    expect(fresh.inbounds[0]!.reality!.target).toBe('127.0.0.1:10400');
    expect(fresh.inbounds[0]!.scopeToken).toBe(rollout.expectedScope);
  });

  test('active once every held name is proven through the node and authenticated', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true });
    await prove(t, bindingId, listenerId, 'a.example');
    expect((await t.mutation(internal.sniRouter.advance, { bindingId })).state).toBe('converting');
    await prove(t, bindingId, listenerId, 'b.example');
    // The names alone are not enough: a name off the list must still get the default site.
    expect((await t.mutation(internal.sniRouter.advance, { bindingId })).state).toBe('converting');
    // Its through-node check alone: no member ever authenticates its random name.
    await t.mutation(internal.sniRouter.recordChecks, {
      results: [{ bindingId, listenerId, name: '*', ok: true }],
    });
    expect((await t.mutation(internal.sniRouter.advance, { bindingId })).state).toBe('active');
    expect((await bindingOf(t, bindingId))!.router!.state).toBe('active');
  });

  test('a conversion proves itself afresh: proofs of an earlier router never count', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true });
    // Both names proven; the fallback not yet, when the deadline passes.
    for (const n of ['a.example', 'b.example']) await prove(t, bindingId, listenerId, n);
    await t.run(async (ctx) => {
      const b = (await ctx.db.get(bindingId))!;
      await ctx.db.patch(bindingId, { router: { ...b.router!, deadline: Date.now() - 1 } });
    });
    // Reverted before it went active (the deadline), then written off.
    await t.mutation(internal.sniRouter.advance, { bindingId });
    await t.action(internal.sniRouter.revertWrite, { bindingId });
    expect((await bindingOf(t, bindingId))!.router).toBeUndefined();
    const left = await t.run((ctx) =>
      ctx.db
        .query('sniRouterProofs')
        .withIndex('by_binding', (q) => q.eq('bindingId', bindingId))
        .collect(),
    );
    expect(left).toEqual([]);
    // Converted again: nothing is proven until checked again.
    await t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true });
    expect((await t.mutation(internal.sniRouter.advance, { bindingId })).state).toBe('converting');
  });

  test('the deadline reverts it at once: target back, block out, the rest untouched', async () => {
    const { t, panel, bindingId } = await seed();
    await t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true });
    await t.run(async (ctx) => {
      const b = (await ctx.db.get(bindingId))!;
      await ctx.db.patch(bindingId, { router: { ...b.router!, deadline: Date.now() - 1 } });
    });
    expect((await t.mutation(internal.sniRouter.advance, { bindingId })).state).toBe('reverting');
    expect((await bindingOf(t, bindingId))!.router).toMatchObject({
      state: 'reverting',
      revertReason: 'deadline',
    });
    expect((await t.action(internal.sniRouter.revertWrite, { bindingId })).written).toBe(true);
    expect(panel.patches).toBe(2);
    expect(panel.config.inbounds.map((i: { tag: string }) => i.tag)).toEqual([TAG]);
    expect(panel.config.inbounds[0].streamSettings.realitySettings.target).toBe(
      'target.example:443',
    );
    expect(panel.config.outbounds).toEqual([{ protocol: 'freedom', tag: 'DIRECT' }]);
    expect(panel.config.routing).toBeUndefined();
    expect((await bindingOf(t, bindingId))!.router).toBeUndefined();
    expect((await audits(t, 'edge.sni.router.off')).length).toBe(1);
  });

  test('a node that did not come back after the write reverts it', async () => {
    const { t, bindingId } = await seed();
    await t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true });
    await t.run(async (ctx) => {
      const n = (await ctx.db.query('panelNodes').first())!;
      await ctx.db.patch(n._id, { online: false, observedAt: Date.now() + 1 });
    });
    await t.mutation(internal.sniRouter.advance, { bindingId });
    expect((await bindingOf(t, bindingId))!.router).toMatchObject({
      state: 'reverting',
      revertReason: 'node_not_back',
    });
  });
});

async function turnOn(t: T, bindingId: Id<'sniInboundBindings'>, listenerId: Id<'relayListeners'>) {
  await t.action(internal.sniRouter.convert, { bindingId, acknowledgeUnverified: true });
  for (const n of ['a.example', 'b.example']) await prove(t, bindingId, listenerId, n);
  // The fallback's random name is no member's: only its through-node check proves it.
  await t.mutation(internal.sniRouter.recordChecks, {
    results: [{ bindingId, listenerId, name: '*', ok: true }],
  });
  expect((await t.mutation(internal.sniRouter.advance, { bindingId })).state).toBe('active');
}

async function activeRouter() {
  const s = await seed();
  await turnOn(s.t, s.bindingId, s.listenerId);
  return s;
}

describe('turning it off from active', () => {
  test('the router stays while a node still offers a name only it serves', async () => {
    const { t, panel, bindingId, listenerId } = await activeRouter();
    const patches = panel.patches;
    // Both held names are router-only: the node's last one is never retired.
    await t.mutation(internal.sniRouter.beginRevert, {
      bindingId,
      reason: 'operator',
      routerOnly: ['a.example', 'b.example'],
    });
    const out = await t.mutation(internal.sniRouter.advance, { bindingId });
    expect(out).toMatchObject({ state: 'reverting', waiting: { offered: 1 } });
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.filter((n) => n.status === 'active')).toHaveLength(1);
    // Nothing written, even when asked: the target still points at the router.
    expect(await t.action(internal.sniRouter.revertWrite, { bindingId })).toEqual({
      written: false,
    });
    expect(panel.patches).toBe(patches);
    expect(panel.config.inbounds[0].streamSettings.realitySettings.target).toBe('127.0.0.1:10400');
  });

  test('a name only the router serves is never offered again while it turns off', async () => {
    const { t, bindingId, listenerId, edgeId } = await activeRouter();
    // A send the router landed: its receipts can still be confirmed after the turn-off starts.
    const sent = await t.action(internal.sniRollouts.start, { bindingId });
    expect(sent.phase).toBe('panel_confirmed');
    const rolloutId = sent.rolloutId!;
    await t.mutation(internal.sniRouter.beginRevert, {
      bindingId,
      reason: 'operator',
      routerOnly: ['b.example'],
    });
    expect(await t.mutation(internal.sniRouter.advance, { bindingId })).toMatchObject({
      state: 'reverting',
      waiting: { offered: 0, draining: 1 },
    });
    const statusOf = async (name: string) =>
      (await t.run((ctx) => ctx.db.get(listenerId)))!.tlsNames!.find((n) => n.name === name)
        ?.status;
    expect(await statusOf('b.example')).toBe('retired');
    // FCP's own test has nothing left to try here: its node check passed, but
    // the router that would serve it is going away.
    const pending = await t.run(async (ctx) => {
      const b = (await ctx.db.get(bindingId))!;
      const l = (await ctx.db.get(listenerId))!;
      return routerPending(ctx.db, b, l, ['a.example', 'b.example']);
    });
    expect(pending).toEqual([]);
    // A test that passes anyway (one started before, or a person's link) offers nothing.
    const c = await t.query(internal.sniRollouts.receiptContext, {
      rolloutId,
      edgeId,
      sni: 'b.example',
    });
    const receiptId = await t.mutation(internal.sniRollouts.recordReceipt, {
      rolloutId,
      generation: c.generation,
      relayId: c.relayId,
      listenerId: c.listenerId,
      edgeId,
      sni: c.sni,
      isWitness: c.isWitness,
      expectedToken: c.expectedToken,
      endpoint: c.binding.endpoint,
      listenerRevision: c.binding.listenerRevision,
      configHash: c.binding.configHash,
    });
    await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId });
    expect(await statusOf('b.example')).toBe('retired');
    // So once its drain is over the turn-off goes on, instead of draining it again.
    await t.run(async (ctx) => {
      const l = (await ctx.db.get(listenerId))!;
      await ctx.db.patch(listenerId, {
        tlsNames: l.tlsNames!.map((n) =>
          n.name === 'b.example' ? { ...n, drainUntil: Date.now() - 1 } : n,
        ),
      });
    });
    expect(await t.mutation(internal.sniRouter.advance, { bindingId })).toEqual({
      state: 'reverting',
    });
  });
});

describe('fallback', () => {
  test('a fallback that keeps failing on a node reverts the router', async () => {
    const { t, bindingId, listenerId } = await activeRouter();
    await t.run(async (ctx) => {
      const p = (await ctx.db
        .query('sniRouterProofs')
        .withIndex('by_binding_listener_name', (q) =>
          q.eq('bindingId', bindingId).eq('listenerId', listenerId).eq('name', '*'),
        )
        .unique())!;
      await ctx.db.patch(p._id, {
        through: 'failed',
        fails: 2,
        passes: 0,
        firstFailAt: Date.now() - RETIRE_AFTER_MS - 1,
      });
    });
    await t.mutation(internal.sniRouter.recordChecks, {
      results: [{ bindingId, listenerId, name: '*', ok: false, code: 'fallback_wrong_site' }],
    });
    expect((await audits(t, 'edge.sni.router.fallback_failed')).length).toBe(1);
    // The revert is scheduled (it re-checks names against the original site first).
    const jobs = await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect());
    expect(jobs.some((j) => j.name.includes('sniRouter') && j.name.includes('revert'))).toBe(true);
  });
});

describe('guard', () => {
  /** Noon UTC: not the default hour edges' new addresses wait for. */
  const NOON = Date.UTC(2026, 11, 1, 12, 10);
  const clock = (at: number) => vi.useFakeTimers({ now: at, toFake: ['Date'] });
  const cron = (t: T) => t.action(internal.sniRouterChecks.run, {});
  const guardOf = async (t: T, id: Id<'sniInboundBindings'>) =>
    (await bindingOf(t, id))!.router!.guard!;

  /** Every router of the profile active, its names settled, and the clock at noon. */
  async function guarded(opts: { twin?: boolean } = {}) {
    const s = await seed(opts);
    await turnOn(s.t, s.bindingId, s.listenerId);
    const bindings = [s.bindingId];
    if (opts.twin) {
      const twinListener = s.listenerIds.b as Id<'relayListeners'>;
      await adoptL4Edge(s.t, s.relayId, twinListener, { publish: true, ipv4: '203.0.113.77' });
      const { id } = await s.t.mutation(internal.sniFamilies.bind, {
        slug: 'fam',
        backendSlug: 'panel-a',
        inboundTag: TWIN.tag,
      });
      bindings.push(id as Id<'sniInboundBindings'>);
      await turnOn(s.t, bindings[1]!, twinListener);
    }
    for (const bindingId of bindings) await s.t.action(internal.sniRollouts.start, { bindingId });
    dns.answers = {};
    clock(NOON);
    // Whatever was still owed from setting up goes in now, so each test starts settled.
    await s.t.action(internal.sniRollouts.refreshGuards, { bindingIds: bindings });
    return { ...s, bindings, patches: s.panel.patches };
  }
  const moveEdge = (t: T, edgeId: Id<'edges'>, v4: string) =>
    t.run(async (ctx) => {
      const e = (await ctx.db.get(edgeId))!;
      await ctx.db.patch(edgeId, { addresses: { ...e.addresses, v4 } });
    });
  const finalRules = (panel: Panel, tag: string) =>
    JSON.stringify(
      panel.config.outbounds.find((o: { tag: string }) => o.tag === `fcpsni-${tag}-direct`).settings
        .finalRules,
    );

  test("a node's new address is written at once, names unchanged", async () => {
    const { t, panel, bindingId, patches } = await guarded();
    await t.run(async (ctx) => {
      const n = (await ctx.db.query('panelNodes').first())!;
      await ctx.db.patch(n._id, { address: '203.0.113.50' });
    });
    // Nothing changed for a names rollout.
    expect((await t.action(internal.sniRollouts.start, { bindingId })).phase).toBe(
      'nothing_to_change',
    );
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
    expect(await guardOf(t, bindingId)).toContain('203.0.113.50');
    expect(finalRules(panel, TAG)).toContain('203.0.113.50');
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
  });

  test("an edge's new address waits for the operator's hour; one that left is no write", async () => {
    const { t, panel, bindingId, edgeId, patches } = await guarded();
    const before = await guardOf(t, bindingId);
    await moveEdge(t, edgeId, '203.0.113.60');
    await cron(t);
    expect(panel.patches).toBe(patches);
    await t.mutation(internal.sniFamilies.patchConfig, { patch: { routerGuardHourUtc: 12 } });
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
    const after = await guardOf(t, bindingId);
    expect(after).toContain('203.0.113.60');
    // The write dropped the address the edge had before.
    expect(before.every((a) => after.includes(a))).toBe(false);

    await t.run((ctx) => ctx.db.patch(edgeId, { addresses: {} }));
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
  });

  test('a listed site that answers at an edge has it written at once', async () => {
    const { t, panel, bindingId, edgeId, patches } = await guarded();
    await moveEdge(t, edgeId, '203.0.113.60');
    dns.answers = { 'b.example': ['198.51.100.9', '203.0.113.60'] };
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
    expect(await guardOf(t, bindingId)).toContain('203.0.113.60');
  });

  test('every router of the profile goes into one write, each with its own rollout', async () => {
    const { t, panel, bindings, edgeId, patches } = await guarded({ twin: true });
    await t.mutation(internal.sniFamilies.patchConfig, { patch: { routerGuardHourUtc: 12 } });
    await moveEdge(t, edgeId, '203.0.113.60');
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
    for (const tag of [TAG, TWIN.tag]) expect(finalRules(panel, tag)).toContain('203.0.113.60');
    const rollouts = await t.run((ctx) => ctx.db.query('sniRollouts').collect());
    const latest = bindings.map((id) => rollouts.filter((r) => r.bindingId === id).at(-1)!);
    expect(latest.map((r) => r.phase)).toEqual(['panel_confirmed', 'panel_confirmed']);
    expect(latest[0]!.opId).toBe(latest[1]!.opId);
    for (const id of bindings) expect(await guardOf(t, id)).toContain('203.0.113.60');
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
  });

  test('a router that cannot be written holds no other back', async () => {
    const { t, panel, bindings, edgeId, patches } = await guarded({ twin: true });
    await t.mutation(internal.sniFamilies.patchConfig, { patch: { routerGuardHourUtc: 12 } });
    await moveEdge(t, edgeId, '203.0.113.60');
    await t.run(async (ctx) => {
      const b = (await ctx.db.get(bindings[1]!))!;
      const { _id, _creationTime, ...fam } = (await ctx.db.get(b.familyId))!;
      const off = await ctx.db.insert('sniFamilies', { ...fam, slug: 'off', enabled: false });
      await ctx.db.patch(b._id, { familyId: off });
    });
    await cron(t);
    expect(panel.patches).toBe(patches + 1);
    expect(await guardOf(t, bindings[0]!)).toContain('203.0.113.60');
    expect(await guardOf(t, bindings[1]!)).not.toContain('203.0.113.60');
  });
});

describe('site networks', () => {
  test("a re-qualified name's new networks reach the entries members get", async () => {
    const { t, listenerId } = await activeRouter();
    const net = await t.run((ctx) =>
      ctx.db.insert('edgeNetworks', {
        slug: 'net-a',
        label: 'Net A',
        asns: [],
        announced: { v4: [], v6: [] },
        manualPrefixes: ['192.0.2.0/24'],
        prefixes: { v4: ['192.0.2.0/24'], v6: [] },
        updatedAt: Date.now(),
      } as never),
    );
    const row = (await t.run((ctx) =>
      ctx.db
        .query('sniNames')
        .withIndex('by_name', (q) => q.eq('name', 'a.example'))
        .unique(),
    ))!;
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: row._id,
      ok: true,
      tlsVersion: 'TLSv1.3',
      networks: [net],
    });
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'a.example')!.siteNetworks).toEqual([net]);
    // The name's sheet: where its own site lives and the fronts of its port
    // (this front's location has no network, so it is never off).
    const detail = await t.query(internal.sniFamilies.detail, { slug: 'fam' });
    expect(detail.names.find((n) => n.name === 'a.example')!.site).toEqual({
      networks: ['Net A'],
      fronts: 1,
      offNetwork: 0,
    });
  });

  test('"Allow off-network" on a router list reaches the entries members get, and back', async () => {
    const { t, listenerId } = await activeRouter();
    await t.mutation(internal.sniFamilies.setUseAnyway, {
      slug: 'fam',
      names: ['a.example'],
      on: true,
      reason: 'Works from inside',
    });
    let l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'a.example')!.offNetworkOk).toBe(true);
    expect(l.tlsNames!.find((n) => n.name === 'b.example')!.offNetworkOk).toBeUndefined();
    const detail = await t.query(internal.sniFamilies.detail, { slug: 'fam' });
    expect(detail.names.find((n) => n.name === 'a.example')!.useAnyway).toMatchObject({
      reason: 'Works from inside',
    });
    await t.mutation(internal.sniFamilies.setUseAnyway, {
      slug: 'fam',
      names: ['a.example'],
      on: false,
    });
    l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'a.example')!.offNetworkOk).toBeUndefined();
  });

  test("moving a port's names into the list it was moved to keeps them on that port", async () => {
    // The switch-on flow: the port is bound to the router list first, then the
    // names it hands out move from their old list. They are the port's list's
    // now: the move's drain is for the old list's ports, never this one.
    const { t, listenerId } = await seed();
    await t.mutation(internal.sniFamilies.create, {
      slug: 'old',
      label: 'Old',
      targetAddress: 'target.example',
      targetPort: 443,
    });
    await t.mutation(internal.sniFamilies.importNames, { slug: 'old', lines: ['c.example'] });
    await t.run(async (ctx) => {
      const l = (await ctx.db.get(listenerId))!;
      await ctx.db.patch(listenerId, {
        tlsNames: [...(l.tlsNames ?? []), { name: 'c.example', status: 'active' as const }],
      });
    });
    const out = await t.mutation(internal.sniFamilies.moveNames, {
      slug: 'old',
      to: 'fam',
      names: ['c.example'],
    });
    expect(out.count).toBe(1);
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'c.example')!.status).toBe('active');
  });

  test('a router list takes no network: its SNIs are judged per front', async () => {
    const { t } = await seed();
    await t.run((ctx) =>
      ctx.db.insert('edgeNetworks', {
        slug: 'net-a',
        label: 'Net A',
        asns: [],
        announced: { v4: [], v6: [] },
        manualPrefixes: ['192.0.2.0/24'],
        prefixes: { v4: ['192.0.2.0/24'], v6: [] },
        updatedAt: Date.now(),
      } as never),
    );
    await expect(
      t.mutation(internal.sniFamilies.create, {
        slug: 'r2',
        label: 'R2',
        targetAddress: 'target.example',
        targetPort: 443,
        targetKind: 'sni-router',
        network: 'net-a',
      }),
    ).rejects.toThrow(/router_no_network/);
    await expect(
      t.mutation(internal.sniFamilies.update, { slug: 'fam', network: 'net-a' }),
    ).rejects.toThrow(/router_no_network/);
    // A list with one cover site keeps no `site` on its rows.
    await t.mutation(internal.sniFamilies.create, {
      slug: 'plain',
      label: 'Plain',
      targetAddress: 'target.example',
      targetPort: 443,
    });
    await t.mutation(internal.sniFamilies.importNames, { slug: 'plain', lines: ['p.example'] });
    const plain = await t.query(internal.sniFamilies.detail, { slug: 'plain' });
    expect(plain.names[0]!.site).toBeNull();
  });
});

describe('proof per node', () => {
  test('repeated through failures retire the name on that node, never its last', async () => {
    const { t, bindingId, listenerId } = await activeRouter();
    // Two failures already, the first over thirty minutes ago.
    await t.run(async (ctx) => {
      const p = (await ctx.db
        .query('sniRouterProofs')
        .withIndex('by_binding_listener_name', (q) =>
          q.eq('bindingId', bindingId).eq('listenerId', listenerId).eq('name', 'b.example'),
        )
        .unique())!;
      await ctx.db.patch(p._id, {
        through: 'failed',
        fails: 2,
        passes: 0,
        firstFailAt: Date.now() - RETIRE_AFTER_MS - 1,
      });
    });
    const out = await t.mutation(internal.sniRouter.recordChecks, {
      results: [{ bindingId, listenerId, name: 'b.example', ok: false, code: 'q_cert' }],
    });
    expect(out.retired).toBe(1);
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'b.example')!.status).toBe('retired');
    expect(l.tlsNames!.find((n) => n.name === 'a.example')!.status).toBe('active');
    expect((await audits(t, 'edge.sni.router.name_retired')).length).toBe(1);
    // The last name of the node is never taken.
    await t.run(async (ctx) => {
      const p = (await ctx.db
        .query('sniRouterProofs')
        .withIndex('by_binding_listener_name', (q) =>
          q.eq('bindingId', bindingId).eq('listenerId', listenerId).eq('name', 'a.example'),
        )
        .unique())!;
      await ctx.db.patch(p._id, {
        through: 'failed',
        fails: 2,
        passes: 0,
        firstFailAt: Date.now() - RETIRE_AFTER_MS - 1,
      });
    });
    expect(
      (
        await t.mutation(internal.sniRouter.recordChecks, {
          results: [{ bindingId, listenerId, name: 'a.example', ok: false }],
        })
      ).retired,
    ).toBe(0);
  });
});

describe('receipts and scope', () => {
  async function landed(t: T, panel: Panel, bindingId: Id<'sniInboundBindings'>) {
    const out = await t.action(internal.sniRollouts.start, { bindingId });
    expect(out.phase).toBe('panel_confirmed');
    return out.rolloutId!;
  }
  async function receipt(t: T, rolloutId: Id<'sniRollouts'>, edgeId: Id<'edges'>) {
    const c = await t.query(internal.sniRollouts.receiptContext, { rolloutId, edgeId });
    return t.mutation(internal.sniRollouts.recordReceipt, {
      rolloutId,
      generation: c.generation,
      relayId: c.relayId,
      listenerId: c.listenerId,
      edgeId,
      sni: c.sni,
      isWitness: c.isWitness,
      expectedToken: c.expectedToken,
      endpoint: c.binding.endpoint,
      listenerRevision: c.binding.listenerRevision,
      configHash: c.binding.configHash,
    });
  }

  test('a write elsewhere on the profile leaves a pending receipt valid', async () => {
    const { t, panel, serverId, bindingId, edgeId } = await seed({ router: false });
    const rolloutId = await landed(t, panel, bindingId);
    const receiptId = await receipt(t, rolloutId, edgeId);
    // An egress-like write: new outbounds and a log change, the transport untouched.
    panel.config = {
      ...panel.config,
      log: { loglevel: 'warning' },
      outbounds: [...panel.config.outbounds, { protocol: 'blackhole', tag: 'fcpdrop' }],
    };
    const before = (await t.run((ctx) => ctx.db.query('panelProfiles').first()))!.changeToken;
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    expect((await t.run((ctx) => ctx.db.query('panelProfiles').first()))!.changeToken).not.toBe(
      before,
    );
    const out = await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId });
    expect(out.ok).toBe(true);
  });

  test('an edit of the transport itself voids it; Re-prove issues fresh receipts without a write', async () => {
    const { t, panel, serverId, bindingId, edgeId } = await seed({ router: false });
    const rolloutId = await landed(t, panel, bindingId);
    const receiptId = await receipt(t, rolloutId, edgeId);
    panel.config.inbounds[0].streamSettings.realitySettings.shortIds = ['00112233deadbeef'];
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    await expect(t.mutation(internal.sniRollouts.confirmReceipt, { receiptId })).rejects.toThrow(
      /profile_moved/,
    );
    const patches = panel.patches;
    const re = await t.mutation(internal.sniRouter.reprove, { bindingId });
    expect(re.already).toBe(false);
    expect(panel.patches).toBe(patches);
    const fresh = await receipt(t, re.rolloutId, edgeId);
    expect((await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: fresh })).ok).toBe(
      true,
    );
    expect((await audits(t, 'edge.sni.reprove')).length).toBe(1);
  });
});
