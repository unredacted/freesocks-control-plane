/// <reference types="vite/client" />
/**
 * Where a preferred name stands (docs/edges.md "Names for the member's
 * country"), end to end: "No room" only when the name really does not fit;
 * otherwise the step still missing (to send, waiting for a test, no fronted
 * node), then offered. And the sample render tells a mode with ports but no
 * fronted node from one with no port at all.
 *
 * Fixtures use RFC 5737 addresses and `*.example` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { inboundsOfMode, keysOnNode } from './sniPreview';
import {
  FIXTURE_CONFIG_PROFILE as PROFILE,
  FIXTURE_INBOUND as INBOUND,
  adoptL4Edge,
  insertPanelServer,
  markBackendSetUp,
  realityListener,
  registerRelay,
} from './lib/edges/testing/fixtures';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;
const TAG = 'VLESS_RELAY_A';

beforeEach(() => {
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

interface Panel {
  names: string[];
  node: { lastStatusChange: string };
  patches: number;
  /** Profile reads answer 500 from the next PATCH on, until cleared (the run's own look fails). */
  failReadsAfterPatch: boolean;
  failReads: boolean;
}

function installPanel(): Panel {
  const panel: Panel = {
    names: ['a.example', 'b.example'],
    node: { lastStatusChange: 't0' },
    patches: 0,
    failReadsAfterPatch: false,
    failReads: false,
  };
  const config = () => ({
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
            serverNames: panel.names,
            privateKey: 'PRIVATE_KEY_VALUE',
            shortIds: ['deadbeef00112233'],
          },
        },
      },
    ],
  });
  const json = (o: unknown) =>
    new Response(JSON.stringify({ response: o }), {
      headers: { 'content-type': 'application/json' },
    });
  const profile = () => ({
    uuid: PROFILE,
    name: 'Default',
    config: config(),
    inbounds: [{ uuid: INBOUND, tag: TAG }],
  });
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL, init: RequestInit = {}) => {
      const path = new URL(typeof input === 'string' ? input : input.toString()).pathname;
      if ((init.method ?? 'GET').toUpperCase() === 'PATCH') {
        const body = JSON.parse(init.body as string);
        panel.names = body.config.inbounds[0].streamSettings.realitySettings.serverNames;
        panel.patches++;
        if (panel.failReadsAfterPatch) panel.failReads = true;
        return json({});
      }
      if (panel.failReads && path.startsWith('/api/config-profiles'))
        return new Response('', { status: 500 });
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
              activeInbounds: [{ uuid: INBOUND, tag: TAG }],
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

async function seed(familyNames = ['fresh-1.example', 'fresh-2.example']) {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  const panel = installPanel();
  await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  await markBackendSetUp(t, serverId);
  await t.mutation(internal.sniFamilies.patchConfig, { patch: { enabled: true } });
  const { relayId, listenerIds } = await registerRelay(t, { listeners: [realityListener()] });
  const listenerId = listenerIds.a as Id<'relayListeners'>;
  const { edgeId } = await adoptL4Edge(t, relayId, listenerId, { publish: true });
  await t.mutation(internal.sniFamilies.create, {
    slug: 'fam',
    label: 'Fam',
    targetAddress: 'target.example',
    targetPort: 443,
  });
  await t.mutation(internal.sniFamilies.importNames, { slug: 'fam', lines: familyNames });
  // Qualified against the target.
  for (const n of (await t.query(internal.sniFamilies.dueForQualification, {})).names)
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: n.id,
      ok: true,
      tlsVersion: 'TLSv1.3',
    });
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
    edgeId: edgeId as Id<'edges'>,
    bindingId: id as Id<'sniInboundBindings'>,
  };
}

const activeNames = async (t: T, listenerId: Id<'relayListeners'>) =>
  ((await t.run((ctx) => ctx.db.get(listenerId)))!.tlsNames ?? [])
    .filter((n) => n.status === 'active')
    .map((n) => n.name);

/** Issue a receipt without building the link (the link builder has its own suite). */
async function receipt(t: T, rolloutId: Id<'sniRollouts'>, edgeId: Id<'edges'>, sni?: string) {
  const c = await t.query(internal.sniRollouts.receiptContext, { rolloutId, edgeId, sni });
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
  return { receiptId, ...c };
}

const stateOf = async (t: T, name: string) =>
  (await t.query(internal.sniPreferences.view, { country: 'CN' })).names.find(
    (n) => n.name === name,
  )!.state;

describe('preference states', () => {
  test('to send, then waiting for a test, then offered; never "No room" on the way', async () => {
    const { t, bindingId, edgeId } = await seed();
    await t.mutation(internal.sniPreferences.put, {
      country: 'CN',
      names: ['fresh-1.example'],
    });
    expect(await stateOf(t, 'fresh-1.example')).toBe('to_send');
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    expect(await stateOf(t, 'fresh-1.example')).toBe('waiting_test');
    const rc = await receipt(t, rolloutId!, edgeId);
    await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: rc.receiptId });
    expect(await stateOf(t, 'fresh-1.example')).toBe('active');
  });

  test('on the node with no fronted node behind the port', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.mutation(internal.sniPreferences.put, {
      country: 'CN',
      names: ['fresh-1.example'],
    });
    await t.action(internal.sniRollouts.start, { bindingId });
    // The only node behind the port stops being fronted.
    await t.run((ctx) => ctx.db.patch(listenerId, { retired: true }));
    expect(await stateOf(t, 'fresh-1.example')).toBe('no_fronted_node');
  });

  test('a node that does not serve is no node: disabled listener, or its origin off', async () => {
    const { t, bindingId, listenerId, relayId, edgeId } = await seed();
    await t.mutation(internal.sniPreferences.put, {
      country: 'CN',
      names: ['fresh-1.example'],
    });
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    const rc = await receipt(t, rolloutId!, edgeId);
    await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: rc.receiptId });
    expect(await stateOf(t, 'fresh-1.example')).toBe('active');
    await t.run((ctx) => ctx.db.patch(listenerId, { enabled: false }));
    expect(await stateOf(t, 'fresh-1.example')).toBe('no_fronted_node');
    await t.run(async (ctx) => {
      await ctx.db.patch(listenerId, { enabled: true });
      await ctx.db.patch(relayId, { enabled: false });
    });
    expect(await stateOf(t, 'fresh-1.example')).toBe('no_fronted_node');
  });

  test('"No room" when the name is drained there for room', async () => {
    const { t, bindingId } = await seed();
    await t.mutation(internal.sniPreferences.put, {
      country: 'CN',
      names: ['fresh-2.example'],
    });
    await t.run(async (ctx) => {
      const row = (await ctx.db
        .query('sniNames')
        .withIndex('by_name', (q) => q.eq('name', 'fresh-2.example'))
        .first())!;
      await ctx.db.patch(row._id, { displacedOn: [{ bindingId, at: Date.now() }] });
    });
    expect(await stateOf(t, 'fresh-2.example')).toBe('waiting_room');
  });

  test('a list tied to no port is unusable, not waiting', async () => {
    const { t, bindingId } = await seed();
    await t.mutation(internal.sniFamilies.unbind, { bindingId });
    await t.mutation(internal.sniPreferences.put, {
      country: 'CN',
      names: ['fresh-1.example'],
    });
    expect(await stateOf(t, 'fresh-1.example')).toBe('unusable');
  });
});

describe('the sample render with no port shown', () => {
  test('ports with no fronted node are counted; with no port at all, none', async () => {
    const { t, listenerId } = await seed();
    const sample = () => t.query(internal.sniPreview.sample, {});
    expect((await sample()).ports.length).toBeGreaterThan(0);
    await t.run((ctx) => ctx.db.patch(listenerId, { retired: true }));
    const unfronted = await sample();
    expect(unfronted.ports).toEqual([]);
    expect(unfronted.unfrontedPorts).toBe(1);
    // A list asked for: its port, likewise.
    expect((await t.query(internal.sniPreview.sample, { list: 'fam' })).unfrontedPorts).toBe(1);
    // No REALITY port on the backend at all: plain "no port".
    await t.run(async (ctx) => {
      for (const p of await ctx.db.query('panelProfiles').collect()) await ctx.db.delete(p._id);
      for (const b of await ctx.db.query('sniInboundBindings').collect())
        await ctx.db.delete(b._id);
    });
    expect((await sample()).unfrontedPorts).toBe(0);
  });

  /** Two enabled modes: the default bound to a group without the port, the other to one with it. */
  async function twoModes(t: T, serverId: Id<'backendServers'>) {
    const WS = '33333333-3333-4333-8333-333333333333';
    const REALITY = '44444444-4444-4444-8444-444444444444';
    await t.run(async (ctx) => {
      const squad = (squadUuid: string, inboundUuids: string[]) =>
        ctx.db.insert('panelSquads', {
          backendServerId: serverId,
          squadUuid,
          name: squadUuid,
          inboundUuids,
          observedAt: Date.now(),
        });
      await squad(WS, ['55555555-5555-4555-8555-555555555555']);
      await squad(REALITY, [INBOUND]);
      const bind = (modeSlug: string, squadUuid: string) =>
        ctx.db.insert('modePlacements', {
          modeSlug,
          backend: 'remnawave',
          config: JSON.stringify({ squadUuids: [squadUuid] }),
          updatedAt: Date.now(),
        });
      await bind('freedom-ws', WS);
      await bind('privacy-reality', REALITY);
    });
    return { WS, REALITY };
  }

  test('no mode asked: a default with no port to show gives way to a mode that has one', async () => {
    const { t, serverId } = await seed();
    await twoModes(t, serverId);
    const s = await t.query(internal.sniPreview.sample, {});
    expect(s.mode?.slug).toBe('privacy-reality');
    expect(s.skippedDefault?.slug).toBe('freedom-ws');
    expect(s.modes.map((m) => [m.slug, m.ports])).toEqual([
      ['freedom-ws', false],
      ['privacy-reality', true],
    ]);
    expect(s.ports).toHaveLength(1);
    // A mode asked for is the mode shown, with or without a port.
    const asked = await t.query(internal.sniPreview.sample, { mode: 'freedom-ws' });
    expect(asked.mode?.slug).toBe('freedom-ws');
    expect(asked.skippedDefault).toBeNull();
    expect(asked.ports).toEqual([]);
  });

  test('a default whose only port presents a hostname of its own gives way too', async () => {
    const { t, serverId, listenerId } = await seed();
    await twoModes(t, serverId);
    // The default mode's group holds a WebSocket port: shown, with no SNI to hand out.
    await t.run(async (ctx) => {
      const { _id, _creationTime, realityTarget, ...reality } = (await ctx.db.get(listenerId))!;
      void _id;
      void _creationTime;
      void realityTarget;
      await ctx.db.insert('relayListeners', {
        ...reality,
        listenerKey: 'w',
        streamTransport: 'ws',
        security: 'tls',
        panelBinding: {
          ...reality.panelBinding!,
          inboundTag: 'WS_IN',
          configProfileInboundUuid: '55555555-5555-4555-8555-555555555555',
        },
      });
    });
    const s = await t.query(internal.sniPreview.sample, {});
    expect(s.mode?.slug).toBe('privacy-reality');
    expect(s.skippedDefault?.slug).toBe('freedom-ws');
    expect(s.modes.map((m) => [m.slug, m.ports])).toEqual([
      ['freedom-ws', false],
      ['privacy-reality', true],
    ]);
    // Asked for, the WebSocket port is still shown.
    const asked = await t.query(internal.sniPreview.sample, { mode: 'freedom-ws' });
    expect(asked.ports.map((p) => p.transportTag)).toEqual(['WS_IN']);
    // Published through an L4 address, the port hands out its own names: the default stays.
    await t.run(async (ctx) => {
      const ws = (await ctx.db.query('relayListeners').collect()).find(
        (l) => l.listenerKey === 'w',
      )!;
      const { _id, _creationTime, ...edge } = (await ctx.db.query('edges').first())!;
      void _id;
      void _creationTime;
      await ctx.db.insert('edges', { ...edge, listenerId: ws._id, name: `${edge.name}-w` });
    });
    const l4 = await t.query(internal.sniPreview.sample, {});
    expect(l4.mode?.slug).toBe('freedom-ws');
    expect(l4.skippedDefault).toBeNull();
    expect(l4.modes.map((m) => m.ports)).toEqual([true, true]);
  });

  test("each port says how many keys of the mode sit on its node (a count, never a member's)", async () => {
    const { t, serverId } = await seed();
    // Not counted yet: unknown, never zero.
    expect((await t.query(internal.sniPreview.sample, {})).ports[0]!.keys).toBeNull();
    const { WS, REALITY } = await twoModes(t, serverId);
    const counter = (counts: Record<string, number>) =>
      t.run(async (ctx) => {
        const value = JSON.stringify({ ...counts, initialized: true, runSeq: 1 });
        const row = await ctx.db
          .query('appState')
          .withIndex('by_key', (q) => q.eq('key', 'stats:nodeKeys'))
          .unique();
        if (row) await ctx.db.patch(row._id, { value });
        else await ctx.db.insert('appState', { key: 'stats:nodeKeys', value, updatedAt: 0 });
      });
    // Counted, and nobody has a key of this mode on the node: the sample is hypothetical.
    await counter({ [`${serverId}|${WS}|node-one`]: 4 });
    expect((await t.query(internal.sniPreview.sample, {})).ports[0]!.keys).toBe(0);
    // Only the mode's own groups count.
    await counter({ [`${serverId}|${WS}|node-one`]: 4, [`${serverId}|${REALITY}|node-one`]: 7 });
    expect((await t.query(internal.sniPreview.sample, {})).ports[0]!.keys).toBe(7);
  });

  test("a backup mode's groups choose the ports, and its keys are never counted as the mode's", async () => {
    const { t, serverId } = await seed();
    const { WS, REALITY } = await twoModes(t, serverId);
    // A Map does not cross t.run: read what is needed inside it.
    const facts = await t.run(async (ctx) => {
      const f = await inboundsOfMode(
        ctx.db,
        await ctx.db.query('panelSquads').collect(),
        'freedom-ws',
        'privacy-reality',
      );
      return { own: f.own, port: f.inbounds?.get(serverId)?.has(INBOUND) ?? false };
    });
    // The port of the backup mode's group is shown.
    expect(facts.port).toBe(true);
    // The keys counted are the mode's own groups' only.
    expect(facts.own).toEqual([WS]);
    const byNode = new Map([
      [
        'node-one',
        {
          total: 9,
          byGroup: [
            { groupUuid: REALITY, keys: 7 },
            { groupUuid: WS, keys: 2 },
          ],
        },
      ],
    ]);
    expect(keysOnNode(byNode, 'node-one', facts.own)).toBe(2);
    expect(keysOnNode(byNode, 'node-one', [])).toBe(9);
    expect(keysOnNode(byNode, 'node-two', facts.own)).toBe(0);
    expect(keysOnNode(null, 'node-one', facts.own)).toBeNull();
  });
});
