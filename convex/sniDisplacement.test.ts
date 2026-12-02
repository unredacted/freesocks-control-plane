/// <reference types="vite/client" />
/**
 * Making room for preferred names on a full transport (docs/edges.md "Names
 * for the member's country"): a drained name is marked so that no receipt,
 * not even a later witness, hands it out again while it drains; once its
 * drain ends the next rollout drops it and clears the mark.
 *
 * The plan that names what to drain is unit-tested (lib/edges/sni/
 * allowlistPreferred.test.ts); here the drain itself runs.
 *
 * Fixtures use RFC 5737 addresses and `*.example` names only.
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

describe('displacement', () => {
  test('a drained name is never handed out again by a receipt, and leaves once its drain ends', async () => {
    const { t, panel, bindingId, listenerId, edgeId } = await seed();
    const first = await t.action(internal.sniRollouts.start, { bindingId });
    const rc = await receipt(t, first.rolloutId!, edgeId);
    await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: rc.receiptId });
    expect(await activeNames(t, listenerId)).toContain('fresh-2.example');
    panel.node.lastStatusChange = 't1';
    await t.action(internal.backendWrites.reconcile, {});

    // A rollout makes room: fresh-2 starts its drain.
    const out = await t.mutation(internal.sniPreferences.displaceForRoom, {
      bindingId,
      names: ['fresh-2.example'],
    });
    expect(out).toMatchObject({ count: 1, listeners: 1 });
    expect(await activeNames(t, listenerId)).not.toContain('fresh-2.example');
    const row = async () =>
      (await t.run((ctx) =>
        ctx.db
          .query('sniNames')
          .withIndex('by_name', (q) => q.eq('name', 'fresh-2.example'))
          .first(),
      ))!;
    expect((await row()).displacedOn).toEqual([{ bindingId, at: expect.any(Number) }]);

    // A later rollout with a witness proves its generation: fresh-2 is on the
    // list (it is draining) but is not handed out again.
    await t.mutation(internal.sniFamilies.importNames, { slug: 'fam', lines: ['fresh-3.example'] });
    for (const n of (await t.query(internal.sniFamilies.dueForQualification, {})).names)
      await t.mutation(internal.sniFamilies.recordQualification, { id: n.id, ok: true });
    const second = await t.action(internal.sniRollouts.start, { bindingId });
    expect(panel.names).toContain('fresh-2.example');
    const rc2 = await receipt(t, second.rolloutId!, edgeId);
    expect(rc2.isWitness).toBe(true);
    await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: rc2.receiptId });
    const active = await activeNames(t, listenerId);
    expect(active).toContain('fresh-3.example');
    expect(active).not.toContain('fresh-2.example');

    // The drain ends: the next rollout drops it, and it is an ordinary name again.
    panel.node.lastStatusChange = 't2';
    await t.action(internal.backendWrites.reconcile, {});
    await t.run(async (ctx) => {
      const l = (await ctx.db.get(listenerId))!;
      await ctx.db.patch(listenerId, {
        tlsNames: l.tlsNames!.map((n) =>
          n.name === 'fresh-2.example' ? { ...n, drainUntil: Date.now() - 1 } : n,
        ),
      });
    });
    const p = await t.query(internal.sniRollouts.plan, { bindingId });
    expect(p.removed).toEqual(['fresh-2.example']);
    await t.action(internal.sniRollouts.start, { bindingId });
    expect(panel.names).not.toContain('fresh-2.example');
    expect((await row()).displacedOn).toBeUndefined();
    // And the audit row says how many, never which.
    const audit = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .filter((q) => q.eq(q.field('action'), 'edge.sni.names.displaced'))
        .first(),
    );
    expect(audit?.payload).toEqual({ slug: 'fam', count: 1, listeners: 1, skipped: 0 });
  });

  test("only the full transport's listeners drain; another transport of the family keeps the name", async () => {
    const { t, panel, bindingId, listenerId, edgeId } = await seed();
    const first = await t.action(internal.sniRollouts.start, { bindingId });
    const rc = await receipt(t, first.rolloutId!, edgeId);
    await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: rc.receiptId });
    panel.node.lastStatusChange = 't1';
    await t.action(internal.backendWrites.reconcile, {});
    // A listener of the same origin on another transport hands the name out too.
    const otherId = await t.run(async (ctx) => {
      const { _id: _i, _creationTime: _c, ...l } = (await ctx.db.get(listenerId))!;
      return ctx.db.insert('relayListeners', {
        ...l,
        listenerKey: 'z',
        panelBinding: { ...l.panelBinding!, configProfileInboundUuid: 'other-inbound' },
      });
    });
    await t.mutation(internal.sniPreferences.displaceForRoom, {
      bindingId,
      names: ['fresh-2.example'],
    });
    expect(await activeNames(t, listenerId)).not.toContain('fresh-2.example');
    expect(await activeNames(t, otherId)).toContain('fresh-2.example');
  });

  test("a listener's last name is kept, stays marked, and the next try drains it", async () => {
    const { t, panel, bindingId, listenerId, edgeId } = await seed();
    const first = await t.action(internal.sniRollouts.start, { bindingId });
    const rc = await receipt(t, first.rolloutId!, edgeId);
    await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: rc.receiptId });
    panel.node.lastStatusChange = 't1';
    await t.action(internal.backendWrites.reconcile, {});
    // fresh-2 is the listener's only active name.
    await t.mutation(internal.relayListeners.retireName, {
      id: listenerId,
      names: ['a.example', 'b.example', 'fresh-1.example'],
    });
    expect(await activeNames(t, listenerId)).toEqual(['fresh-2.example']);
    const drain = () =>
      t.mutation(internal.sniPreferences.displaceForRoom, {
        bindingId,
        names: ['fresh-2.example'],
      });
    expect(await drain()).toMatchObject({ count: 1, listeners: 0 });
    expect(await activeNames(t, listenerId)).toEqual(['fresh-2.example']);
    // Another name comes back: the retry drains it.
    await t.mutation(internal.relayListeners.reactivateName, {
      id: listenerId,
      names: ['a.example'],
    });
    expect(await drain()).toMatchObject({ count: 1, listeners: 1 });
    expect(await activeNames(t, listenerId)).toEqual(['a.example']);
  });

  test('without a preference nothing is named to drain', async () => {
    const { t, bindingId } = await seed();
    const p = await t.query(internal.sniRollouts.plan, { bindingId });
    expect(p.waiting).toEqual([]);
    expect(p.displace).toEqual([]);
  });
});
