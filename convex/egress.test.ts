/// <reference types="vite/client" />
/**
 * Egress routes (convex/egress.ts): staged per backend, Freedom only, written
 * through the backend-write ledger with the logging posture, never sent once
 * the revision it was planned at moved, and stripped from every profile FCP
 * wrote it to.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { jsonRes, mockFetch } from './lib/edges/testing/mockFetch';
import { PRIVACY_XRAY_LOG, profilePosture } from './lib/backends/remnawave';
import {
  EGRESS_OUT_SOCKS,
  EGRESS_OUT_WARP,
  EGRESS_RULE_ROUTE,
  carriesEgress,
} from './lib/backend/egressRoute';
import { EGRESS_WARP_PORT } from './lib/egressConfig';
import { bootstrapEgressFor } from './egress';

const modules = import.meta.glob('./**/*.*s');
type T = ReturnType<typeof convexTest>;

const PANEL = 'https://panel.test';
const sniff = { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true };

/** A profile as FCP builds it, logging already off: only egress can change it. */
const profileConfig = () => ({
  log: { ...PRIVACY_XRAY_LOG },
  policy: { levels: { '0': { statsUserOnline: false } } },
  inbounds: [
    { tag: 'FREEDOM_WS', protocol: 'vless', sniffing: sniff },
    { tag: 'PRIVACY_REALITY', protocol: 'vless', sniffing: sniff },
  ],
  outbounds: [
    { protocol: 'freedom', tag: 'DIRECT', settings: { domainStrategy: 'UseIPv4v6' } },
    { protocol: 'blackhole', tag: 'BLOCK' },
  ],
});

function fakePanel(profiles: { uuid: string; name: string; config: unknown }[]) {
  const patches: string[] = [];
  const stub = mockFetch((call) => {
    if (call.method === 'GET' && call.path === '/api/config-profiles')
      return jsonRes({ response: { configProfiles: profiles } });
    const one = /^\/api\/config-profiles\/([^/]+)$/.exec(call.path);
    if (call.method === 'GET' && one) {
      const p = profiles.find((x) => x.uuid === one[1]);
      return p ? jsonRes({ response: p }) : jsonRes({ message: 'not found' }, 404);
    }
    if (call.method === 'PATCH' && call.path === '/api/config-profiles') {
      const body = call.body as { uuid: string; config: unknown };
      profiles.find((x) => x.uuid === body.uuid)!.config = body.config;
      patches.push(body.uuid);
      return jsonRes({ response: profiles.find((x) => x.uuid === body.uuid) });
    }
    if (call.method === 'GET' && call.path === '/api/nodes')
      return jsonRes({
        response: [{ uuid: 'n-1', name: 'node-one', isDisabled: false, lastStatusChange: 't0' }],
      });
    return jsonRes({ message: 'not found' }, 404);
  });
  return Object.assign(stub, { patches });
}

/** A backend FCP set up (one Freedom and one Privacy transport), server changes on. */
async function managed(t: T, opts: { manage?: boolean } = {}) {
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  const sid = await t.run(async (ctx) => {
    const now = Date.now();
    const sid = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'rw-a',
      slug: 'rw-a',
      config: { type: 'remnawave', baseUrl: PANEL, apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: now,
    });
    const mode = (slug: string, tag: string, uuid: string) => ({
      slug,
      name: tag,
      shape: { transport: 'ws' as const, fronting: 'edge-l7' as const },
      acceptProxyProtocol: false,
      tag,
      placement: 'bound' as const,
      family: 'none' as const,
      transport: { uuid, port: 10000 },
    });
    await ctx.db.insert('panelSetups', {
      backendServerId: sid,
      desired: '{}',
      desiredHash: 'fixture',
      generation: 1,
      state: 'ready',
      profileName: 'FreeSocks-Config',
      profileUuid: 'p-1',
      modes: [
        mode('freedom-ws', 'FREEDOM_WS', 'in-free'),
        mode('privacy-reality', 'PRIVACY_REALITY', 'in-priv'),
      ],
      templates: [],
      originDns: null,
      adopted: false,
      gateVersion: 0,
      createdAt: now,
      updatedAt: now,
    });
    await ctx.db.insert('panelProfiles', {
      backendServerId: sid,
      profileUuid: 'p-1',
      name: 'FreeSocks-Config',
      shapeHash: 'shape',
      changeToken: 'cached',
      digestKeyId: 'k',
      inbounds: [],
      observedAt: now,
    });
    return sid;
  });
  if (opts.manage !== false)
    await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  return sid;
}

/** A panel node on the profile, serving the given transports. */
async function panelNode(t: T, sid: Id<'backendServers'>, uuid: string, inbounds: string[]) {
  await t.run((ctx) =>
    ctx.db.insert('panelNodes', {
      backendServerId: sid,
      nodeUuid: uuid,
      name: `node-${uuid}`,
      online: true,
      isDisabled: false,
      usersOnline: 0,
      configProfileUuid: 'p-1',
      activeInboundUuids: inbounds,
      tags: [],
      observedAt: Date.now(),
    }),
  );
}

/** An enrolled, role-run node intent (minimal). */
async function roleNode(
  t: T,
  sid: Id<'backendServers'>,
  o: { nodeUuid: string; mode: string; adopted?: boolean },
) {
  return t.run((ctx) => {
    const now = Date.now();
    return ctx.db.insert('panelNodeIntents', {
      backendServerId: sid,
      name: `node-${o.nodeUuid}`,
      label: o.nodeUuid,
      mode: o.mode,
      contractVersion: 2,
      generation: 1,
      desiredHash: 'h',
      state: 'ready',
      nodeUuid: o.nodeUuid,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.10' },
        capabilities: { caddy: false, ipv6: false },
        at: now,
      },
      settings: { originHostnameSource: 'none', publishV6: false, nodePort: 2222 },
      machineRevision: 3,
      appliedRevision: 3,
      activation: { stage: 'live', evidence: [] },
      delivery: {
        disposition: 'live',
        acceptingAssignments: true,
        exposure: { everLive: true, hosts: [], mirrors: 0, testCredentials: 0, dns: 0 },
      },
      origin: { dns: 'none' },
      ...(o.adopted ? { adopted: { at: now, externallyFronted: false } } : {}),
      registeredAt: now,
      updatedAt: now,
    });
  });
}

const setState = (
  t: T,
  sid: Id<'backendServers'>,
  state: 'off' | 'provision' | 'active',
  acknowledgeUnverified?: boolean,
) =>
  t.mutation(internal.egress.setBackendState, {
    backendServerId: sid,
    state,
    acknowledgeUnverified,
  });

const codeOf = async (p: Promise<unknown>) => {
  try {
    await p;
    return null;
  } catch (err) {
    return (err as { data?: { code?: string } }).data?.code ?? String(err);
  }
};

// A state change schedules a run at once; held still here, so each test runs it
// when it means to (convex-test fires scheduled functions on timers).
beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('egress staging', () => {
  test('nothing changes while server changes are off', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t, { manage: false });
    expect(await codeOf(setState(t, sid, 'provision'))).toBe('servers.manage_disabled');
    expect(await codeOf(t.mutation(internal.egress.patchConfig, { dropQuic: false }))).toBe(
      'servers.manage_disabled',
    );
  });

  test('provisioning hands WARP only to role-run Freedom nodes', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    const free = await roleNode(t, sid, { nodeUuid: 'n-1', mode: 'freedom-ws' });
    const priv = await roleNode(t, sid, { nodeUuid: 'n-2', mode: 'privacy-reality' });
    const adopted = await roleNode(t, sid, { nodeUuid: 'n-3', mode: 'freedom-ws', adopted: true });
    const egressOf = (id: Id<'panelNodeIntents'>) =>
      t.run(async (ctx) => bootstrapEgressFor(ctx, (await ctx.db.get(id))!));

    expect(await egressOf(free)).toBeNull();
    await setState(t, sid, 'provision');
    expect(await egressOf(free)).toEqual({ warp: { port: EGRESS_WARP_PORT } });
    expect(await egressOf(priv)).toBeNull();
    expect(await egressOf(adopted)).toBeNull();
  });

  test('a Privacy-mode node that serves a Freedom transport gets WARP and counts once ready', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    // Like an adopted direct node handed to the role: its own mode is
    // Privacy, but its panel node still serves the Freedom transport.
    const priv = await roleNode(t, sid, { nodeUuid: 'n-2', mode: 'privacy-reality' });
    await panelNode(t, sid, 'n-2', ['in-priv', 'in-free']);
    await setState(t, sid, 'provision');
    const answer = await t.run(async (ctx) => bootstrapEgressFor(ctx, (await ctx.db.get(priv))!));
    expect(answer).toEqual({ warp: { port: EGRESS_WARP_PORT } });

    // Readiness counts it; once the role reports WARP, routing can go on.
    const view = async () =>
      (await t.query(internal.egress.view, {})).backends.find((b) => b.id === sid)!;
    expect((await view()).nodes).toEqual([
      expect.objectContaining({ name: 'node-n-2', state: 'waiting' }),
    ]);
    expect(await codeOf(setState(t, sid, 'active'))).toBe('egress.not_ready');
    await t.mutation(internal.nodeIntents.applied, {
      intentId: priv,
      appliedRevision: 3,
      nodeStarted: true,
      egressWarp: { ready: true, port: EGRESS_WARP_PORT },
    });
    expect(await setState(t, sid, 'active')).toMatchObject({ state: 'active' });

    // The same node no longer serving the Freedom transport needs no WARP.
    await t.run(async (ctx) => {
      const n = await ctx.db
        .query('panelNodes')
        .withIndex('by_server_uuid', (q) => q.eq('backendServerId', sid).eq('nodeUuid', 'n-2'))
        .unique();
      await ctx.db.patch(n!._id, { activeInboundUuids: ['in-priv'] });
    });
    expect(
      await t.run(async (ctx) => bootstrapEgressFor(ctx, (await ctx.db.get(priv))!)),
    ).toBeNull();
  });

  test('activation waits for every role-run Freedom node, and asks about the others', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    const free = await roleNode(t, sid, { nodeUuid: 'n-1', mode: 'freedom-ws' });
    await panelNode(t, sid, 'n-1', ['in-free']);
    // A Privacy-only node needs no WARP.
    await panelNode(t, sid, 'n-2', ['in-priv']);
    // A node no role runs (not enrolled) can never report WARP.
    await panelNode(t, sid, 'n-9', ['in-free']);
    fakePanel([{ uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() }]);

    expect(await codeOf(setState(t, sid, 'active'))).toBe('egress.not_ready');
    await setState(t, sid, 'provision');
    expect(await codeOf(setState(t, sid, 'active'))).toBe('egress.not_ready');

    // The role reports WARP ready for the revision it applied.
    await t.mutation(internal.nodeIntents.applied, {
      intentId: free,
      appliedRevision: 3,
      nodeStarted: true,
      egressWarp: { ready: true, port: EGRESS_WARP_PORT },
    });
    expect(await codeOf(setState(t, sid, 'active'))).toBe('egress.unverified_nodes');
    // A report on the wrong port is not ready.
    await t.mutation(internal.nodeIntents.applied, {
      intentId: free,
      appliedRevision: 3,
      nodeStarted: true,
      egressWarp: { ready: true, port: 1080 },
    });
    expect(await codeOf(setState(t, sid, 'active', true))).toBe('egress.not_ready');
    // A later report without WARP clears the earlier one.
    await t.mutation(internal.nodeIntents.applied, {
      intentId: free,
      appliedRevision: 3,
      nodeStarted: true,
    });
    expect((await t.run((ctx) => ctx.db.get(free)))!.egressWarp).toBeUndefined();
    await t.mutation(internal.nodeIntents.applied, {
      intentId: free,
      appliedRevision: 3,
      nodeStarted: true,
      egressWarp: { ready: true, port: EGRESS_WARP_PORT },
    });
    expect(await setState(t, sid, 'active', true)).toMatchObject({ state: 'active' });

    const view = await t.query(internal.egress.view, {});
    const b = view.backends.find((x) => x.id === sid)!;
    expect(b.nodes.map((n) => [n.name, n.state])).toEqual([
      ['node-n-1', 'ready'],
      ['node-n-9', 'unverified'],
    ]);
  });

  test('the audit says what moved, never the sites', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    fakePanel([{ uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() }]);
    await t.mutation(internal.egress.patchConfig, { rules: ['domain:example.com'] });
    await setState(t, sid, 'provision');
    const rows = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .collect()
        .then((r) => r.filter((x) => x.action.startsWith('admin.egress'))),
    );
    expect(rows.map((r) => [r.action, r.payload])).toEqual([
      ['admin.egress.change', { changedKeys: ['rules'], revision: 1 }],
      ['admin.egress.backend', { from: 'off', to: 'provision', revision: 2 }],
    ]);
    expect(JSON.stringify(rows)).not.toContain('example.com');
  });

  test('a refused rule names its line and changes nothing', async () => {
    const t = convexTest(schema, modules);
    await managed(t);
    const err = await t
      .mutation(internal.egress.patchConfig, { rules: ['domain:ok.com', 'geosite:google', 'x'] })
      .catch((e: { data: unknown }) => e.data);
    expect(err).toMatchObject({
      code: 'egress.rules_invalid',
      data: { refused: [{ line: 2 }, { line: 3 }] },
    });
    expect((await t.query(internal.egress.view, {})).config.revision).toBe(0);
  });
});

describe('egress writes', () => {
  async function activeBackend(t: T) {
    const sid = await managed(t);
    await panelNode(t, sid, 'n-9', ['in-free']);
    await setState(t, sid, 'provision');
    await setState(t, sid, 'active', true);
    return sid;
  }

  test('an active backend gets the block in one ledger write, Freedom transports only', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    await activeBackend(t);
    const out = await t.action(internal.egress.run, {});
    expect(out.rows).toMatchObject([{ profileUuid: 'p-1', outcome: 'written' }]);
    expect(panel.patches).toEqual(['p-1']);
    const c = profiles[0]!.config as {
      routing: { rules: { ruleTag?: string; inboundTag?: string[] }[] };
    };
    expect(carriesEgress(c)).toBe(true);
    const route = c.routing.rules.find((r) => r.ruleTag === EGRESS_RULE_ROUTE)!;
    expect(route.inboundTag).toEqual(['FREEDOM_WS']);
    const [op] = await t.run((ctx) => ctx.db.query('panelOps').collect());
    expect(JSON.parse(op!.intent)).toMatchObject({ logging: true, egress: { revision: 2 } });
    expect(op!.claimKeys).toContain('profile:p-1');
    // Tracked, and a second run writes nothing.
    const [row] = await t.run((ctx) => ctx.db.query('egressProfiles').collect());
    expect(row).toMatchObject({ state: 'applied', carried: true, revision: 2 });
    expect((await t.action(internal.egress.run, {})).rows).toMatchObject([
      { outcome: 'unchanged' },
    ]);
    expect(panel.patches).toEqual(['p-1']);
  });

  /** Put the WARP proxy outbound back in the form FCP wrote before the flat one. */
  const nestSocks = (config: unknown) => {
    const socks = (config as { outbounds: { tag: string; settings: unknown }[] }).outbounds.find(
      (o) => o.tag === EGRESS_OUT_SOCKS,
    )!;
    socks.settings = { servers: [{ address: '127.0.0.1', port: EGRESS_WARP_PORT }] };
  };

  test('the hourly run moves a block in the old nested form to the flat one, once', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    await activeBackend(t);
    await t.action(internal.egress.run, {});
    const flat = JSON.stringify(profiles[0]!.config);
    nestSocks(profiles[0]!.config);

    // No setting changed and no revision moved: the cron alone picks it up.
    expect((await t.action(internal.egress.cronRun, {})).rows).toMatchObject([
      { outcome: 'written' },
    ]);
    expect(JSON.stringify(profiles[0]!.config)).toBe(flat);
    const [row] = await t.run((ctx) => ctx.db.query('egressProfiles').collect());
    expect(row).toMatchObject({ state: 'applied', carried: true });
    expect((await t.action(internal.egress.cronRun, {})).rows).toMatchObject([
      { outcome: 'unchanged' },
    ]);
    expect(panel.patches).toEqual(['p-1', 'p-1']);
  });

  test('a block in the old nested form is stripped when routing is turned off', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    fakePanel(profiles);
    const sid = await activeBackend(t);
    await t.action(internal.egress.run, {});
    nestSocks(profiles[0]!.config);
    await setState(t, sid, 'provision');
    await t.action(internal.egress.run, {});
    expect(profiles[0]!.config).toEqual(profileConfig());
    expect(await setState(t, sid, 'off')).toMatchObject({ state: 'off' });
  });

  test('a write planned at an older revision is never sent', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    await activeBackend(t);
    // The admin changes the sites between the plan and the send.
    const plan = await t.query(internal.egress.planRun, {});
    await t.mutation(internal.egress.patchConfig, { dropQuic: false });
    const preview = { desired: plan.targets[0]!.desired, owned: false, revision: plan.revision };
    const { opId } = await t.mutation(internal.backendWrites.requestLoggingPatch, {
      backendServerId: plan.targets[0]!.backendServerId,
      profileUuid: 'p-1',
      baseToken: await tokenOf(profiles[0]!.config),
      // The token the write WOULD leave: only the revision can stop it.
      expectedToken: await tokenOf(
        profilePosture(profiles[0]!.config, { desired: preview.desired, owned: false }).config,
      ),
      inboundUuids: {},
      egress: preview,
    });
    await t.action(internal.backendWrites.run, { opId });
    expect(panel.patches).toEqual([]);
    const op = await t.run((ctx) => ctx.db.get(opId));
    expect(op).toMatchObject({ request: 'rejected_pre_mutation' });

    // The same op at the current revision is sent.
    const fresh = await t.query(internal.egress.planRun, {});
    const again = await t.mutation(internal.backendWrites.requestLoggingPatch, {
      backendServerId: fresh.targets[0]!.backendServerId,
      profileUuid: 'p-1',
      baseToken: await tokenOf(profiles[0]!.config),
      expectedToken: await tokenOf(
        profilePosture(profiles[0]!.config, { desired: fresh.targets[0]!.desired, owned: false })
          .config,
      ),
      inboundUuids: {},
      egress: { desired: fresh.targets[0]!.desired, owned: false, revision: fresh.revision },
    });
    await t.action(internal.backendWrites.run, { opId: again.opId });
    expect(panel.patches).toEqual(['p-1']);
  });

  test('leaving active strips the block and only then lets WARP go', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    const sid = await activeBackend(t);
    await t.action(internal.egress.run, {});
    expect(carriesEgress(profiles[0]!.config)).toBe(true);

    await setState(t, sid, 'provision');
    expect(await codeOf(setState(t, sid, 'off'))).toBe('egress.still_routed');
    const [removing] = await t.run((ctx) => ctx.db.query('egressProfiles').collect());
    expect(removing!.state).toBe('removing');

    await t.action(internal.egress.run, {});
    expect(panel.patches).toEqual(['p-1', 'p-1']);
    expect(carriesEgress(profiles[0]!.config)).toBe(false);
    expect(
      (profiles[0]!.config as { outbounds: { tag: string }[] }).outbounds.map((o) => o.tag),
    ).not.toContain(EGRESS_OUT_WARP);
    expect(await t.run((ctx) => ctx.db.query('egressProfiles').collect())).toEqual([]);
    expect(await setState(t, sid, 'off')).toMatchObject({ state: 'off' });
  });

  test('a strip still reaches a backend that is no longer active', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    fakePanel(profiles);
    const sid = await activeBackend(t);
    await t.action(internal.egress.run, {});
    await setState(t, sid, 'provision');
    await t.run((ctx) => ctx.db.patch(sid, { isActive: false }));
    await t.action(internal.egress.run, {});
    expect(carriesEgress(profiles[0]!.config)).toBe(false);
  });

  test('a profile that cannot carry the block is refused and reported, never written', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      {
        uuid: 'p-1',
        name: 'FreeSocks-Config',
        config: { ...profileConfig(), observatory: { subjectSelector: ['DIRECT'] } } as unknown,
      },
    ];
    const panel = fakePanel(profiles);
    await activeBackend(t);
    const out = await t.action(internal.egress.run, {});
    expect(out.rows).toMatchObject([{ outcome: 'refused', reason: 'foreign_observatory' }]);
    expect(panel.patches).toEqual([]);
    const [row] = await t.run((ctx) => ctx.db.query('egressProfiles').collect());
    expect(row).toMatchObject({ state: 'refused', carried: false, reason: 'foreign_observatory' });
  });

  test('a write that lands while routing is turned off is still stripped', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const sid = await activeBackend(t);
    // The admin turns routing off WHILE the write is on the wire: the backend
    // takes it, but the run's own record of it is stale.
    let raced = false;
    mockFetch(async (call) => {
      if (call.method === 'PATCH' && call.path === '/api/config-profiles') {
        const body = call.body as { uuid: string; config: unknown };
        profiles[0]!.config = body.config;
        if (!raced) {
          raced = true;
          await setState(t, sid, 'provision');
        }
        return jsonRes({ response: profiles[0] });
      }
      const one = /^\/api\/config-profiles\/([^/]+)$/.exec(call.path);
      if (call.method === 'GET' && one) return jsonRes({ response: profiles[0] });
      if (call.method === 'GET' && call.path === '/api/nodes')
        return jsonRes({
          response: [{ uuid: 'n-1', name: 'node-one', isDisabled: false, lastStatusChange: 't0' }],
        });
      return jsonRes({ message: 'not found' }, 404);
    });
    await t.action(internal.egress.run, {});
    expect(raced).toBe(true);
    expect(carriesEgress(profiles[0]!.config)).toBe(true);
    // The obligation was recorded before the send, so the next run strips it.
    const [row] = await t.run((ctx) => ctx.db.query('egressProfiles').collect());
    expect(row!.state).toBe('removing');
    await t.action(internal.egress.run, {});
    expect(carriesEgress(profiles[0]!.config)).toBe(false);
    expect(await setState(t, sid, 'off')).toMatchObject({ state: 'off' });
  });

  test('a node that joins an active backend without WARP needs attention', async () => {
    const t = convexTest(schema, modules);
    fakePanel([{ uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() }]);
    const sid = await activeBackend(t);
    const view = async () =>
      (await t.query(internal.egress.view, {})).backends.find((b) => b.id === sid)!;
    // The node acknowledged at activation is not flagged.
    expect((await view()).attention).toEqual([]);
    await panelNode(t, sid, 'n-10', ['in-free']);
    expect((await view()).attention).toEqual(['node-n-10']);
  });

  test('the logging run leaves the egress block alone', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    await activeBackend(t);
    await t.action(internal.egress.run, {});
    // Logging turned back on by hand: the logging run fixes only that.
    (profiles[0]!.config as { log: unknown }).log = { loglevel: 'info' };
    const rec = await t.action(internal.backendServers.autoHardenLogging, {});
    expect(rec).toMatchObject({ profilesTurnedOff: 1 });
    expect(panel.patches).toEqual(['p-1', 'p-1']);
    expect(carriesEgress(profiles[0]!.config)).toBe(true);
  });
});

async function tokenOf(config: unknown): Promise<string> {
  const { changeToken } = await import('./lib/backend/digest');
  const { panelDigestKey } = await import('./lib/backend/key');
  return changeToken(config, (await panelDigestKey()).key);
}
