/// <reference types="vite/client" />
/**
 * The node-local DNS resolver (convex/nodeResolver.ts): turned on per backend
 * only once every node reported the resolver ready (no acknowledgement for a
 * node no role runs), written through the backend-write ledger with the
 * logging posture, never sent once the revision it was planned at moved,
 * stripped from every profile FCP wrote it to, and a gate on machine
 * verification while on.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { jsonRes, mockFetch } from './lib/edges/testing/mockFetch';
import { PRIVACY_XRAY_LOG, profilePosture } from './lib/backends/remnawave';
import { RESOLVER_OUT, RESOLVER_RULE, carriesResolver } from './lib/backend/resolverRoute';
import { resolverGateFor } from './nodeResolver';
import { templateDnsFor } from './templateDns';
import { RESOLVER_DRAIN_MS } from './lib/resolverConfig';
import { shippedTemplateHashes } from './lib/backend/subscriptionTemplates';
import { TEMPLATE_DNS_DEFAULTS } from './lib/backend/subscriptionTemplates/dns';

const modules = import.meta.glob('./**/*.*s');
type T = ReturnType<typeof convexTest>;

const PANEL = 'https://panel.test';

/** A profile as FCP builds it, logging already off: only the resolver can change it. */
const profileConfig = (extra: Record<string, unknown> = {}) => ({
  log: { ...PRIVACY_XRAY_LOG },
  policy: { levels: { '0': { statsUserOnline: false } } },
  inbounds: [{ tag: 'PRIVACY_REALITY', protocol: 'vless' }],
  outbounds: [
    { protocol: 'freedom', tag: 'DIRECT', settings: { domainStrategy: 'UseIPv4v6' } },
    { protocol: 'blackhole', tag: 'BLOCK' },
  ],
  ...extra,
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

/** A backend FCP set up, server changes on. */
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
    await ctx.db.insert('panelSetups', {
      backendServerId: sid,
      desired: '{}',
      desiredHash: 'fixture',
      generation: 1,
      state: 'ready',
      profileName: 'FreeSocks-Config',
      profileUuid: 'p-1',
      modes: [
        {
          slug: 'privacy-reality',
          name: 'PRIVACY_REALITY',
          shape: { transport: 'ws' as const, fronting: 'edge-l7' as const },
          acceptProxyProtocol: false,
          tag: 'PRIVACY_REALITY',
          placement: 'bound' as const,
          family: 'none' as const,
          transport: { uuid: 'in-priv', port: 10000 },
        },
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

/** A panel node on the profile. */
async function panelNode(
  t: T,
  sid: Id<'backendServers'>,
  uuid: string,
  o: { disabled?: boolean } = {},
) {
  await t.run((ctx) =>
    ctx.db.insert('panelNodes', {
      backendServerId: sid,
      nodeUuid: uuid,
      name: `node-${uuid}`,
      online: true,
      isDisabled: !!o.disabled,
      usersOnline: 0,
      configProfileUuid: 'p-1',
      activeInboundUuids: ['in-priv'],
      tags: [],
      observedAt: Date.now(),
    }),
  );
}

/** An enrolled node intent (minimal), role-run unless adopted. */
async function roleNode(
  t: T,
  sid: Id<'backendServers'>,
  o: { nodeUuid: string; adopted?: boolean; applied?: number },
) {
  return t.run((ctx) => {
    const now = Date.now();
    return ctx.db.insert('panelNodeIntents', {
      backendServerId: sid,
      name: `node-${o.nodeUuid}`,
      label: o.nodeUuid,
      mode: 'privacy-reality',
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
      appliedRevision: o.applied ?? 3,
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

const report = (t: T, intentId: Id<'panelNodeIntents'>, r?: { ready: boolean; port: number }) =>
  t.mutation(internal.nodeIntents.applied, {
    intentId,
    appliedRevision: 3,
    nodeStarted: true,
    ...(r ? { nodeResolver: r } : {}),
  });

const setState = (t: T, sid: Id<'backendServers'>, state: 'off' | 'active') =>
  t.mutation(internal.nodeResolver.setBackendState, { backendServerId: sid, state });

const codeOf = async (p: Promise<unknown>) => {
  try {
    await p;
    return null;
  } catch (err) {
    return (err as { data?: { code?: string } }).data?.code ?? String(err);
  }
};

async function tokenOf(config: unknown): Promise<string> {
  const { changeToken } = await import('./lib/backend/digest');
  const { panelDigestKey } = await import('./lib/backend/key');
  return changeToken(config, (await panelDigestKey()).key);
}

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

describe('turning the node resolver on', () => {
  test('nothing changes while server changes are off', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t, { manage: false });
    expect(await codeOf(setState(t, sid, 'active'))).toBe('servers.manage_disabled');
  });

  test('waits for every node, refuses nodes no role runs, and reads only the current revision', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    const one = await roleNode(t, sid, { nodeUuid: 'n-1' });
    await panelNode(t, sid, 'n-1');
    // A disabled node is not counted.
    await panelNode(t, sid, 'n-off', { disabled: true });

    expect(await codeOf(setState(t, sid, 'active'))).toBe('resolver.not_ready');
    // Not ready, or on another port: still not ready.
    await report(t, one, { ready: false, port: 53 });
    expect(await codeOf(setState(t, sid, 'active'))).toBe('resolver.not_ready');
    await report(t, one, { ready: true, port: 5353 });
    expect(await codeOf(setState(t, sid, 'active'))).toBe('resolver.not_ready');

    // A node the role does not run (not enrolled) refuses it outright.
    await panelNode(t, sid, 'n-9');
    await report(t, one, { ready: true, port: 53 });
    expect(await codeOf(setState(t, sid, 'active'))).toBe('resolver.unverified_nodes');
    await t.run(async (ctx) => {
      const n = await ctx.db
        .query('panelNodes')
        .withIndex('by_server_uuid', (q) => q.eq('backendServerId', sid).eq('nodeUuid', 'n-9'))
        .unique();
      await ctx.db.delete(n!._id);
    });

    // A report without the resolver clears the earlier one.
    await report(t, one);
    expect((await t.run((ctx) => ctx.db.get(one)))!.nodeResolver).toBeUndefined();
    expect(await codeOf(setState(t, sid, 'active'))).toBe('resolver.not_ready');
    await report(t, one, { ready: true, port: 53 });
    expect(await setState(t, sid, 'active')).toMatchObject({ state: 'active', revision: 1 });

    // A machine revision the role has not applied yet: no longer counted ready.
    await t.run((ctx) => ctx.db.patch(one, { machineRevision: 4 }));
    const b = (await t.query(internal.nodeResolver.view, {})).backends.find((x) => x.id === sid)!;
    expect(b.nodes).toEqual([expect.objectContaining({ name: 'node-n-1', state: 'waiting' })]);
    expect(b.attention).toEqual(['node-n-1']);
  });

  test('an adopted node blocks it: the role cannot confirm a resolver there', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    await roleNode(t, sid, { nodeUuid: 'n-1', adopted: true });
    await panelNode(t, sid, 'n-1');
    expect(await codeOf(setState(t, sid, 'active'))).toBe('resolver.unverified_nodes');
    const b = (await t.query(internal.nodeResolver.view, {})).backends.find((x) => x.id === sid)!;
    expect(b.nodes).toEqual([
      expect.objectContaining({ name: 'node-n-1', state: 'unverified', reason: 'adopted' }),
    ]);
  });

  test('the audit says what moved', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    await setState(t, sid, 'active');
    await setState(t, sid, 'off');
    const rows = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .collect()
        .then((r) => r.filter((x) => x.action === 'admin.resolver.backend')),
    );
    expect(rows.map((r) => r.payload)).toEqual([
      { from: 'off', to: 'active', revision: 1 },
      { from: 'active', to: 'off', revision: 2 },
    ]);
  });
});

describe('the gate on machine verification', () => {
  test('asks for a confirmed resolver only while the backend is on', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    const one = await roleNode(t, sid, { nodeUuid: 'n-1' });
    const gate = () => t.run(async (ctx) => resolverGateFor(ctx, (await ctx.db.get(one))!));
    expect(await gate()).toBeNull();
    await setState(t, sid, 'active');
    expect(await gate()).toBe('servers.resolver_not_ready');
    await report(t, one, { ready: true, port: 53 });
    expect(await gate()).toBeNull();
    // An adopted node never passes it while on.
    const adopted = await roleNode(t, sid, { nodeUuid: 'n-2', adopted: true });
    expect(await t.run(async (ctx) => resolverGateFor(ctx, (await ctx.db.get(adopted))!))).toBe(
      'servers.resolver_not_ready',
    );
  });
});

describe('turning a node back on', () => {
  test('a node left out while off rejoins only with its resolver reported', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    const one = await roleNode(t, sid, { nodeUuid: 'n-1' });
    // Off, it is not counted: the backend can be turned on without it.
    await panelNode(t, sid, 'n-1', { disabled: true });
    await setState(t, sid, 'active');
    const enable = () =>
      t.mutation(internal.backendWrites.requestNodeAction, {
        backendServerId: sid,
        nodeUuid: 'n-1',
        action: 'enable',
      });
    expect(await codeOf(enable())).toBe('servers.resolver_not_ready');
    await report(t, one, { ready: true, port: 53 });
    expect(await enable()).toMatchObject({ opId: expect.any(String) });
  });

  test('a node the role does not run cannot be turned back on while on', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    await panelNode(t, sid, 'n-9', { disabled: true });
    await setState(t, sid, 'active');
    expect(
      await codeOf(
        t.mutation(internal.backendWrites.requestNodeAction, {
          backendServerId: sid,
          nodeUuid: 'n-9',
          action: 'enable',
        }),
      ),
    ).toBe('servers.resolver_not_ready');
  });
});

describe('node resolver writes', () => {
  test('an active backend gets the block in one ledger write; turning it off strips it', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    const sid = await managed(t);
    await setState(t, sid, 'active');

    const out = await t.action(internal.nodeResolver.run, {});
    expect(out.rows).toMatchObject([{ profileUuid: 'p-1', outcome: 'written' }]);
    expect(panel.patches).toEqual(['p-1']);
    const c = profiles[0]!.config as {
      outbounds: { tag: string }[];
      routing: { rules: { ruleTag?: string }[] };
      dns: unknown;
    };
    expect(carriesResolver(c)).toBe(true);
    expect(c.outbounds.map((o) => o.tag)).toEqual(['DIRECT', 'BLOCK', RESOLVER_OUT]);
    expect(c.routing.rules[0]!.ruleTag).toBe(RESOLVER_RULE);
    expect(c.dns).toEqual({ servers: [{ address: '127.0.0.1', port: 53 }] });
    const [op] = await t.run((ctx) => ctx.db.query('panelOps').collect());
    expect(JSON.parse(op!.intent)).toMatchObject({
      logging: true,
      resolver: { desired: true, revision: 1 },
    });
    expect(op!.actorRun).toBe('cron:node-resolver');
    const [row] = await t.run((ctx) => ctx.db.query('resolverProfiles').collect());
    expect(row).toMatchObject({ state: 'applied', carried: true, revision: 1 });
    // A second run writes nothing.
    expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
      { outcome: 'unchanged' },
    ]);
    expect(panel.patches).toEqual(['p-1']);

    // Off right away (no drain): the strip is owed, then done, and the row goes.
    await t.mutation(internal.nodeResolver.setBackendState, {
      backendServerId: sid,
      state: 'off',
      immediately: true,
    });
    expect((await t.run((ctx) => ctx.db.query('resolverProfiles').collect()))[0]!.state).toBe(
      'removing',
    );
    expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
      { outcome: 'written' },
    ]);
    expect(carriesResolver(profiles[0]!.config)).toBe(false);
    expect((profiles[0]!.config as { dns?: unknown }).dns).toBeUndefined();
    expect(await t.run((ctx) => ctx.db.query('resolverProfiles').collect())).toEqual([]);
    // Nothing more to do.
    expect((await t.action(internal.nodeResolver.run, {})).rows).toEqual([]);
  });

  test("a profile with the operator's own dns section is refused and recorded", async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      {
        uuid: 'p-1',
        name: 'FreeSocks-Config',
        config: profileConfig({ dns: { servers: ['localhost'] } }) as unknown,
      },
    ];
    const panel = fakePanel(profiles);
    const sid = await managed(t);
    await setState(t, sid, 'active');
    expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
      { outcome: 'refused', reason: 'foreign_dns' },
    ]);
    expect(panel.patches).toEqual([]);
    const [row] = await t.run((ctx) => ctx.db.query('resolverProfiles').collect());
    expect(row).toMatchObject({ state: 'refused', carried: false, reason: 'foreign_dns' });
    const b = (await t.query(internal.nodeResolver.view, {})).backends.find((x) => x.id === sid)!;
    expect(b.profiles).toEqual([
      expect.objectContaining({ state: 'refused', reason: 'foreign_dns' }),
    ]);
  });

  test("an operator's own pieces under our names are never taken, refused or not", async () => {
    const t = convexTest(schema, modules);
    const operatorOut = { protocol: 'dns', tag: 'fcpdns' };
    const profiles = [
      {
        uuid: 'p-1',
        name: 'FreeSocks-Config',
        config: profileConfig({
          outbounds: [
            { protocol: 'freedom', tag: 'DIRECT', settings: { domainStrategy: 'UseIPv4v6' } },
            operatorOut,
          ],
        }) as unknown,
      },
    ];
    const panel = fakePanel(profiles);
    const sid = await managed(t);
    await setState(t, sid, 'active');
    for (let i = 0; i < 2; i++)
      expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
        { outcome: 'refused', reason: 'tag_collision' },
      ]);
    // Seen, but never claimed: the row does not say FCP carries it.
    const [row] = await t.run((ctx) => ctx.db.query('resolverProfiles').collect());
    expect(row).toMatchObject({ state: 'refused', carried: false });
    // Off: nothing is owed, nothing is stripped.
    await setState(t, sid, 'off');
    expect(await t.run((ctx) => ctx.db.query('resolverProfiles').collect())).toEqual([]);
    expect((await t.action(internal.nodeResolver.run, {})).rows).toEqual([]);
    expect(panel.patches).toEqual([]);
    expect((profiles[0]!.config as { outbounds: unknown[] }).outbounds).toContainEqual(operatorOut);
  });

  test('a setup being changed holds the profile as it is: no write, no strip', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    const sid = await managed(t);
    await setState(t, sid, 'active');
    await t.action(internal.nodeResolver.run, {});
    expect(panel.patches).toEqual(['p-1']);
    const setPhase = (state: 'pending' | 'ready') =>
      t.run(async (ctx) => {
        const setup = await ctx.db
          .query('panelSetups')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .unique();
        await ctx.db.patch(setup!._id, { state });
      });
    await setPhase('pending');
    expect((await t.query(internal.nodeResolver.planRun, { now: Date.now() })).targets).toEqual([]);
    expect((await t.action(internal.nodeResolver.run, {})).rows).toEqual([]);
    expect(carriesResolver(profiles[0]!.config)).toBe(true);
    await setPhase('ready');
    expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
      { outcome: 'unchanged' },
    ]);
    expect(panel.patches).toEqual(['p-1']);
  });

  test('a write planned at an older revision is never sent', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    const sid = await managed(t);
    await setState(t, sid, 'active');
    const plan = await t.query(internal.nodeResolver.planRun, { now: Date.now() });
    // Turned off and on again between the plan and the send: the revision moved.
    await setState(t, sid, 'off');
    await setState(t, sid, 'active');
    const { opId } = await t.mutation(internal.backendWrites.requestLoggingPatch, {
      backendServerId: sid,
      profileUuid: 'p-1',
      baseToken: await tokenOf(profiles[0]!.config),
      expectedToken: await tokenOf(
        profilePosture(profiles[0]!.config, undefined, { desired: true, owned: false }).config,
      ),
      inboundUuids: {},
      resolver: { desired: true, owned: false, revision: plan.revision },
    });
    await t.action(internal.backendWrites.run, { opId });
    expect(panel.patches).toEqual([]);
    expect(await t.run((ctx) => ctx.db.get(opId))).toMatchObject({
      request: 'rejected_pre_mutation',
    });
  });

  test('a logging-only write leaves the resolver block where it is', async () => {
    const config = profileConfig() as Record<string, unknown>;
    const on = profilePosture(config, undefined, { desired: true, owned: true }).config;
    // Logging alone (no resolver request) changes nothing on a profile that carries it.
    const again = profilePosture({ ...on, log: { loglevel: 'warning' } });
    expect(again.loggingChanged).toBe(true);
    expect(again.resolverChanged).toBe(false);
    expect(carriesResolver(again.config)).toBe(true);
  });
});

describe('the templates and turning it off', () => {
  async function onAndWritten(t: T) {
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    const panel = fakePanel(profiles);
    const sid = await managed(t);
    return { sid, profiles, panel };
  }
  const dnsOf = (t: T, sid: Id<'backendServers'>) => t.run((ctx) => templateDnsFor(ctx.db, sid));

  test('the placeholder only once the block is seen on the profile, and back at once on Off', async () => {
    const t = convexTest(schema, modules);
    const { sid, profiles } = await onAndWritten(t);
    expect(await dnsOf(t, sid)).toEqual({ tunnel: '1.1.1.1' });
    await setState(t, sid, 'active');
    // On, but nothing written yet: still the setting.
    expect(await dnsOf(t, sid)).toEqual({ tunnel: '1.1.1.1' });
    await t.action(internal.nodeResolver.run, {});
    expect(await dnsOf(t, sid)).toEqual({ tunnel: '192.0.2.53', viaNode: true });

    // Off drains: the templates go back at once, the block stays.
    const off = await setState(t, sid, 'off');
    expect(off).toMatchObject({ state: 'draining', drainUntil: expect.any(Number) });
    expect(await dnsOf(t, sid)).toEqual({ tunnel: '1.1.1.1' });
    expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
      { outcome: 'unchanged' },
    ]);
    expect(carriesResolver(profiles[0]!.config)).toBe(true);
    // While draining, the gate still holds and Off again changes nothing.
    expect(await setState(t, sid, 'off')).toMatchObject({ state: 'draining', revision: null });
    const b = (await t.query(internal.nodeResolver.view, {})).backends.find((x) => x.id === sid)!;
    expect(b).toMatchObject({ state: 'draining', templatesViaNode: false });

    // Past the drain, the run strips it.
    const later = Date.now() + RESOLVER_DRAIN_MS + 1000;
    const plan = await t.query(internal.nodeResolver.planRun, { now: later });
    expect(plan.targets).toMatchObject([{ profileUuid: 'p-1', desired: false }]);
  });

  test('Off right away skips the drain, and On ends one', async () => {
    const t = convexTest(schema, modules);
    const { sid, profiles } = await onAndWritten(t);
    await setState(t, sid, 'active');
    await t.action(internal.nodeResolver.run, {});
    await setState(t, sid, 'off');
    // On again while draining: active at once, the placeholder back.
    expect(await setState(t, sid, 'active')).toMatchObject({ state: 'active' });
    expect(await dnsOf(t, sid)).toEqual({ tunnel: '192.0.2.53', viaNode: true });
    // Off right away: stripped on the next run.
    expect(
      await t.mutation(internal.nodeResolver.setBackendState, {
        backendServerId: sid,
        state: 'off',
        immediately: true,
      }),
    ).toMatchObject({ state: 'off' });
    expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
      { outcome: 'written' },
    ]);
    expect(carriesResolver(profiles[0]!.config)).toBe(false);
  });

  test('a backend that never carried the block goes straight to off', async () => {
    const t = convexTest(schema, modules);
    const sid = await managed(t);
    await setState(t, sid, 'active');
    expect(await setState(t, sid, 'off')).toMatchObject({ state: 'off' });
  });
});

describe('what the placeholder waits for', () => {
  const dnsOf = (t: T, sid: Id<'backendServers'>) => t.run((ctx) => templateDnsFor(ctx.db, sid));
  const PLACEHOLDER = { tunnel: '192.0.2.53', viaNode: true };

  test('the nodes must have applied the write, not only the panel stored it', async () => {
    const t = convexTest(schema, modules);
    fakePanel([{ uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown }]);
    const sid = await managed(t);
    const one = await roleNode(t, sid, { nodeUuid: 'n-1' });
    await panelNode(t, sid, 'n-1');
    await report(t, one, { ready: true, port: 53 });
    await setState(t, sid, 'active');
    await t.action(internal.nodeResolver.run, {});
    const [row] = await t.run((ctx) => ctx.db.query('resolverProfiles').collect());
    expect(row!.opId).toBeDefined();
    // The node has not restarted on it yet: still the setting.
    const op = await t.run((ctx) => ctx.db.get(row!.opId!));
    expect(op!.asyncEffect).toBe('pending');
    expect(await dnsOf(t, sid)).toEqual({ tunnel: '1.1.1.1' });
    await t.run((ctx) => ctx.db.patch(row!.opId!, { asyncEffect: 'complete' }));
    expect(await dnsOf(t, sid)).toEqual(PLACEHOLDER);
  });

  test('every enabled node must run the profile that carries the block', async () => {
    const t = convexTest(schema, modules);
    fakePanel([{ uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown }]);
    const sid = await managed(t);
    // A node on another profile refuses On.
    await t.run((ctx) =>
      ctx.db.insert('panelNodes', {
        backendServerId: sid,
        nodeUuid: 'n-x',
        name: 'node-other',
        online: true,
        isDisabled: false,
        usersOnline: 0,
        configProfileUuid: 'p-other',
        activeInboundUuids: [],
        tags: [],
        observedAt: Date.now(),
      }),
    );
    expect(await codeOf(setState(t, sid, 'active'))).toBe('resolver.other_profiles');
    // Disabled, it is not counted; turned on later, the placeholder goes away.
    const other = await t.run(async (ctx) =>
      (await ctx.db.query('panelNodes').collect()).find((n) => n.nodeUuid === 'n-x')!,
    );
    await t.run((ctx) => ctx.db.patch(other._id, { isDisabled: true }));
    await setState(t, sid, 'active');
    await t.action(internal.nodeResolver.run, {});
    expect(await dnsOf(t, sid)).toEqual(PLACEHOLDER);
    await t.run((ctx) => ctx.db.patch(other._id, { isDisabled: false }));
    expect(await dnsOf(t, sid)).toEqual({ tunnel: '1.1.1.1' });
  });

  test('the block is stripped only once the templates are confirmed back', async () => {
    const t = convexTest(schema, modules);
    const profiles = [
      { uuid: 'p-1', name: 'FreeSocks-Config', config: profileConfig() as unknown },
    ];
    fakePanel(profiles);
    const sid = await managed(t);
    await setState(t, sid, 'active');
    await t.action(internal.nodeResolver.run, {});
    const placeholderHashes = await shippedTemplateHashes({ tunnel: '192.0.2.53', viaNode: true });
    const setTemplates = (hashes: Record<string, string>) =>
      t.run(async (ctx) => {
        const setup = await ctx.db
          .query('panelSetups')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .unique();
        await ctx.db.patch(setup!._id, {
          templates: Object.entries(hashes).map(([family, hash]) => ({
            family: family as 'SINGBOX' | 'MIHOMO' | 'STASH' | 'CLASH',
            hash,
            state: 'matched' as const,
          })),
        });
      });
    // The backend still holds the placeholder templates (their rollback failed).
    await setTemplates(placeholderHashes);
    await t.mutation(internal.nodeResolver.setBackendState, {
      backendServerId: sid,
      state: 'off',
      immediately: true,
    });
    expect((await t.query(internal.nodeResolver.planRun, { now: Date.now() })).targets).toEqual([]);
    // Once they are back on the setting, the strip goes ahead.
    await setTemplates(await shippedTemplateHashes(TEMPLATE_DNS_DEFAULTS));
    expect(
      (await t.query(internal.nodeResolver.planRun, { now: Date.now() })).targets,
    ).toMatchObject([{ profileUuid: 'p-1', desired: false }]);
    expect((await t.action(internal.nodeResolver.run, {})).rows).toMatchObject([
      { outcome: 'written' },
    ]);
    expect(carriesResolver(profiles[0]!.config)).toBe(false);
  });
});
