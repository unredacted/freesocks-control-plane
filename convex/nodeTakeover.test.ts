/// <reference types="vite/client" />
/**
 * Handing an adopted node to the node role (docs/servers.md "Handing an
 * adopted node to the node role"), on the fake backend: an admin asks for it
 * (and may cancel), the role's enrollment is accepted only from the same
 * machine, it keeps the same intent and backend node and stays live, the
 * bootstrap serves it like any enrolled node, its first applied report
 * completes it, and egress readiness counts it once it reported WARP.
 * Fixtures use RFC 5737 addresses and `*.example` / `*.example.net` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { insertPanelServer } from './lib/edges/testing/fixtures';
import { enrolledOriginOf } from './nodeIntents';
import { EGRESS_WARP_PORT } from './lib/egressConfig';
import { scopeFor } from './httpServers';
import { NodeRoleView } from '../src/shared/contracts/servers';
import { sha256Hex } from './lib/crypto';
import { installFakeBackend } from './lib/edges/testing/fakeBackend';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
/** Work a test scheduled finishes against ITS fake backend, never the next test's. */
let current: T | null = null;
afterEach(async () => {
  if (current) {
    const t = current;
    current = null;
    await until(
      () => t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect()),
      (rows) => rows.every((r) => r.state.kind !== 'pending' && r.state.kind !== 'inProgress'),
    );
  }
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const UUID = (n: number) => `${String(n).padStart(8, '0')}-0000-4000-8000-000000000000`;
const TAG = 'PRIVACY_REALITY';

async function until<R>(get: () => Promise<R>, ok: (r: R) => boolean): Promise<R> {
  for (let i = 0; i < 600; i++) {
    const row = await get();
    if (ok(row)) return row;
    await new Promise((r) => setTimeout(r, 5));
  }
  throw new Error('did not settle');
}

const setupInput = {
  profileName: 'FreeSocks-Config',
  modes: [
    {
      slug: 'privacy-reality',
      name: 'Privacy-Reality',
      shape: { transport: 'reality' as const, fronting: 'direct' as const },
      familySlug: 'fam-direct',
      acceptProxyProtocol: false,
    },
    {
      slug: 'freedom-reality',
      name: 'Freedom-Reality',
      shape: { transport: 'reality' as const, fronting: 'edge-l4' as const },
      familySlug: 'fam-relay',
      acceptProxyProtocol: false,
    },
  ],
  originDns: null,
  adopt: false,
};

/** A backend set up for a direct Privacy mode and an L4-fronted Freedom mode. */
async function seed() {
  const t = convexTest(schema, modules);
  current = t;
  const serverId = await insertPanelServer(t);
  const panel = installFakeBackend();
  await t.mutation(internal.seed.seedConnectionModes, {});
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  await t.mutation(internal.sniFamilies.patchConfig, { patch: { enabled: true } });
  for (const [slug, name] of [
    ['fam-direct', 'decoy-a.example'],
    ['fam-relay', 'decoy-b.example'],
  ] as const) {
    await t.mutation(internal.sniFamilies.create, {
      slug,
      label: slug,
      targetAddress: name,
      targetPort: 443,
    });
    await t.mutation(internal.sniFamilies.importNames, { slug, lines: [name] });
  }
  for (const n of (await t.query(internal.sniFamilies.dueForQualification, {})).names)
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: n.id,
      ok: true,
      tlsVersion: 'TLSv1.3',
      alpn: 'h2',
    });
  const started = await t.mutation(internal.backendSetup.start, {
    backendServerId: serverId,
    input: setupInput,
  });
  const setup = await until(
    () => t.run((ctx) => ctx.db.get(started.setupId)),
    (r) => !!r && !r.claim,
  );
  expect(setup!.state).toBe('ready');
  const priv = panel.profiles[0].config.inbounds[0].streamSettings.realitySettings.privateKey;
  const { realityPublicKey } = await import('./lib/backend/digest');
  panel.profiles[0].publicKeyByTag[TAG] = realityPublicKey(priv);
  const [reality, relay] = panel.profiles[0].inbounds as { uuid: string; tag: string }[];
  return { t, serverId, panel, reality: reality!, relay: relay! };
}
type Seeded = Awaited<ReturnType<typeof seed>>;

const intentOf = (t: T, id: Id<'panelNodeIntents'>) => t.run((ctx) => ctx.db.get(id));
const idle = async (t: T, id: Id<'panelNodeIntents'>) =>
  (await until(
    () => intentOf(t, id),
    (r) => !!r && !r.claim,
  ))!;
const codeOf = (p: Promise<unknown>) =>
  p.then(
    () => null,
    (e: unknown) => (e as { data?: { code?: string } }).data?.code ?? String(e),
  );

/**
 * An adopted direct node as prod has them: the row holds a private management
 * address (on a non-default port), members dial a public name.
 */
async function adoptedDirect(s: Seeded) {
  const nodeUuid = UUID(200);
  const hostUuid = UUID(201);
  s.panel.nodes.push({
    uuid: nodeUuid,
    name: 'legacy-a',
    address: '192.0.2.50',
    port: 2223,
    countryCode: 'XX',
    isDisabled: false,
    lastStatusChange: 't0',
    configProfile: {
      activeConfigProfileUuid: s.panel.profiles[0].uuid,
      activeInbounds: [s.reality],
    },
  });
  s.panel.hosts.push({
    uuid: hostUuid,
    remark: 'legacy-a-reality',
    address: 'legacy-a.example.net',
    port: 443,
    sni: 'decoy-a.example',
    inbound: {
      configProfileUuid: s.panel.profiles[0].uuid,
      configProfileInboundUuid: s.reality.uuid,
    },
    isDisabled: false,
  });
  await s.t.action(internal.backendObserve.refresh, { backendServerId: s.serverId });
  const { intentId } = await s.t.mutation(internal.nodeIntents.adoptNode, {
    backendServerId: s.serverId,
    nodeUuid,
    mode: 'privacy-reality',
  });
  return { intentId, nodeUuid, hostUuid };
}

/** An adopted L4-fronted Freedom node: no address of its own, the row's address only. */
async function adoptedFreedom(s: Seeded) {
  const nodeUuid = UUID(300);
  s.panel.nodes.push({
    uuid: nodeUuid,
    name: 'legacy-f',
    address: '192.0.2.60',
    port: 2222,
    countryCode: 'XX',
    isDisabled: false,
    lastStatusChange: 't0',
    configProfile: {
      activeConfigProfileUuid: s.panel.profiles[0].uuid,
      activeInbounds: [s.relay],
    },
  });
  await s.t.action(internal.backendObserve.refresh, { backendServerId: s.serverId });
  const { intentId } = await s.t.mutation(internal.nodeIntents.adoptNode, {
    backendServerId: s.serverId,
    nodeUuid,
    mode: 'freedom-reality',
  });
  return { intentId, nodeUuid };
}

/** The role's registration for a machine (what the node role sends on `PUT`). */
const registration = (
  s: Seeded,
  name: string,
  mode: string,
  management: string,
  v4: string,
  machineName = 'node7',
) => ({
  backendServerId: s.serverId,
  name,
  machineName,
  mode,
  contractVersion: 2,
  observed: {
    management: { address: management, port: 2222 },
    publicIps: { v4 },
    capabilities: { caddy: true, ipv6: false },
  },
});

const auditOf = (t: T, action: string) =>
  t.run((ctx) =>
    ctx.db
      .query('auditLog')
      .withIndex('by_action', (q) => q.eq('action', action))
      .collect(),
  );

/** Every write the fake backend took (its GETs are reads). */
const writesOf = (s: Seeded) => s.panel.writes.map((w) => w.call);

describe('asking for a takeover', () => {
  test('marks an adopted node awaiting the role, audited without the machine name', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    const view = await s.t.mutation(internal.nodeTakeover.request, {
      intentId,
      machineName: 'node7',
    });
    expect(view).toMatchObject({
      state: 'awaiting_role',
      machineName: 'node7',
      managementAddress: '192.0.2.50',
      publicV4: null,
    });
    const intent = (await intentOf(s.t, intentId))!;
    expect(intent.takeover).toMatchObject({ state: 'awaiting_role', machineName: 'node7' });
    expect(intent.adopted).toBeDefined();
    // The role's own view says so, with the addresses its run must report.
    const roleView = await s.t.query(internal.nodeIntents.roleViewByName, {
      backendServerId: s.serverId,
      name: 'legacy-a',
    });
    expect(NodeRoleView.parse(roleView).takeover).toEqual({
      state: 'awaiting_role',
      managementAddress: '192.0.2.50',
      publicV4: null,
    });
    const [row] = await auditOf(s.t, 'servers.node.takeover_requested');
    expect(row!.payload).toEqual({ backendSlug: expect.any(String), name: 'legacy-a' });
    expect(JSON.stringify(row!.payload)).not.toContain('node7');
  });

  test('is refused for a node the role already runs, a bad machine name, a retiring node, and with server changes off', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    const { intentId: enrolled } = await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'node-b', 'privacy-reality', '192.0.2.70', '203.0.113.70'),
    );
    await idle(s.t, enrolled);
    expect(
      await codeOf(
        s.t.mutation(internal.nodeTakeover.request, { intentId: enrolled, machineName: 'n' }),
      ),
    ).toBe('servers.node_not_adopted');
    expect(
      await codeOf(
        s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'two words' }),
      ),
    ).toBe('validation');
    await s.t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': false } });
    expect(
      await codeOf(s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'n' })),
    ).toBe('servers.manage_disabled');
    await s.t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
    await s.t.run((ctx) => ctx.db.patch(intentId, { state: 'retiring' }));
    expect(
      await codeOf(s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'n' })),
    ).toBe('servers.node_retiring');
  });

  test('is refused while a server change holds the node', async () => {
    const s = await seed();
    const { intentId, nodeUuid } = await adoptedDirect(s);
    // A write to its backend row, asked for and not sent yet.
    await s.t.mutation(internal.backendWrites.requestNodeUpdate, {
      backendServerId: s.serverId,
      nodeUuid,
      countryCode: 'DE',
    });
    expect(
      await codeOf(s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'n' })),
    ).toBe('servers.op_running');
    expect((await intentOf(s.t, intentId))!.takeover).toBeUndefined();
  });

  test('cancel withdraws it while the role has not enrolled, and only then', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    expect(await codeOf(s.t.mutation(internal.nodeTakeover.cancel, { intentId }))).toBe(
      'servers.takeover_not_pending',
    );
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    await s.t.mutation(internal.nodeTakeover.cancel, { intentId });
    const intent = (await intentOf(s.t, intentId))!;
    expect(intent.takeover).toBeUndefined();
    expect(intent.adopted).toBeDefined();
    expect(await auditOf(s.t, 'servers.node.takeover_cancelled')).toHaveLength(1);
    // Withdrawn, the role is refused again.
    expect(
      await codeOf(
        s.t.mutation(
          internal.nodeIntents.enroll,
          registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50'),
        ),
      ),
    ).toBe('servers.node_adopted');
  });
});

describe("the role's enrollment of an adopted node", () => {
  test('without a takeover it is refused as before', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    expect(
      await codeOf(
        s.t.mutation(
          internal.nodeIntents.enroll,
          registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50'),
        ),
      ),
    ).toBe('servers.node_adopted');
    expect(await codeOf(s.t.action(internal.nodeIntents.bootstrap, { intentId }))).toBe(
      'servers.node_adopted',
    );
  });

  test('from another machine (address or mode) it is refused, and nothing moves', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    const before = (await intentOf(s.t, intentId))!;
    for (const reg of [
      registration(s, 'legacy-a', 'privacy-reality', '192.0.2.99', '203.0.113.50'),
      registration(s, 'legacy-a', 'freedom-reality', '192.0.2.50', '203.0.113.50'),
    ])
      expect(await codeOf(s.t.mutation(internal.nodeIntents.enroll, reg))).toBe(
        'servers.takeover_mismatch',
      );
    const after = (await intentOf(s.t, intentId))!;
    expect(after.observed).toEqual(before.observed);
    expect(after.adopted).toEqual(before.adopted);
    expect(after.takeover!.state).toBe('awaiting_role');
  });

  test('only from the machine the admin named: a run naming another, or none, is refused', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    const right = registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50');
    const { machineName: _m, ...unnamed } = right;
    for (const reg of [{ ...right, machineName: 'node9' }, unnamed, { ...right, machineName: '' }])
      expect(await codeOf(s.t.mutation(internal.nodeIntents.enroll, reg))).toBe(
        'servers.takeover_mismatch',
      );
    expect((await intentOf(s.t, intentId))!.adopted).toBeDefined();
    // Host names compare case-insensitively.
    await s.t.mutation(internal.nodeIntents.enroll, { ...right, machineName: 'NODE7' });
    expect((await idle(s.t, intentId)).takeover!.state).toBe('enrolled');
  });

  test('a public IPv4 FCP has must match too', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    // As if its address had been read as an IPv4.
    await s.t.run((ctx) =>
      ctx.db.patch(intentId, {
        observed: {
          management: { address: '192.0.2.50', port: 2223 },
          publicIps: { v4: '203.0.113.50' },
          capabilities: { caddy: false, ipv6: false },
          at: Date.now(),
        },
      }),
    );
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    expect(
      await codeOf(
        s.t.mutation(
          internal.nodeIntents.enroll,
          registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.51'),
        ),
      ),
    ).toBe('servers.takeover_mismatch');
  });

  test('from the same machine it takes the node over: same intent, same backend node, live, nothing written', async () => {
    const s = await seed();
    const { intentId, nodeUuid, hostUuid } = await adoptedDirect(s);
    const before = await idle(s.t, intentId);
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    const writes = writesOf(s).length;
    const nodes = s.panel.nodes.length;
    const hosts = JSON.stringify(s.panel.hosts);
    const out = await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50'),
    );
    expect(out.intentId).toBe(intentId);
    const after = await idle(s.t, intentId);
    expect(after.adopted).toBeUndefined();
    expect(after.takenOver).toMatchObject({
      at: before.adopted!.at,
      externallyFronted: false,
      activeInboundUuids: before.adopted!.activeInboundUuids,
      takenOverAt: expect.any(Number),
    });
    expect(after.takeover).toMatchObject({ state: 'enrolled', enrolledAt: expect.any(Number) });
    expect(after).toMatchObject({
      nodeUuid,
      machineName: 'node7',
      addressUuids: [hostUuid],
      machineRevision: before.machineRevision,
      approved: before.approved,
      delivery: { disposition: 'live', acceptingAssignments: true },
      activation: { stage: 'live' },
    });
    expect(after.maintenance).toBeUndefined();
    // The role reported the machine's own public IPv4; members still dial the Host.
    expect(after.observed.publicIps.v4).toBe('203.0.113.50');
    expect(after.observed.management.address).toBe('192.0.2.50');
    // No second backend node, and nothing written to the backend.
    expect(s.panel.nodes).toHaveLength(nodes);
    expect(writesOf(s).slice(writes)).toEqual([]);
    expect(JSON.stringify(s.panel.hosts)).toBe(hosts);
    const [row] = await auditOf(s.t, 'servers.node.taken_over');
    expect(row!.payload).toMatchObject({ name: 'legacy-a', mode: 'privacy-reality' });
    // The next role run is an ordinary report.
    await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50'),
    );
    const again = await idle(s.t, intentId);
    expect(again.delivery.disposition).toBe('live');
    expect(again.maintenance).toBeUndefined();
  });

  test('an L4-fronted node keeps the address its edges dial when the role reports its first public IPv4', async () => {
    const s = await seed();
    const { intentId } = await adoptedFreedom(s);
    const originBefore = await s.t.run((ctx) => enrolledOriginOf(ctx, s.serverId, 'legacy-f'));
    expect(originBefore!.originAddress).toBe('192.0.2.60');
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node8' });
    await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'legacy-f', 'freedom-reality', '192.0.2.60', '203.0.113.60', 'node8'),
    );
    const after = await idle(s.t, intentId);
    expect(after.settings.originAddressOverride).toBe('192.0.2.60');
    const originAfter = await s.t.run((ctx) => enrolledOriginOf(ctx, s.serverId, 'legacy-f'));
    expect(originAfter!.originAddress).toBe('192.0.2.60');
    expect(after.delivery.disposition).toBe('live');
    const [row] = await auditOf(s.t, 'servers.node.taken_over');
    expect(row!.payload).toMatchObject({ originPinned: true });
  });
});

describe('after the takeover', () => {
  test('the role confirms the firewall the admin used to: a waiting extra mode and a waiting port change', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    const now = Date.now();
    // An extra mode and a port change, both waiting on an admin's word (adopted).
    await s.t.run((ctx) =>
      ctx.db.patch(intentId, {
        extraModes: [
          {
            slug: 'privacy-hysteria',
            state: 'waiting_firewall',
            firewall: { port: 443, protocol: 'udp', confirmedBy: 'operator' },
            since: now,
            updatedAt: now,
          },
        ],
      }),
    );
    const requirementId = await s.t.run(async (ctx) => {
      const changeId = await ctx.db.insert('panelPortChanges', {
        backendServerId: s.serverId,
        profileUuid: s.panel.profiles[0].uuid,
        profileName: 'FreeSocks-Config',
        inboundTag: TAG,
        inboundUuid: s.reality.uuid,
        fromPort: 443,
        toPort: 8443,
        protocol: 'tcp',
        ops: '[]',
        baseToken: 'a',
        expectedToken: 'b',
        inboundUuids: {},
        state: 'waiting',
        createdAt: now,
        updatedAt: now,
      });
      return ctx.db.insert('panelPortRequirements', {
        backendServerId: s.serverId,
        changeId,
        nodeName: 'legacy-a',
        port: 8443,
        protocol: 'tcp',
        confirmedBy: 'operator',
        state: 'waiting',
        createdAt: now,
        updatedAt: now,
      });
    });
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50'),
    );
    const taken = await idle(s.t, intentId);
    expect(taken.extraModes![0]!.firewall.confirmedBy).toBe('role');
    expect(await s.t.run((ctx) => ctx.db.get(requirementId))).toMatchObject({
      confirmedBy: 'role',
      intentId,
      state: 'waiting',
    });
    const [row] = await auditOf(s.t, 'servers.node.taken_over');
    expect(row!.payload).toMatchObject({ firewallHandedOver: 2 });
    // Its first applied report confirms both, as for any role-run node.
    await s.t.mutation(internal.nodeIntents.applied, {
      intentId,
      appliedRevision: 1,
      nodeStarted: true,
      firewallPorts: [
        { port: 443, protocol: 'udp' },
        { port: 8443, protocol: 'tcp' },
      ],
    });
    expect(await s.t.run((ctx) => ctx.db.get(requirementId))).toMatchObject({
      state: 'confirmed',
    });
    const after = (await intentOf(s.t, intentId))!;
    expect(after.extraModes![0]!.firewall.confirmedAt).toEqual(expect.any(Number));
    expect(after.takeover!.state).toBe('done');
  });

  test('bootstrap serves it like any enrolled node, at its current backend port', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50'),
    );
    await idle(s.t, intentId);
    const answer = await s.t.action(internal.nodeIntents.bootstrap, { intentId });
    expect(answer).toMatchObject({
      machineRevision: 1,
      secretKey: 'panel-node-secret-placeholder',
      node: { port: 2223, name: 'legacy-a', mode: { slug: 'privacy-reality' } },
      ingress: null,
      egress: null,
    });
    expect(answer.firewall.ports).toContainEqual(
      expect.objectContaining({ port: 443, protocol: 'tcp', reason: 'serving' }),
    );
  });

  test('its first applied report completes it, and the node stays live with no new backend node', async () => {
    const s = await seed();
    const { intentId, nodeUuid } = await adoptedDirect(s);
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node7' });
    await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'legacy-a', 'privacy-reality', '192.0.2.50', '203.0.113.50'),
    );
    await idle(s.t, intentId);
    await s.t.action(internal.nodeIntents.bootstrap, { intentId });
    const writes = writesOf(s).length;
    const r = await s.t.mutation(internal.nodeIntents.applied, {
      intentId,
      appliedRevision: 1,
      nodeStarted: true,
      firewallPorts: [{ port: 443, protocol: 'tcp' }],
    });
    expect(r.stage).toBe('live');
    const done = await idle(s.t, intentId);
    expect(done.takeover).toMatchObject({ state: 'done', doneAt: expect.any(Number) });
    const roleView = await s.t.query(internal.nodeIntents.roleViewByName, {
      backendServerId: s.serverId,
      name: 'legacy-a',
    });
    expect(roleView!.takeover).toMatchObject({ state: 'done' });
    expect(done).toMatchObject({
      nodeUuid,
      delivery: { disposition: 'live' },
      activation: { stage: 'live' },
    });
    expect(s.panel.nodes.filter((n) => n.name === 'legacy-a')).toHaveLength(1);
    // Nothing the report brought wrote to the backend.
    expect(writesOf(s).slice(writes)).toEqual([]);
    expect(await auditOf(s.t, 'servers.node.takeover_done')).toHaveLength(1);
    // A later report is an ordinary one: the takeover stays done.
    await s.t.mutation(internal.nodeIntents.applied, {
      intentId,
      appliedRevision: 1,
      nodeStarted: true,
    });
    expect((await idle(s.t, intentId)).takeover!.state).toBe('done');
    expect(await auditOf(s.t, 'servers.node.takeover_done')).toHaveLength(1);
  });

  test('egress: provisioned on its next bootstrap, and counted ready once it reported WARP', async () => {
    const s = await seed();
    const { intentId } = await adoptedFreedom(s);
    await s.t.mutation(internal.egress.setBackendState, {
      backendServerId: s.serverId,
      state: 'provision',
    });
    const nodesOf = async () =>
      (await s.t.query(internal.egress.view, {})).backends.find((b) => b.id === s.serverId)!.nodes;
    expect(await nodesOf()).toMatchObject([
      { name: 'legacy-f', state: 'unverified', reason: 'adopted' },
    ]);
    await s.t.mutation(internal.nodeTakeover.request, { intentId, machineName: 'node8' });
    await s.t.mutation(
      internal.nodeIntents.enroll,
      registration(s, 'legacy-f', 'freedom-reality', '192.0.2.60', '203.0.113.60', 'node8'),
    );
    await idle(s.t, intentId);
    const answer = await s.t.action(internal.nodeIntents.bootstrap, { intentId });
    expect(answer.egress).toEqual({ warp: { port: EGRESS_WARP_PORT } });
    // Taken over, not reported yet: the role runs it, so it waits.
    expect(await nodesOf()).toMatchObject([{ name: 'legacy-f', state: 'waiting' }]);
    await s.t.mutation(internal.nodeIntents.applied, {
      intentId,
      appliedRevision: answer.machineRevision,
      nodeStarted: true,
      egressWarp: { ready: true, port: EGRESS_WARP_PORT },
    });
    expect(await nodesOf()).toMatchObject([{ name: 'legacy-f', state: 'ready' }]);
    expect((await idle(s.t, intentId)).delivery.disposition).toBe('live');
  });
});

describe('the hand-to-role route', () => {
  /** An `fsv1_` token with `scopes`. */
  async function token(t: T, scopes: string[]): Promise<string> {
    const plaintext = `fsv1_${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
    const tokenHash = await sha256Hex(plaintext);
    await t.run(async (ctx) => {
      const admin = await ctx.db.insert('adminUsers', {
        username: `tok-${plaintext.slice(-8)}`,
        displayName: 'T',
        isActive: true,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('apiTokens', {
        name: 'test',
        tokenHash,
        tokenPrefix: plaintext.slice(0, 12),
        createdByAdminId: admin,
        scopes,
        subjectType: 'service',
        updatedAt: Date.now(),
      });
    });
    return plaintext;
  }

  test('needs the manage scope', () => {
    for (const m of ['POST', 'DELETE'])
      expect(scopeFor(['panel-a', 'nodes', 'x', 'hand-to-role'], m)).toBe('admin:servers:manage');
  });

  test('over HTTP: manage asks and cancels, the role fleet token cannot, an unknown node is 404', async () => {
    const s = await seed();
    const { intentId } = await adoptedDirect(s);
    const slug = (await s.t.run((ctx) => ctx.db.get(s.serverId)))!.slug;
    const as = (tok: string, method: string, path: string, body?: unknown) =>
      s.t.fetch(`/api/v1/admin/servers/${slug}/nodes/${path}`, {
        method,
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    const fleet = await token(s.t, ['admin:servers:write']);
    expect(
      (await as(fleet, 'POST', `${intentId}/hand-to-role`, { machineName: 'n7' })).status,
    ).toBe(401);
    const manage = await token(s.t, ['admin:servers:manage']);
    expect((await as(manage, 'POST', `${intentId}/hand-to-role`, {})).status).toBe(400);
    expect((await as(manage, 'POST', `nope/hand-to-role`, { machineName: 'n7' })).status).toBe(404);
    const asked = await as(manage, 'POST', `${intentId}/hand-to-role`, { machineName: 'n7' });
    expect(asked.status).toBe(200);
    expect(await asked.json()).toMatchObject({ state: 'awaiting_role', machineName: 'n7' });
    const cancelled = await as(manage, 'DELETE', `${intentId}/hand-to-role`);
    expect(cancelled.status).toBe(200);
    expect((await intentOf(s.t, intentId))!.takeover).toBeUndefined();
    const again = await as(manage, 'DELETE', `${intentId}/hand-to-role`);
    expect(again.status).toBe(409);
    expect(await again.json()).toMatchObject({ error: { code: 'servers.takeover_not_pending' } });
  });
});
