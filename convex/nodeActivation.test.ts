/// <reference types="vite/client" />
/**
 * Activating a direct node on the fake backend: the test link is built from
 * the node's own credential and the transport's live parameters and carries a
 * binding; a confirmation with a moved endpoint is refused; approval creates
 * one run; the addresses are enabled as candidates and the gate stays closed;
 * a forced rehearsal failure disables them again and parks the node for a
 * fresh approval; a passing rehearsal commits and the gate opens; a moved
 * endpoint under a live node is observed drift. Fixtures use RFC 5737
 * addresses and `*.example` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { clientEncryption, generateVlessEncryption } from './lib/backend/vlessEncryption';
import type { Id } from './_generated/dataModel';
import { FIXTURE_PANEL_SLUG, insertPanelServer } from './lib/edges/testing/fixtures';
import { generateRealityKey } from './lib/backend/realityKeys';
import { addressRemark, closeForSharedChange } from './nodeIntents';
import { remarkTag } from './lib/backend/hostRemark';
import { BACKEND_USERNAME_RE } from './lib/backends/username';
import { claimKey, hostIdentity } from './lib/backend/ops';
import { signValue } from './lib/cookies';
import { sha256Hex } from './lib/crypto';
import { ActivationReview, DirectTestLink, NodeIntentView } from '../src/shared/contracts/servers';
import {
  FAKE_BACKEND_USER_UUID as USER_UUID,
  installFakeBackend,
  type FakeBackend,
} from './lib/edges/testing/fakeBackend';
import { gateOfNode } from './lib/edges/testing/reads';

const modules = import.meta.glob('./**/*.*s');

/** The held report's time, as the node page sends it with a decision. */
async function heldAt(t: T, intentId: Id<'panelNodeIntents'>): Promise<string> {
  const i = await t.run((ctx) => ctx.db.get(intentId));
  return new Date(i!.pendingEndpoint!.at).toISOString();
}
type T = TestConvex<typeof schema>;

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const UUID = (n: number) => `${String(n).padStart(8, '0')}-0000-4000-8000-000000000000`;
const TAG = 'PRIVACY_REALITY';

type Panel = FakeBackend;
const installPanel = (opts: { userIds?: 'uuid' | 'numeric' } = {}): Panel =>
  installFakeBackend(opts);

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
      slug: 'freedom-ws',
      name: 'Freedom-WebSocket',
      shape: { transport: 'ws' as const, fronting: 'edge-l7' as const },
      acceptProxyProtocol: false,
      ws: { path: '/ws', port: 8443 },
    },
  ],
  originDns: null,
  adopt: false,
};

async function settled<R extends { claim?: unknown }>(get: () => Promise<R | null>): Promise<R> {
  for (let i = 0; i < 500; i++) {
    await new Promise((r) => setTimeout(r, 5));
    const row = await get();
    if (row && !row.claim) return row;
  }
  throw new Error('workflow did not settle');
}

async function runUntil<R extends { state: string }>(
  get: () => Promise<R | null>,
  done: (s: string) => boolean,
): Promise<R> {
  for (let i = 0; i < 500; i++) {
    await new Promise((r) => setTimeout(r, 5));
    const row = await get();
    if (row && done(row.state)) return row;
  }
  throw new Error('run did not settle');
}

async function seedLiveDirect(
  opts: {
    nodeName?: string;
    names?: string[];
    expectReady?: boolean;
    userIds?: 'uuid' | 'numeric';
  } = {},
) {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  const panel = installPanel({ userIds: opts.userIds });
  await t.mutation(internal.seed.seedConnectionModes, {});
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  await t.mutation(internal.sniFamilies.patchConfig, { patch: { enabled: true } });
  await t.mutation(internal.sniFamilies.create, {
    slug: 'fam-direct',
    label: 'fam-direct',
    targetAddress: 'decoy-a.example',
    targetPort: 443,
  });
  await t.mutation(internal.sniFamilies.importNames, {
    slug: 'fam-direct',
    lines: opts.names ?? ['decoy-a.example'],
  });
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
  const setup = await settled(() => t.run((ctx) => ctx.db.get(started.setupId)));
  expect(setup.state).toBe('ready');
  // The fake keeps the private key under `publicKeyByTag`; what the profile
  // observation derives is the real public key, so align the fake's bodies.
  const priv = panel.profiles[0].config.inbounds[0].streamSettings.realitySettings.privateKey;
  const { realityPublicKey } = await import('./lib/backend/digest');
  panel.profiles[0].publicKeyByTag[TAG] = realityPublicKey(priv);
  const { intentId } = await t.mutation(internal.nodeIntents.enroll, {
    backendServerId: serverId,
    name: opts.nodeName ?? 'node-a',
    mode: 'privacy-reality',
    contractVersion: 2,
    observed: {
      management: { address: '192.0.2.10', port: 2222 },
      publicIps: { v4: '203.0.113.10' },
      capabilities: { caddy: false, ipv6: false },
    },
  });
  await settled(() => t.run((ctx) => ctx.db.get(intentId)));
  await t.mutation(internal.nodeIntents.applied, {
    intentId,
    appliedRevision: 1,
    nodeStarted: true,
  });
  const intent = await settled(() => t.run((ctx) => ctx.db.get(intentId)));
  if (opts.expectReady !== false) expect(intent.activation.stage).toBe('machine_ready');
  return { t, serverId, panel, intentId };
}

const gateOf = (t: T, serverId: Id<'backendServers'>) =>
  gateOfNode(t, { backendServerId: serverId, nodeName: 'node-a' });

/** A live direct node: seeded, confirmed, approved and committed. */
async function liveAndCommitted() {
  const ctx = await seedLiveDirect();
  const { t, intentId } = ctx;
  const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
  const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
  await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
  const review = await t.query(internal.nodeActivation.review, { intentId });
  const { runId } = await t.mutation(internal.nodeActivation.approve, {
    intentId,
    reviewHash: review.reviewHash,
  });
  const run = await runUntil(
    () => t.run((c) => c.db.get(runId)),
    (state) => state !== 'running',
  );
  expect(run.state).toBe('committed');
  return { ...ctx, review };
}

/**
 * A second name on the transport, as a family rollout leaves it: the profile
 * moves through FCP's own write, so the observation is not a foreign edit.
 */
async function addFamilyName(t: T, serverId: Id<'backendServers'>, panel: Panel) {
  panel.profiles[0].config.inbounds[0].streamSettings.realitySettings.serverNames = [
    'decoy-a.example',
    'www.decoy-a.example',
  ];
  await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
  await t.mutation(internal.backendObserve.acknowledgeForeignEdit, {
    backendServerId: serverId,
    profileUuid: panel.profiles[0].uuid,
  });
}

const gateVersionOf = (t: T, serverId: Id<'backendServers'>) =>
  t
    .run((c) =>
      c.db
        .query('panelSetups')
        .withIndex('by_server', (q) => q.eq('backendServerId', serverId))
        .unique(),
    )
    .then((r) => r!.gateVersion);

/** The admin HTTP surface over one seeded node, with a full-privilege admin cookie. */
async function adminCall(t: T) {
  const adminUserId = await t.run((ctx) =>
    ctx.db.insert('adminUsers', {
      username: 'op',
      displayName: 'Op',
      isActive: true,
      updatedAt: Date.now(),
    }),
  );
  const sid = `asid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'admin', adminUserId, ttlMs: 3_600_000 });
  const cookie = `fs_admin_session=${await signValue(sid, 'test-admin-sign')}`;
  return (method: string, path: string, body?: unknown) =>
    t.fetch(`/api/v1/admin/servers/${FIXTURE_PANEL_SLUG}/${path}`, {
      method,
      headers: { cookie, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
}

describe('the activation routes over HTTP', () => {
  test('test link, confirm (echoing the whole binding), review and approve reach their functions', async () => {
    const { t, intentId } = await seedLiveDirect();
    const call = await adminCall(t);
    const base = `nodes/intents/${intentId}`;

    const linkRes = await call('POST', `${base}/test-link`, {});
    expect(linkRes.status).toBe(200);
    const link = DirectTestLink.parse(await linkRes.json());
    expect(link.binding.transportUuid).toBeTruthy();

    // The pre-rename field is refused by name, alone or next to the new one.
    const { transportUuid, ...rest } = link.binding;
    for (const binding of [
      { ...rest, inboundUuid: transportUuid },
      { ...link.binding, inboundUuid: transportUuid },
    ]) {
      const res = await call('POST', `${base}/confirm`, { binding });
      expect(res.status).toBe(400);
      expect((await res.json()).error.message).toContain('binding.inboundUuid');
    }

    // The binding as the link answered it, output-only fields included.
    const confirmed = await call('POST', `${base}/confirm`, { binding: link.binding });
    expect(confirmed.status).toBe(200);
    expect((await confirmed.json()).stage).toBe('candidates_verified');

    const reviewRes = await call('GET', `${base}/review`);
    const review = ActivationReview.parse(await reviewRes.json());
    expect(review.blockers).toEqual([]);
    const approved = await call('POST', `${base}/approve`, { reviewHash: review.reviewHash });
    expect(approved.status).toBe(200);
    const { runId } = await approved.json();
    const run = await runUntil(
      () => t.run((c) => c.db.get(runId as Id<'panelActivationRuns'>)),
      (state) => state !== 'running',
    );
    expect(run.state).toBe('committed');

    expect((await call('POST', `${base}/no-such-verb`, {})).status).toBe(404);
  });

  test('an intent is only reachable under its own backend, and settings scope never reaches it', async () => {
    const { t, intentId } = await seedLiveDirect();
    const call = await adminCall(t);
    // A second backend: a valid id under ITS path is not found, for every verb.
    await insertPanelServer(t, { slug: 'panel-b' });
    const cookieless = (path: string, init: RequestInit) =>
      t.fetch(`/api/v1/admin/servers/${path}`, init);
    const viaOther = await call('GET', `nodes/intents/${intentId}/review`);
    expect(viaOther.status).toBe(200);
    const sid = `asid-${Math.random().toString(36).slice(2)}`;
    const adminUserId = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'op2',
        displayName: 'Op',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    await t.mutation(internal.sessions.create, {
      sid,
      kind: 'admin',
      adminUserId,
      ttlMs: 3_600_000,
    });
    const cookie = `fs_admin_session=${await signValue(sid, 'test-admin-sign')}`;
    const headers = { cookie, 'content-type': 'application/json' };
    for (const [method, verb] of [
      ['GET', 'review'],
      ['POST', 'test-link'],
      ['POST', 'approve'],
      ['POST', 'retire'],
    ] as const) {
      const res = await cookieless(`panel-b/nodes/intents/${intentId}/${verb}`, {
        method,
        headers,
        body: method === 'GET' ? undefined : '{}',
      });
      expect(res.status, `${method} ${verb}`).toBe(404);
    }
    // A malformed id is not found either, never a server error.
    expect((await call('POST', 'nodes/intents/not-an-id/test-link', {})).status).toBe(404);

    // A token holding only the settings scope cannot reach an intent through a
    // path that starts with `config`.
    const plaintext = `fsv1_${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
    await t.run(async (ctx) => {
      await ctx.db.insert('apiTokens', {
        name: 'settings-only',
        tokenHash: await sha256Hex(plaintext),
        tokenPrefix: plaintext.slice(0, 12),
        createdByAdminId: adminUserId,
        scopes: ['admin:settings:write', 'admin:settings:read'],
        subjectType: 'service',
        updatedAt: Date.now(),
      });
    });
    const bearer = { authorization: `Bearer ${plaintext}`, 'content-type': 'application/json' };
    for (const [method, verb] of [
      ['POST', 'test-link'],
      ['POST', 'approve'],
      ['GET', 'review'],
    ] as const) {
      const res = await cookieless(`config/nodes/intents/${intentId}/${verb}`, {
        method,
        headers: bearer,
        body: method === 'GET' ? undefined : '{}',
      });
      expect([401, 403], `${method} ${verb}`).toContain(res.status);
    }
  });

  test('retire is routed; an admin retire closes the node at once and is audited with the admin', async () => {
    const { t, intentId } = await seedLiveDirect();
    // Serving members: its retirement must reach the mirrors at once.
    await t.run(async (ctx) => {
      const i = (await ctx.db.get(intentId))!;
      await ctx.db.patch(intentId, { delivery: { ...i.delivery, disposition: 'live' } });
    });
    const call = await adminCall(t);
    const res = await call('POST', `nodes/intents/${intentId}/retire`, {});
    expect(res.status).toBe(200);
    // An admin's own request is the decision: no needs_admin stop.
    expect((await res.json()).stage).toBe('requested');
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent.state).toBe('retiring');
    expect(intent.delivery.disposition).toBe('retiring');
    // The node was live: mirrored bodies are refreshed at once, not by the cron.
    const scheduled = await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect());
    expect(scheduled.map((f) => f.name)).toContain('storage:drainMirrors');
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    const row = audit.find((a) => a.action === 'servers.node.retire_requested')!;
    expect(row.actorType).toBe('admin');
    expect(row.actorId).toBeTruthy();
  });

  test('where a retirement waits is projected; a wait the sweep meets again is one event', async () => {
    const { t, serverId, intentId } = await seedLiveDirect();
    const at = Date.now() - 60_000;
    const retirementId = await t.run(async (ctx) => {
      const id = await ctx.db.insert('panelRetirements', {
        backendServerId: serverId,
        intentId,
        stage: 'draining',
        disposition: 'keep-dark',
        requestedBy: 'admin',
        events: [{ at, code: 'requested' }],
        createdAt: at,
        updatedAt: at,
      });
      await ctx.db.patch(intentId, { retirementId: id, state: 'retiring' });
      return id;
    });
    const mark = (code: string, step: 'origin' | 'addresses') =>
      t.mutation(internal.nodeRetirement.mark, { retirementId, code, step });
    await mark('servers.relay_draining', 'origin');
    await mark('servers.relay_draining', 'origin');
    await mark('servers.op_running', 'addresses');
    const r = (await t.run((ctx) => ctx.db.get(retirementId)))!;
    expect(r.events.map((e) => e.code)).toEqual([
      'requested',
      'servers.relay_draining',
      'servers.op_running',
    ]);
    expect(r.step).toBe('addresses');
    const call = await adminCall(t);
    const list = (await (await call('GET', 'nodes/intents')).json()) as {
      intents: unknown[];
    };
    const view = list.intents
      .map((i) => NodeIntentView.parse(i))
      .find((i) => i.id === (intentId as string))!;
    expect(view.retirement).toEqual({
      stage: 'draining',
      code: 'servers.op_running',
      step: 'addresses',
      requestedBy: 'admin',
      decision: false,
      requestedAt: new Date(at).toISOString(),
      since: new Date(r.events[2]!.at).toISOString(),
    });
  });
});

describe('a direct node with long names', () => {
  test('a generated three-word name and long server names: every address is made, each remark fits', async () => {
    const names = [
      'decoy-a.example',
      'a-much-longer-server-name.decoy-a.example',
      'another-long-one.decoy-a.example',
    ];
    const { t, panel, intentId } = await seedLiveDirect({
      nodeName: 'yammers-differs-noodled',
      names,
    });
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent.state).toBe('ready');
    expect(intent.addressUuids).toHaveLength(names.length);
    const mine = panel.hosts.filter((h) =>
      String(h.remark).startsWith('yammers-differs-noodled | '),
    );
    expect(mine.map((h) => h.sni).sort()).toEqual([...names].sort());
    for (const h of mine) expect(String(h.remark).length).toBeLessThanOrEqual(40);
  });

  test('a 3.x backend (numeric user ids): the test link reads its credential by the bare id', async () => {
    // FCP stores a 3.x user id scoped (`<serverId>:<id>`); the backend only knows the bare id.
    const { t, panel, intentId } = await seedLiveDirect({ userIds: 'numeric' });
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    expect(built.link).toMatch(/^vless:\/\//);
    const creds = await t.run((ctx) => ctx.db.query('edgeTestCredentials').collect());
    expect(creds[0]!.backendUserId).toMatch(/^[^:]+:\d+$/);
    expect(panel.users.some((u) => typeof u.id === 'number' && !u.uuid)).toBe(true);
  });

  test('the test link of a transport that runs VLESS Encryption carries its client string', async () => {
    const { t, panel, intentId } = await seedLiveDirect();
    const encryptionOf = async () =>
      new URL(
        (await t.action(internal.nodeActivation.buildDirectTestLink, { intentId })).link,
      ).searchParams.get('encryption');
    expect(await encryptionOf()).toBe('none');
    // The same transport, now encrypted on the backend: a link that still said
    // `none` would be refused by it.
    const server = generateVlessEncryption().decryption;
    const reality = (panel.profiles[0].config.inbounds as any[]).find(
      (i) => i.streamSettings?.security === 'reality',
    );
    reality.settings = { ...reality.settings, decryption: server };
    expect(await encryptionOf()).toBe(clientEncryption(server));
  });

  test('the test link of a node with a 30-character name: its backend user fits the 36-character cap', async () => {
    // The fake backend refuses a name over the cap with a 400, as the real one does.
    const nodeName = 'a-thirty-character-node-name-x';
    expect(nodeName).toHaveLength(30);
    const { t, intentId } = await seedLiveDirect({ nodeName });
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    expect(built.link).toMatch(/^vless:\/\//);
    const creds = await t.run((ctx) => ctx.db.query('edgeTestCredentials').collect());
    expect(creds).toHaveLength(1);
    expect(creds[0]!.username).toMatch(BACKEND_USERNAME_RE);
    expect(creds[0]!.username.startsWith('fcp-test-link-a-thirty')).toBe(true);
  });
});

describe("reconcile refusals that are not the node's fault", () => {
  test('a write still in flight on the same address parks the node as pending, never blocked', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    const [own] = await t.run((c) => c.db.query('panelHosts').collect());
    await addFamilyName(t, serverId, panel);
    // An earlier attempt's create of the new address is still running.
    const identity = hostIdentity({
      remark: addressRemark('node-a', 'www.decoy-a.example'),
      inboundUuid: own!.configProfileInboundUuid!,
      address: own!.address,
      port: own!.port,
    });
    const anyOp = (await t.run((c) => c.db.query('panelOps').first()))!;
    await t.run((c) =>
      c.db.insert('panelClaims', {
        backendServerId: serverId,
        key: claimKey.hostIdentity(identity),
        opId: anyOp._id,
        generation: 1,
        claimedAt: Date.now(),
      }),
    );
    await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: 'node-a',
      mode: 'privacy-reality',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.10' },
        capabilities: { caddy: false, ipv6: false },
      },
    });
    const intent = await settled(() => t.run((c) => c.db.get(intentId)));
    expect(intent.state).toBe('pending');
    expect(intent.code).toBe('servers.op_running');
  });

  test('two server names that land on one compact remark stop the node, visibly, before any address', async () => {
    // A known pair whose seven-character tags coincide.
    const a = '1etmhq07oa38uyrx6dw.example.com';
    const b = '1myi4yqgexffqcgg5p0.example.com';
    expect(remarkTag(a)).toBe(remarkTag(b));
    const { t, panel, intentId } = await seedLiveDirect({
      nodeName: 'yammers-differs-noodled',
      names: [a, b],
      expectReady: false,
    });
    const intent = (await t.run((c) => c.db.get(intentId)))!;
    expect(intent.state).toBe('blocked');
    expect(intent.code).toBe('servers.address_remark_collision');
    expect(
      panel.hosts.filter((h) => String(h.remark).startsWith('yammers-differs-noodled')),
    ).toEqual([]);
  });
});

describe('the addresses a direct node owns', () => {
  test("an operator's Host named after the node is not the node's: on another transport, or under a remark FCP never writes", async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    const profile = panel.profiles[0];
    const reality = profile.inbounds.find((i: { tag: string }) => i.tag === TAG);
    const ws = profile.inbounds.find((i: { tag: string }) => i.tag !== TAG);
    const operatorHost = (uuid: string, remark: string, inboundUuid: string) => ({
      uuid,
      remark,
      address: 'cdn.example',
      port: 443,
      sni: 'cdn.example',
      inbound: { configProfileUuid: profile.uuid, configProfileInboundUuid: inboundUuid },
      isDisabled: false,
    });
    panel.hosts.push(
      operatorHost(UUID(300), 'node-a | cdn', ws.uuid),
      operatorHost(UUID(301), 'node-a | spare', reality.uuid),
    );
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    await t.mutation(internal.nodeIntents.reconcileNow, { intentId });
    const intent = await settled(() => t.run((c) => c.db.get(intentId)));
    expect(panel.hosts.map((h) => h.uuid)).toEqual(expect.arrayContaining([UUID(300), UUID(301)]));
    expect(panel.writes.filter((w) => w.call.startsWith('DELETE /api/hosts'))).toEqual([]);
    // The node's own address is still the only one it records.
    const own = panel.hosts.find((h) => h.remark === addressRemark('node-a', 'decoy-a.example'));
    expect(intent.addressUuids).toEqual([own.uuid]);
  });
});

describe('a parked reconcile', () => {
  const park = async (code: string, roleContactMsAgo: number) => {
    const { t, intentId } = await seedLiveDirect();
    const attemptId = 'attempt-test';
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    await t.run((ctx) =>
      ctx.db.patch(intentId, {
        claim: { attemptId, expiresAt: Date.now() + 60_000 },
        observed: { ...intent.observed, at: Date.now() - roleContactMsAgo },
        appliedAt: Date.now() - roleContactMsAgo,
      }),
    );
    const before = (await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect()))
      .length;
    await t.mutation(internal.nodeIntents.progress, {
      intentId,
      generation: intent.generation,
      attemptId,
      patch: { state: 'pending', code, release: true },
    });
    const after = await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect());
    return after.slice(before).map((s) => s.name);
  };

  test('is tried again shortly when it waits on something that settles by itself', async () => {
    expect(await park('servers.op_running', 60_000)).toContain('nodeIntents:resume');
    expect(await park('servers.node_offline', 60_000)).toContain('nodeIntents:resume');
  });

  test('waits for the sweep when an operator has to act, or the role stopped polling long ago', async () => {
    expect(await park('servers.manage_disabled', 60_000)).not.toContain('nodeIntents:resume');
    expect(await park('servers.op_running', 60 * 60_000)).not.toContain('nodeIntents:resume');
  });
});

describe('activating a direct node', () => {
  test('test link, bound confirmation, approval, candidate addresses, rehearsal, commit', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    expect(generateRealityKey().privateKey).toBeTruthy();

    // The isolated link: the credential's uuid, the endpoint, the live parameters.
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    expect(built.link).toMatch(
      /^vless:\/\/aaaaaaaa-1111-4222-8333-444444444444@203\.0\.113\.10:443\?/,
    );
    expect(built.link).toContain('security=reality');
    expect(built.link).toContain('flow=xtls-rprx-vision');
    expect(built.binding).toMatchObject({
      endpoint: '203.0.113.10:443',
      machineRevision: 1,
      params: { sni: 'decoy-a.example', fingerprint: 'chrome' },
    });
    const creds = await t.run((ctx) => ctx.db.query('edgeTestCredentials').collect());
    expect(creds).toHaveLength(1);
    expect(creds[0]!.nodeIntentId).toBe(intentId);
    // No secret of the link (the short id, the credential uuid) in what FCP keeps.
    const kept = JSON.stringify(
      await t.run(async (ctx) => [
        await ctx.db.query('panelNodeIntents').collect(),
        await ctx.db.query('auditLog').collect(),
      ]),
    );
    expect(kept).not.toContain(USER_UUID);

    // A confirmation whose endpoint moved is refused; the right one advances the ladder.
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await expect(
      t.mutation(internal.nodeActivation.confirmDirect, {
        intentId,
        binding: { ...binding, endpoint: '203.0.113.11:443' },
      }),
    ).rejects.toThrow(/confirmation_stale/);
    const confirmed = await t.mutation(internal.nodeActivation.confirmDirect, {
      intentId,
      binding,
    });
    expect(confirmed.stage).toBe('candidates_verified');

    // Review and approve: one run, the address still disabled, the gate closed.
    const review = await t.query(internal.nodeActivation.review, { intentId });
    expect(review.blockers).toEqual([]);
    expect(review.shape.mode).toBe('privacy-reality');
    expect(review.shape.addressTuples).toEqual([
      { address: '203.0.113.10', port: 443, sni: 'decoy-a.example' },
    ]);
    await expect(
      t.mutation(internal.nodeActivation.approve, { intentId, reviewHash: 'stale' }),
    ).rejects.toThrow(/review_stale/);
    const adminId = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'approver',
        displayName: 'Approver',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    const { runId } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: review.reviewHash,
      actorAdminId: adminId,
    });
    const run = await runUntil(
      () => t.run((ctx) => ctx.db.get(runId)),
      (s) => s !== 'running',
    );
    expect(run.state).toBe('committed');
    expect(panel.hosts).toHaveLength(1);
    expect(panel.hosts[0]!.isDisabled).toBe(false);
    // Every backend write of the activation names the admin who approved it;
    // FCP's own address work before it names the node's run, never "an admin".
    const audits = await t.run((ctx) => ctx.db.query('auditLog').collect());
    const hostWrites = audits.filter((a) => a.action.startsWith('servers.host.'));
    expect(hostWrites.find((a) => a.action === 'servers.host.update')).toMatchObject({
      actorType: 'admin',
      actorId: adminId,
    });
    expect(hostWrites.find((a) => a.action === 'servers.host.create')).toMatchObject({
      actorType: 'system',
      actorId: `node:${intentId}`,
    });
    expect(hostWrites.every((a) => a.actorType === 'system' || a.actorId === adminId)).toBe(true);
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent.activation.stage).toBe('live');
    expect(intent.delivery.disposition).toBe('live');
    expect(intent.approved).toMatchObject({
      reviewHash: review.reviewHash,
      committed: { hostUuids: [panel.hosts[0]!.uuid], edgeIds: [] },
    });
    expect(intent.delivery.exposure).toMatchObject({
      everLive: true,
      hosts: [panel.hosts[0]!.uuid],
    });
    expect((await gateOf(t, serverId)).state).toBe('open');
    // Nothing kept holds the node secret or the credential uuid.
    const after = JSON.stringify(
      await t.run(async (ctx) => [
        await ctx.db.query('panelActivationRuns').collect(),
        await ctx.db.query('panelNodeIntents').collect(),
      ]),
    );
    expect(after).not.toContain('panel-node-secret-placeholder');
  });

  test('a failed rehearsal releases nothing: the addresses go back to disabled, the node is parked, a fresh approval commits', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
    // The backend's bodies will not carry the node (the fake serves another key).
    panel.profiles[0].publicKeyByTag[TAG] = 'not-the-key';
    const review = await t.query(internal.nodeActivation.review, { intentId });
    const { runId } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: review.reviewHash,
    });
    const run = await runUntil(
      () => t.run((ctx) => ctx.db.get(runId)),
      (s) => s !== 'running',
    );
    expect(run.state).toBe('blocked');
    expect(run.code).toBe('servers.rehearsal_failed');
    expect(run.rehearsal?.ok).toBe(false);
    expect(panel.hosts[0]!.isDisabled).toBe(true);
    // The node is parked where it can be approved again; nothing is served.
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent.activation.stage).toBe('awaiting_approval');
    expect(intent.activation.currentRunId).toBeUndefined();
    expect(intent.delivery.disposition).toBe('staged');
    expect(intent.approved).toBeUndefined();
    expect((await gateOf(t, serverId)).state).toBe('blocked');

    // With the cause fixed, a fresh approval starts a fresh run and commits.
    const { realityPublicKey } = await import('./lib/backend/digest');
    panel.profiles[0].publicKeyByTag[TAG] = realityPublicKey(
      panel.profiles[0].config.inbounds[0].streamSettings.realitySettings.privateKey,
    );
    const again = await t.query(internal.nodeActivation.review, { intentId });
    expect(again.blockers).toEqual([]);
    const { runId: runId2 } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: again.reviewHash,
    });
    expect(runId2).not.toBe(runId);
    const run2 = await runUntil(
      () => t.run((ctx) => ctx.db.get(runId2)),
      (s) => s !== 'running',
    );
    expect(run2.state).toBe('committed');
    expect((await t.run((ctx) => ctx.db.get(runId)))!.state).toBe('superseded');
    expect((await gateOf(t, serverId)).state).toBe('open');
  });

  test('a moved observation supersedes the run and a stale commit is refused', async () => {
    const { t, panel, intentId } = await seedLiveDirect();
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
    const review = await t.query(internal.nodeActivation.review, { intentId });
    // An in-place machine change before the run commits: the review is stale, the run superseded.
    await t.mutation(internal.nodeIntents.patchSettings, {
      intentId,
      patch: { nodePort: 2223 },
    });
    await expect(
      t.mutation(internal.nodeActivation.approve, { intentId, reviewHash: review.reviewHash }),
    ).rejects.toThrow(/machine_not_ready|review_stale|direct_unconfirmed/);
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent.machineRevision).toBe(2);
    expect(intent.activation.stage).toBe('bootstrap_available');
    expect(panel.hosts[0]!.isDisabled).toBe(true);
  });

  test('a node that already serves members is adopted live with its addresses; an enrolled name is refused', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    // A second node the backend already runs on the same transport, with an address of its own.
    const transportUuid = panel.profiles[0].inbounds[0].uuid as string;
    panel.nodes.push({
      uuid: UUID(200),
      name: 'legacy-a',
      address: '203.0.113.20',
      port: 2222,
      countryCode: 'XX',
      isDisabled: false,
      lastStatusChange: 't0',
      configProfile: {
        activeConfigProfileUuid: panel.profiles[0].uuid,
        activeInbounds: [{ uuid: transportUuid, tag: TAG }],
      },
    });
    panel.hosts.push({
      uuid: UUID(201),
      remark: 'legacy-a-reality',
      address: '203.0.113.20',
      port: 443,
      sni: 'decoy-a.example',
      inbound: {
        configProfileUuid: panel.profiles[0].uuid,
        configProfileInboundUuid: transportUuid,
      },
      isDisabled: false,
    });
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    const r = await t.mutation(internal.nodeIntents.adoptNode, {
      backendServerId: serverId,
      nodeUuid: UUID(200),
      mode: 'privacy-reality',
    });
    expect(r.addresses).toBe(1);
    const adopted = (await t.run((ctx) => ctx.db.get(r.intentId)))!;
    expect(adopted).toMatchObject({
      name: 'legacy-a',
      mode: 'privacy-reality',
      activation: { stage: 'live' },
      delivery: { disposition: 'live' },
      approved: { committed: { hostUuids: [UUID(201)] } },
      addressUuids: [UUID(201)],
      adopted: { externallyFronted: false },
    });
    expect(
      (
        await gateOfNode(t, {
          backendServerId: serverId,
          nodeName: 'legacy-a',
        })
      ).state,
    ).toBe('open');
    // The enrolled node cannot be adopted twice; an unknown one is not found.
    await expect(
      t.mutation(internal.nodeIntents.adoptNode, {
        backendServerId: serverId,
        nodeUuid: (await t.run((ctx) => ctx.db.get(intentId)))!.nodeUuid!,
        mode: 'privacy-reality',
      }),
    ).rejects.toThrow(/node_exists/);
    await expect(
      t.mutation(internal.nodeIntents.adoptNode, {
        backendServerId: serverId,
        nodeUuid: UUID(200),
        mode: 'freedom-ws',
      }),
    ).rejects.toThrow(/node_exists|node_not_on_mode/);
  });

  // Nothing runs an adopted machine, so no role ever reports its wipe: the
  // admin who cleaned it up closes the ladder instead.
  test('an adopted node is retired by an admin confirming its machine is gone', async () => {
    const { t, serverId, panel } = await seedLiveDirect();
    const transportUuid = panel.profiles[0].inbounds[0].uuid as string;
    panel.nodes.push({
      uuid: UUID(300),
      name: 'legacy-b',
      address: '203.0.113.30',
      port: 2222,
      countryCode: 'XX',
      isDisabled: false,
      lastStatusChange: 't0',
      configProfile: {
        activeConfigProfileUuid: panel.profiles[0].uuid,
        activeInbounds: [{ uuid: transportUuid, tag: TAG }],
      },
    });
    // The Host its members dial (a direct node is adopted with its addresses).
    panel.hosts.push({
      uuid: UUID(301),
      remark: 'legacy-b-reality',
      address: '203.0.113.30',
      port: 443,
      sni: 'decoy-a.example',
      inbound: {
        configProfileUuid: panel.profiles[0].uuid,
        configProfileInboundUuid: transportUuid,
      },
      isDisabled: false,
    });
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    const { intentId } = await t.mutation(internal.nodeIntents.adoptNode, {
      backendServerId: serverId,
      nodeUuid: UUID(300),
      mode: 'privacy-reality',
    });
    // Its retirement has run its course: everything FCP made is gone and the
    // backend row with it, so the machine is all that is left.
    const retirementId = await t.run(async (ctx) => {
      const id = await ctx.db.insert('panelRetirements', {
        backendServerId: serverId,
        intentId,
        stage: 'panel_removed',
        disposition: 'keep-dark',
        requestedBy: 'admin',
        events: [],
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
      await ctx.db.patch(intentId, { retirementId: id, state: 'retiring' });
      return id;
    });
    // Before `ready_to_wipe` there is nothing to confirm.
    await expect(t.mutation(internal.nodeIntents.markWiped, { intentId })).rejects.toThrow(
      /retirement_stage/,
    );
    await t.run((ctx) => ctx.db.patch(retirementId, { stage: 'ready_to_wipe' }));
    const admin = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'ops',
        displayName: 'Ops',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    const out = await t.mutation(internal.nodeIntents.markWiped, { intentId, byAdminId: admin });
    expect(out.stage).toBe('retired');
    const done = (await t.run((ctx) => ctx.db.get(retirementId)))!;
    expect(done.stage).toBe('retired');
    expect(done.events.map((e) => e.code)).toEqual(['wiped_by_admin', 'retired']);
    expect((await t.run((ctx) => ctx.db.get(intentId)))!.state).toBe('retired');
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    const row = audit.find((a) => a.action === 'servers.node.retired')!;
    expect(row.actorType).toBe('admin');
    expect((row.payload as { confirmedBy?: string }).confirmedBy).toBe('admin');
  });

  // A node the role runs whose machine is gone (destroyed, or wiped by hand)
  // before the role wiped it: nothing will ever ack, so an admin vouches for it,
  // but only once the role's own ack is overdue.
  test("a role-run node whose machine is gone is retired by an admin once the role's ack is overdue", async () => {
    const { t, serverId, intentId } = await seedLiveDirect();
    expect((await t.run((ctx) => ctx.db.get(intentId)))!.adopted ?? false).toBe(false);
    const readyAt = Date.now() - 10 * 60_000;
    const retirementId = await t.run(async (ctx) => {
      const id = await ctx.db.insert('panelRetirements', {
        backendServerId: serverId,
        intentId,
        stage: 'panel_removed',
        disposition: 'keep-dark',
        requestedBy: 'admin',
        events: [{ at: readyAt - 60_000, code: 'panel_removed' }],
        createdAt: readyAt - 120_000,
        updatedAt: readyAt,
      });
      await ctx.db.patch(intentId, { retirementId: id, state: 'retiring' });
      return id;
    });
    const call = await adminCall(t);
    const wiped = () => call('POST', `nodes/intents/${intentId}/wiped`, {});
    // Before `ready_to_wipe` there is nothing to confirm.
    const early = await wiped();
    expect(early.status).toBeGreaterThanOrEqual(400);
    expect((await early.json()).error.code).toBe('servers.retirement_stage');
    // At `ready_to_wipe` for 10 minutes: the role may still ack, so not yet.
    await t.run(async (ctx) => {
      const r = (await ctx.db.get(retirementId))!;
      await ctx.db.patch(retirementId, {
        stage: 'ready_to_wipe',
        events: [...r.events, { at: readyAt, code: 'ready_to_wipe' }],
      });
    });
    const soon = await wiped();
    expect(soon.status).toBeGreaterThanOrEqual(400);
    expect((await soon.json()).error.code).toBe('servers.wipe_not_due');
    expect((await t.run((ctx) => ctx.db.get(retirementId)))!.stage).toBe('ready_to_wipe');
    // 31 minutes: the admin's confirmation closes the ladder.
    await t.run(async (ctx) => {
      const r = (await ctx.db.get(retirementId))!;
      await ctx.db.patch(retirementId, {
        events: r.events.map((e) =>
          e.code === 'ready_to_wipe' ? { ...e, at: Date.now() - 31 * 60_000 } : e,
        ),
      });
    });
    const ok = await wiped();
    expect(ok.status).toBe(200);
    expect((await ok.json()).stage).toBe('retired');
    const done = (await t.run((ctx) => ctx.db.get(retirementId)))!;
    expect(done.stage).toBe('retired');
    expect(done.events.map((e) => e.code)).toEqual([
      'panel_removed',
      'ready_to_wipe',
      'wiped_unchecked',
      'retired',
    ]);
    expect((await t.run((ctx) => ctx.db.get(intentId)))!.state).toBe('retired');
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    const row = audit.find((a) => a.action === 'servers.node.retired')!;
    expect(row.actorType).toBe('admin');
    expect(row.actorId).toBeTruthy();
    expect(row.payload).toMatchObject({ confirmedBy: 'admin', unchecked: true });
  });

  test('retiring a node revokes its own token, never a token that acts for more', async () => {
    for (const shape of ['node', 'fleet'] as const) {
      const { t, serverId, intentId } = await seedLiveDirect();
      let olderId: Id<'apiTokens'> | undefined;
      const tokenId = await t.run(async (ctx) => {
        const admin = await ctx.db.insert('adminUsers', {
          username: `minter-${shape}`,
          displayName: 'M',
          isActive: true,
          updatedAt: Date.now(),
        });
        const older = await ctx.db.insert('apiTokens', {
          name: 'older',
          tokenHash: `hash-older-${shape}`,
          tokenPrefix: 'fsv1_y',
          createdByAdminId: admin,
          scopes: ['admin:edges:register'],
          subjectType: 'service',
          edgeRegistration: { backendServerIds: [serverId], nodeNames: ['node-a'] },
          updatedAt: Date.now(),
        });
        olderId = older;
        const id = await ctx.db.insert('apiTokens', {
          name: shape,
          tokenHash: `hash-${shape}`,
          tokenPrefix: 'fsv1_x',
          createdByAdminId: admin,
          scopes: shape === 'node' ? ['admin:edges:register'] : ['admin:servers:write'],
          subjectType: 'service',
          ...(shape === 'node'
            ? { edgeRegistration: { backendServerIds: [serverId], nodeNames: ['node-a'] } }
            : {}),
          updatedAt: Date.now(),
        });
        const r = await ctx.db.insert('panelRetirements', {
          backendServerId: serverId,
          intentId,
          stage: 'ready_to_wipe',
          disposition: 'keep-dark',
          requestedBy: 'role',
          events: [{ at: Date.now(), code: 'ready_to_wipe' }],
          createdAt: Date.now(),
          updatedAt: Date.now(),
        });
        await ctx.db.patch(intentId, {
          retirementId: r,
          state: 'retiring',
          tokenId: id,
          // An older node token whose installer code was swept long ago.
          ...(shape === 'node' ? { tokenIds: [older, id] } : {}),
        });
        return id;
      });
      await t.mutation(internal.nodeIntents.markWiped, { intentId });
      const tok = (await t.run((ctx) => ctx.db.get(tokenId)))!;
      if (shape === 'node') expect(tok.revokedAt).toBeTypeOf('number');
      else expect(tok.revokedAt).toBeUndefined();
      const older = (await t.run((ctx) => ctx.db.get(olderId!)))!;
      // Kept on the node (tokenIds): revoked too. Not on the node: left alone.
      if (shape === 'node') expect(older.revokedAt).toBeTypeOf('number');
      else expect(older.revokedAt).toBeUndefined();
      const row = (await t.run((ctx) => ctx.db.query('auditLog').collect())).find(
        (a) => a.action === 'servers.node.retired',
      )!;
      expect(row.payload).toMatchObject({ tokensRevoked: shape === 'node' ? 2 : 0 });
    }
  });

  test('a reported move that is rejected changes nothing, and a private address is refused', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    const before = (await t.run((ctx) => ctx.db.get(intentId)))!;
    const report = (v4: string) =>
      t.mutation(internal.nodeIntents.enroll, {
        backendServerId: serverId,
        name: 'node-a',
        mode: 'privacy-reality',
        contractVersion: 2,
        observed: {
          management: { address: '192.0.2.10', port: 2222 },
          publicIps: { v4 },
          capabilities: { caddy: false, ipv6: false },
        },
      });
    for (const v4 of ['10.0.0.5', '127.0.0.1', '169.254.169.254', '100.64.0.1'])
      await expect(report(v4)).rejects.toThrow(/public address/);
    await report('203.0.113.13');
    const seen = await heldAt(t, intentId);
    // A later report replaces what the admin looked at: the old decision is refused.
    await new Promise((r) => setTimeout(r, 5));
    await report('203.0.113.12');
    await expect(
      t.mutation(internal.nodeIntents.decideEndpoint, {
        intentId,
        approve: true,
        expectedAt: seen,
      }),
    ).rejects.toThrow(/another address since/);
    const held = await settled(() => t.run((ctx) => ctx.db.get(intentId)));
    expect(held.pendingEndpoint?.publicIps.v4).toBe('203.0.113.12');
    expect(held.machineRevision).toBe(before.machineRevision);
    expect(held.observed.publicIps).toEqual(before.observed.publicIps);
    await t.mutation(internal.nodeIntents.decideEndpoint, {
      intentId,
      approve: false,
      expectedAt: await heldAt(t, intentId),
    });
    const after = await settled(() => t.run((ctx) => ctx.db.get(intentId)));
    expect(after.pendingEndpoint).toBeUndefined();
    expect(after.delivery.disposition).toBe(before.delivery.disposition);
    expect(after.observed.publicIps).toEqual(before.observed.publicIps);
    expect(panel.hosts.every((h: { address: string }) => h.address !== '203.0.113.12')).toBe(true);
    const actions = (await t.run((ctx) => ctx.db.query('auditLog').collect())).map((a) => a.action);
    expect(actions).toContain('servers.node.endpoint_rejected');
    expect(actions).not.toContain('servers.node.drift');
    // Nothing waits any more.
    await expect(
      t.mutation(internal.nodeIntents.decideEndpoint, {
        intentId,
        approve: true,
        expectedAt: new Date().toISOString(),
      }),
    ).rejects.toThrow(/No new address/);
  });

  test("the role's own wipe ack needs no wait and is not marked unchecked", async () => {
    const { t, serverId, intentId } = await seedLiveDirect();
    const retirementId = await t.run(async (ctx) => {
      const id = await ctx.db.insert('panelRetirements', {
        backendServerId: serverId,
        intentId,
        stage: 'ready_to_wipe',
        disposition: 'keep-dark',
        requestedBy: 'role',
        events: [{ at: Date.now(), code: 'ready_to_wipe' }],
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
      await ctx.db.patch(intentId, { retirementId: id, state: 'retiring' });
      return id;
    });
    expect((await t.mutation(internal.nodeIntents.markWiped, { intentId })).stage).toBe('retired');
    const done = (await t.run((ctx) => ctx.db.get(retirementId)))!;
    expect(done.events.map((e) => e.code)).toEqual(['ready_to_wipe', 'wiped', 'retired']);
    const row = (await t.run((ctx) => ctx.db.query('auditLog').collect())).find(
      (a) => a.action === 'servers.node.retired',
    )!;
    expect(row.actorType).toBe('system');
    expect(row.payload).not.toHaveProperty('unchecked');
    expect(row.payload).not.toHaveProperty('confirmedBy');
  });

  // The retirement's own Host delete, sent and not yet seen gone, waits in its
  // own words, and a later pass looks at that delete again instead of asking a
  // second time (which the Host's claim would refuse as another change).
  test('a retirement waits on its own address delete in its own words and never sends it twice', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    const own = panel.hosts.find((h) => h.remark === addressRemark('node-a', 'decoy-a.example'))!;
    expect(own).toBeTruthy();
    // The backend takes the delete but still lists the Host.
    const inner = globalThis.fetch;
    let keep = true;
    vi.stubGlobal('fetch', async (input: string | URL, init: RequestInit = {}) => {
      const res = await inner(input, init);
      const url = new URL(typeof input === 'string' ? input : input.toString());
      if (
        keep &&
        (init.method ?? 'GET').toUpperCase() === 'DELETE' &&
        url.pathname === `/api/hosts/${own.uuid}` &&
        !panel.hosts.some((h) => h.uuid === own.uuid)
      )
        panel.hosts.push(own);
      return res;
    });
    const retirementId = await t.run(async (ctx) => {
      const id = await ctx.db.insert('panelRetirements', {
        backendServerId: serverId,
        intentId,
        stage: 'draining',
        disposition: 'keep-dark',
        requestedBy: 'admin',
        events: [{ at: Date.now(), code: 'requested' }],
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
      await ctx.db.patch(intentId, { retirementId: id, state: 'retiring' });
      return id;
    });
    const retirement = async () => (await t.run((ctx) => ctx.db.get(retirementId)))!;
    const deletes = () => panel.writes.filter((w) => w.call === `DELETE /api/hosts/${own.uuid}`);
    await t.action(internal.nodeRetirement.advance, { retirementId });
    expect(await retirement()).toMatchObject({
      stage: 'draining',
      step: 'addresses',
      code: 'servers.retire_address_unconfirmed',
    });
    await t.action(internal.nodeRetirement.advance, { retirementId });
    const r = await retirement();
    expect(r).toMatchObject({ step: 'addresses', code: 'servers.retire_address_unconfirmed' });
    expect(r.events.map((e) => e.code)).not.toContain('servers.op_running');
    expect(deletes()).toHaveLength(1);
    // The backend shows it gone: the ladder moves past the addresses.
    keep = false;
    panel.hosts.splice(
      panel.hosts.findIndex((h) => h.uuid === own.uuid),
      1,
    );
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    await t.action(internal.nodeRetirement.advance, { retirementId });
    expect((await retirement()).step).not.toBe('addresses');
    expect(deletes()).toHaveLength(1);
  });

  test('a profile edit closes every enrolled node on the transport and needs a treatment for the rest', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    // Take the enrolled node live first.
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
    const review = await t.query(internal.nodeActivation.review, { intentId });
    const { runId } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: review.reviewHash,
    });
    await runUntil(
      () => t.run((ctx) => ctx.db.get(runId)),
      (s) => s !== 'running',
    );
    expect((await gateOf(t, serverId)).state).toBe('open');
    // A node FCP does not manage runs the same transport.
    const transportUuid = panel.profiles[0].inbounds[0].uuid as string;
    panel.nodes.push({
      uuid: UUID(300),
      name: 'stranger',
      address: '203.0.113.30',
      port: 2222,
      countryCode: 'XX',
      isDisabled: false,
      lastStatusChange: 't0',
      configProfile: {
        activeConfigProfileUuid: panel.profiles[0].uuid,
        activeInbounds: [{ uuid: transportUuid, tag: TAG }],
      },
    });
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    // The transition is opened directly (the profile-patch request calls it).
    await expect(
      t.run((ctx) =>
        closeForSharedChange(ctx, {
          backendServerId: serverId,
          transportUuids: [transportUuid],
          reason: 'profile',
        }),
      ),
    ).rejects.toThrow(/unmanaged_nodes_affected/);
    const out = await t.run((ctx) =>
      closeForSharedChange(ctx, {
        backendServerId: serverId,
        transportUuids: [transportUuid],
        reason: 'profile',
        unmanaged: 'hold',
      }),
    );
    expect(out.closed).toEqual(['node-a']);
    expect(out.held).toEqual(['stranger']);
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent.delivery.disposition).toBe('unavailable');
    expect(intent.maintenance?.reason).toBe('profile');
    expect(intent.activation.stage).toBe('awaiting_approval');
    expect((await gateOf(t, serverId)).state).toBe('blocked');
    // The unmanaged node is held closed by name until released.
    const strangerGate = () => gateOfNode(t, { backendServerId: serverId, nodeName: 'stranger' });
    expect((await strangerGate()).state).toBe('blocked');
    const holds = await t.query(internal.nodeIntents.holdsView, { backendServerId: serverId });
    expect(holds).toHaveLength(1);
    await t.mutation(internal.nodeIntents.releaseHold, {
      holdId: holds[0]!.id as Id<'panelMaintenanceHolds'>,
    });
    expect((await strangerGate()).state).toBe('open');
    // The enrolled node stays closed: it reopens only through its own approval.
    expect((await gateOf(t, serverId)).state).toBe('blocked');
  });

  test('a moved endpoint under a live node is held; approved, it is drift: the gate closes, the address follows, the tick is gone', async () => {
    const { t, serverId, panel, intentId } = await seedLiveDirect();
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
    const review = await t.query(internal.nodeActivation.review, { intentId });
    const { runId } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: review.reviewHash,
    });
    await runUntil(
      () => t.run((ctx) => ctx.db.get(runId)),
      (s) => s !== 'running',
    );
    expect((await gateOf(t, serverId)).state).toBe('open');

    // The role reports a new public address: the committed address's tuple is dead.
    await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: 'node-a',
      mode: 'privacy-reality',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.11' },
        capabilities: { caddy: false, ipv6: false },
      },
    });
    // Held for an admin: the node serves on at its address.
    const held = await settled(() => t.run((ctx) => ctx.db.get(intentId)));
    expect(held.pendingEndpoint?.publicIps.v4).toBe('203.0.113.11');
    expect(held.delivery.disposition).toBe('live');
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect(panel.hosts[0]!.address).not.toBe('203.0.113.11');

    await t.mutation(internal.nodeIntents.decideEndpoint, {
      intentId,
      approve: true,
      expectedAt: await heldAt(t, intentId),
    });
    const intent = await settled(() => t.run((ctx) => ctx.db.get(intentId)));
    expect(intent.delivery.disposition).toBe('unavailable');
    expect(intent.maintenance?.reason).toBe('drift');
    expect(intent.activation.currentRunId).toBeUndefined();
    expect(intent.activation.evidence.some((e) => e.kind === 'direct_confirmed')).toBe(false);
    expect(intent.activation.stage).not.toBe('live');
    expect((await gateOf(t, serverId)).state).toBe('blocked');
    // The existing address now carries the new endpoint; the approved snapshot is untouched.
    expect(panel.hosts).toHaveLength(1);
    expect(panel.hosts[0]!.address).toBe('203.0.113.11');
    expect(intent.approved?.reviewHash).toBe(review.reviewHash);
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audit.some((a) => a.action === 'servers.node.drift')).toBe(true);
  });
  // A family rollout adding a name gives a live node an address it was never
  // verified or approved for: it stays live on what members hold, and the new
  // one is a candidate that needs the tick and a fresh approval.
  test('a name the family adds is a candidate: the node stays live, the tick and the approval are taken again', async () => {
    const { t, serverId, panel, intentId } = await liveAndCommitted();
    const before = await gateVersionOf(t, serverId);
    expect(panel.hosts).toHaveLength(1);

    // The transport now lists a second name, through FCP's own write (a family
    // rollout): the profile's token moves, and it is not a foreign edit.
    await addFamilyName(t, serverId, panel);
    await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: 'node-a',
      mode: 'privacy-reality',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.10' },
        capabilities: { caddy: false, ipv6: false },
      },
    });
    const intent = await settled(() => t.run((c) => c.db.get(intentId)));
    // Not drift: members keep the committed address, nothing is closed.
    expect(intent.delivery.disposition).toBe('live');
    expect(intent.maintenance).toBeUndefined();
    expect((await gateOf(t, serverId)).state).toBe('open');
    // But the node is no longer verified, and the workflow offers approval again.
    expect(intent.activation.stage).toBe('machine_ready');
    expect(intent.activation.evidence.some((e) => e.kind === 'direct_confirmed')).toBe(false);
    expect(await gateVersionOf(t, serverId)).toBeGreaterThan(before);
    // The new address exists, disabled, beside the committed one.
    expect(panel.hosts).toHaveLength(2);
    const added = panel.hosts.find((h) => h.sni === 'www.decoy-a.example');
    expect(added.isDisabled).toBe(true);
    expect(intent.addressUuids).toHaveLength(2);
  });

  // The tick proves what the operator tested: every name the node now
  // serves, the one the family added among them, never the first alone.
  test('the re-tick after a name was added covers every name: a confirmation of the first name alone is refused', async () => {
    const { t, serverId, panel, intentId } = await liveAndCommitted();
    await addFamilyName(t, serverId, panel);
    await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: 'node-a',
      mode: 'privacy-reality',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.10' },
        capabilities: { caddy: false, ipv6: false },
      },
    });
    await settled(() => t.run((c) => c.db.get(intentId)));
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    expect(built.links.map((l) => l.sni)).toEqual(['decoy-a.example', 'www.decoy-a.example']);
    expect(built.links[1]!.link).toContain('sni=www.decoy-a.example');
    expect(built.link).toBe(built.links[0]!.link);
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    expect(binding.params.names).toEqual(['decoy-a.example', 'www.decoy-a.example']);
    await expect(
      t.mutation(internal.nodeActivation.confirmDirect, {
        intentId,
        binding: { ...binding, params: { ...binding.params, names: ['decoy-a.example'] } },
      }),
    ).rejects.toThrow(/confirmation_stale/);
    const confirmed = await t.mutation(internal.nodeActivation.confirmDirect, {
      intentId,
      binding,
    });
    expect(confirmed.stage).toBe('candidates_verified');
  });

  // A direct body passes to members as the backend serves it: an address
  // enabled while the gate is open would reach them before any commit.
  test('a live node cannot enable a new address with its gate open: approval asks for maintenance first', async () => {
    const { t, serverId, panel, intentId } = await liveAndCommitted();
    await addFamilyName(t, serverId, panel);
    await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: 'node-a',
      mode: 'privacy-reality',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.10' },
        capabilities: { caddy: false, ipv6: false },
      },
    });
    await settled(() => t.run((c) => c.db.get(intentId)));
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
    const review = await t.query(internal.nodeActivation.review, { intentId });
    expect(review.shape.addressTuples).toHaveLength(2);
    expect(review.blockers).toEqual(['servers.maintenance_required']);
    await expect(
      t.mutation(internal.nodeActivation.approve, { intentId, reviewHash: review.reviewHash }),
    ).rejects.toThrow(/maintenance_required/);
    // Members keep the committed address; the new one was never enabled.
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect(panel.hosts.find((h) => h.sni === 'www.decoy-a.example').isDisabled).toBe(true);
  });

  // The admin's one Approve: the approval closes the gate itself when that is
  // all it needs, and the commit opens it again.
  test('one approval closes a live node when that is all it needs, and its commit opens it again', async () => {
    const { t, serverId, panel, intentId } = await liveAndCommitted();
    await addFamilyName(t, serverId, panel);
    await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: 'node-a',
      mode: 'privacy-reality',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.10' },
        capabilities: { caddy: false, ipv6: false },
      },
    });
    await settled(() => t.run((c) => c.db.get(intentId)));
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
    const review = await t.query(internal.nodeActivation.review, { intentId });
    expect(review.blockers).toEqual(['servers.maintenance_required']);
    // A review read before something moved closes nothing.
    await expect(
      t.mutation(internal.nodeActivation.approve, {
        intentId,
        reviewHash: 'stale',
        closeGate: true,
      }),
    ).rejects.toThrow(/review_stale/);
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect((await t.run((c) => c.db.get(intentId)))!.maintenance).toBeUndefined();

    const { runId } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: review.reviewHash,
      closeGate: true,
    });
    // Closed from the approval: members are held off the node until the commit.
    const closed = (await t.run((c) => c.db.get(intentId)))!;
    expect(closed.maintenance).toBeUndefined();
    expect(closed.activation.stage).toBe('activating');
    expect(closed.delivery.disposition).toBe('activating');
    const actions = (await t.run((c) => c.db.query('auditLog').collect())).map((r) => r.action);
    expect(actions).toEqual(
      expect.arrayContaining([
        'servers.node.maintenance_started',
        'servers.node.maintenance_finished',
        'servers.node.approved',
      ]),
    );
    const run = await runUntil(
      () => t.run((c) => c.db.get(runId)),
      (state) => state !== 'running',
    );
    expect(run.state).toBe('committed');
    expect((await t.run((c) => c.db.get(intentId)))!.delivery.disposition).toBe('live');
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect(panel.hosts.find((h) => h.sni === 'www.decoy-a.example').isDisabled).toBe(false);
  });

  test('closing the gate is no way past another blocker', async () => {
    const { t, intentId } = await liveAndCommitted();
    const review = await t.query(internal.nodeActivation.review, { intentId });
    await t.run((c) => c.db.patch(intentId, { state: 'retiring' as const }));
    await expect(
      t.mutation(internal.nodeActivation.approve, {
        intentId,
        reviewHash: review.reviewHash,
        closeGate: true,
      }),
    ).rejects.toThrow(/node_retiring/);
    expect((await t.run((c) => c.db.get(intentId)))!.maintenance).toBeUndefined();
  });

  // One entry says nothing about the others: the rehearsal reads every
  // candidate address, with the name it is there to serve.
  test('the rehearsal refuses a body that carries only one of two addresses', async () => {
    const { t, serverId, panel, intentId } = await liveAndCommitted();
    await addFamilyName(t, serverId, panel);
    await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: 'node-a',
      mode: 'privacy-reality',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: '203.0.113.10' },
        capabilities: { caddy: false, ipv6: false },
      },
    });
    await settled(() => t.run((c) => c.db.get(intentId)));
    // Maintenance closes the gate; finishing it starts a fresh activation that
    // runs with the gate closed, as a first activation does.
    const call = await adminCall(t);
    expect(
      (await call('POST', `nodes/intents/${intentId}/maintenance`, { start: true })).status,
    ).toBe(200);
    expect((await gateOf(t, serverId)).state).toBe('blocked');
    await t.mutation(internal.nodeIntents.finishMaintenance, { intentId });
    await settled(() => t.run((c) => c.db.get(intentId)));
    // The backend leaves the second name out of every body it serves.
    const whole = panel.bodyFor;
    panel.bodyFor = (ua: string) =>
      whole(ua)
        .split('\n')
        .filter((line) => !line.includes('www.decoy-a.example'))
        .join('\n');
    const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
    const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
    await t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
    const review = await t.query(internal.nodeActivation.review, { intentId });
    expect(review.shape.addressTuples).toHaveLength(2);
    expect(review.blockers).toEqual([]);
    const { runId } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: review.reviewHash,
    });
    const run = await runUntil(
      () => t.run((c) => c.db.get(runId)),
      (state) => state !== 'running',
    );
    expect(run.state).toBe('blocked');
    expect(run.code).toBe('servers.rehearsal_failed');
    expect(run.rehearsal?.detail).toContain('www.decoy-a.example');
    // What the run turned on is off again; the address that was on before it
    // ran stays as it was. Nobody was served meanwhile: the gate is closed.
    expect(panel.hosts.find((h) => h.sni === 'www.decoy-a.example').isDisabled).toBe(true);
    expect(panel.hosts.find((h) => h.sni === 'decoy-a.example').isDisabled).toBe(false);
    expect((await gateOf(t, serverId)).state).toBe('blocked');
  });
});

/**
 * An adopted node is reconciled as it was adopted: the Hosts it came with keep
 * the operator's remarks, and its row keeps its port and every transport it
 * served. A reconcile (what a rename, a settled port change or Finish
 * maintenance schedules) neither deletes nor adds an address by FCP's remark
 * scheme and never narrows the row, so a live node stays live.
 */
describe('an adopted node is reconciled as it was adopted', () => {
  async function adoptLegacy(opts: { port?: number; both?: boolean; remark?: string } = {}) {
    const s = await seedLiveDirect();
    const { t, serverId, panel } = s;
    const [reality, ws] = panel.profiles[0].inbounds as { uuid: string; tag: string }[];
    panel.nodes.push({
      uuid: UUID(200),
      name: 'legacy-a',
      address: '203.0.113.20',
      port: opts.port ?? 2222,
      countryCode: 'XX',
      isDisabled: false,
      lastStatusChange: 't0',
      configProfile: {
        activeConfigProfileUuid: panel.profiles[0].uuid,
        activeInbounds: [reality!, ...(opts.both ? [ws!] : [])],
      },
    });
    // The Host members use, under the remark an earlier tool gave it.
    panel.hosts.push({
      uuid: UUID(201),
      remark: opts.remark ?? 'legacy-a-reality',
      address: '203.0.113.20',
      port: 443,
      sni: 'decoy-a.example',
      inbound: {
        configProfileUuid: panel.profiles[0].uuid,
        configProfileInboundUuid: reality!.uuid,
      },
      isDisabled: false,
    });
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    const { intentId: adoptedId } = await t.mutation(internal.nodeIntents.adoptNode, {
      backendServerId: serverId,
      nodeUuid: UUID(200),
      mode: 'privacy-reality',
    });
    return { ...s, adoptedId, reality: reality!, ws: ws! };
  }
  const legacyGate = (t: T, serverId: Id<'backendServers'>, name = 'legacy-a') =>
    gateOfNode(t, { backendServerId: serverId, nodeName: name });

  test('a reconcile writes nothing: its Host stays, the node stays live', async () => {
    const { t, serverId, panel, adoptedId } = await adoptLegacy();
    const writes = panel.writes.length;
    await t.mutation(internal.nodeIntents.reconcileNow, { intentId: adoptedId });
    const after = await settled(() => t.run((ctx) => ctx.db.get(adoptedId)));
    expect(panel.writes.slice(writes).map((w) => w.call)).toEqual([]);
    expect(panel.hosts.find((h) => h.uuid === UUID(201))).toMatchObject({
      remark: 'legacy-a-reality',
      isDisabled: false,
    });
    expect(after).toMatchObject({
      addressUuids: [UUID(201)],
      delivery: { disposition: 'live' },
      activation: { stage: 'live' },
    });
    expect(after.maintenance).toBeUndefined();
    expect((await legacyGate(t, serverId)).state).toBe('open');
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audit.some((a) => a.action === 'servers.node.drift')).toBe(false);
  });

  test('a node on another port serving two transports keeps both, and its port', async () => {
    const { t, panel, adoptedId, reality, ws } = await adoptLegacy({ port: 3000, both: true });
    const adopted = (await t.run((ctx) => ctx.db.get(adoptedId)))!;
    expect(adopted.settings.nodePort).toBe(3000);
    const writes = panel.writes.length;
    await t.mutation(internal.nodeIntents.reconcileNow, { intentId: adoptedId });
    await settled(() => t.run((ctx) => ctx.db.get(adoptedId)));
    expect(panel.writes.slice(writes).filter((w) => w.call === 'PATCH /api/nodes')).toEqual([]);
    const node = panel.nodes.find((n) => n.uuid === UUID(200))!;
    expect(node.port).toBe(3000);
    expect(node.configProfile.activeInbounds.map((i: { uuid: string }) => i.uuid)).toEqual([
      reality.uuid,
      ws.uuid,
    ]);
  });

  test("a Host the operator adds later under FCP's remark form is not claimed", async () => {
    const { t, serverId, panel, adoptedId, reality } = await adoptLegacy();
    panel.hosts.push({
      uuid: UUID(202),
      remark: 'legacy-a | decoy-a.example',
      address: '203.0.113.21',
      port: 443,
      sni: 'decoy-a.example',
      inbound: {
        configProfileUuid: panel.profiles[0].uuid,
        configProfileInboundUuid: reality.uuid,
      },
      isDisabled: false,
    });
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    await t.mutation(internal.nodeIntents.reconcileNow, { intentId: adoptedId });
    const after = await settled(() => t.run((ctx) => ctx.db.get(adoptedId)));
    expect(after.addressUuids).toEqual([UUID(201)]);
    // Nor would its retirement delete it.
    const ctxOf = await t.run(async (ctx) => {
      const id = await ctx.db.insert('panelRetirements', {
        backendServerId: serverId,
        intentId: adoptedId,
        stage: 'draining',
        disposition: 'keep-dark',
        requestedBy: 'admin',
        events: [],
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
      return id;
    });
    const c = (await t.query(internal.nodeRetirement.context, { retirementId: ctxOf }))!;
    expect(c.addresses.map((h) => h.hostUuid)).toEqual([UUID(201)]);
  });

  test('the role never enrolls it, and it is not renamed while its Host carries the remark it came with', async () => {
    const { t, serverId, panel, adoptedId } = await adoptLegacy();
    await expect(
      t.mutation(internal.nodeIntents.enroll, {
        backendServerId: serverId,
        name: 'legacy-a',
        mode: 'privacy-reality',
        contractVersion: 2,
        observed: {
          management: { address: '203.0.113.20', port: 2222 },
          publicIps: { v4: '203.0.113.20' },
          capabilities: { caddy: false, ipv6: false },
        },
      }),
    ).rejects.toThrow(/servers\.node_adopted/);
    // A rename moves only FCP's remarks: this one would keep naming the old name.
    await expect(
      t.mutation(internal.backendNodeRenames.request, {
        backendServerId: serverId,
        nodeUuid: UUID(200),
        name: 'legacy-b',
      }),
    ).rejects.toThrow(/servers\.node_rename_foreign_hosts/);
    expect(panel.nodes.find((n) => n.uuid === UUID(200))!.name).toBe('legacy-a');
    expect((await t.run((ctx) => ctx.db.get(adoptedId)))!.name).toBe('legacy-a');
  });

  test('renamed, an adopted node under FCP remarks keeps its Host and stays live', async () => {
    const { t, serverId, panel, adoptedId } = await adoptLegacy({
      remark: 'legacy-a | decoy-a.example',
    });
    const { renameId } = await t.mutation(internal.backendNodeRenames.request, {
      backendServerId: serverId,
      nodeUuid: UUID(200),
      name: 'legacy-b',
    });
    await runUntil(
      () => t.run((ctx) => ctx.db.get(renameId)),
      (s) => s !== 'running',
    );
    // The rename's own reconcile of the node has run.
    for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 5));
    const after = await settled(() => t.run((ctx) => ctx.db.get(adoptedId)));
    expect(
      panel.hosts.filter((h) => h.uuid === UUID(201) || h.remark.startsWith('legacy-')),
    ).toEqual([
      expect.objectContaining({
        uuid: UUID(201),
        remark: 'legacy-b | decoy-a.example',
        isDisabled: false,
      }),
    ]);
    expect(after).toMatchObject({ name: 'legacy-b', delivery: { disposition: 'live' } });
    expect(after.maintenance).toBeUndefined();
    expect((await legacyGate(t, serverId, 'legacy-b')).state).toBe('open');
  });
});

/**
 * The node role asking to retire a node that was ever live is a request: the
 * node keeps serving until an admin decides. Retiring it closes the gate then;
 * rejecting the request leaves it as it was.
 */
describe("a role's retirement request", () => {
  async function liveNodeWithRequest() {
    const s = await liveAndCommitted();
    const out = await s.t.mutation(internal.nodeIntents.requestRetirement, {
      intentId: s.intentId,
      requestedBy: 'role',
    });
    return { ...s, out };
  }

  test('changes nothing for members until an admin decides', async () => {
    const { t, serverId, intentId, out } = await liveNodeWithRequest();
    expect(out.stage).toBe('needs_admin');
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent).toMatchObject({ state: 'ready', delivery: { disposition: 'live' } });
    expect((await gateOf(t, serverId)).state).toBe('open');
    // The request is there for the admin, and asked again it is the same one.
    const again = await t.mutation(internal.nodeIntents.requestRetirement, {
      intentId,
      requestedBy: 'role',
    });
    expect(again.retirementId).toBe(out.retirementId);
    const call = await adminCall(t);
    const list = (await (await call('GET', 'nodes/intents')).json()) as { intents: unknown[] };
    const view = list.intents
      .map((i) => NodeIntentView.parse(i))
      .find((i) => i.id === (intentId as string))!;
    expect(view).toMatchObject({
      disposition: 'live',
      retirement: { stage: 'needs_admin', requestedBy: 'role' },
    });

    // The admin retires it: now the gate closes, and the mirrors are rewritten once
    // (one full pass over every mirrored key).
    const refreshes = async () =>
      (await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect())).filter(
        (f) => f.name === 'storage:drainMirrors',
      ).length;
    const before = await refreshes();
    const res = await call('POST', `nodes/intents/${intentId}/retire`, {
      disposition: 'keep-dark',
    });
    expect(res.status).toBe(200);
    expect((await t.run((ctx) => ctx.db.get(intentId)))!).toMatchObject({
      state: 'retiring',
      delivery: { disposition: 'retiring' },
    });
    expect((await gateOf(t, serverId)).state).toBe('blocked');
    expect((await refreshes()) - before).toBe(1);
  });

  test('rejected, the node serves on and the role may ask again', async () => {
    const { t, serverId, intentId, out } = await liveNodeWithRequest();
    const call = await adminCall(t);
    const res = await call('POST', `nodes/intents/${intentId}/reject-retirement`, {});
    expect(res.status).toBe(200);
    const intent = (await t.run((ctx) => ctx.db.get(intentId)))!;
    expect(intent.retirementId).toBeUndefined();
    expect(intent).toMatchObject({ state: 'ready', delivery: { disposition: 'live' } });
    expect((await gateOf(t, serverId)).state).toBe('open');
    const r = (await t.run((ctx) => ctx.db.get(out.retirementId)))!;
    expect(r.stage).toBe('rejected');
    expect(r.events.map((e) => e.code)).toEqual(['needs_admin', 'rejected']);
    const audit = await t.run((ctx) => ctx.db.query('auditLog').collect());
    const row = audit.find((a) => a.action === 'servers.node.retire_rejected')!;
    expect(row.actorType).toBe('admin');
    // Nothing waits for a decision any more; an admin's own retirement is not rejected.
    expect((await call('POST', `nodes/intents/${intentId}/reject-retirement`, {})).status).toBe(
      409,
    );
    const next = await t.mutation(internal.nodeIntents.requestRetirement, {
      intentId,
      requestedBy: 'role',
    });
    expect(next.stage).toBe('needs_admin');
    expect(next.retirementId).not.toBe(out.retirementId);
  });
});
