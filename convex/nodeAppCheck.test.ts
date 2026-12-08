/// <reference types="vite/client" />
/**
 * FCP's app check on a direct node, end to end on the fake backend: it starts
 * by itself at machine_ready; a pass records `direct_confirmed` (the ladder
 * reaches candidates_verified) with no tick; a failure keeps the hand tick off;
 * without the check service the hand tick is the fallback. Fixtures use RFC
 * 5737 addresses and `*.example` names only.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { insertPanelServer } from './lib/edges/testing/fixtures';
import { installFakeBackend } from './lib/edges/testing/fakeBackend';
import { DEFAULT_CLIENT_CHECK_URL } from './lib/edges/clientCheck/client';
import { APP_CHECK_LEASE_MS } from './lib/backend/directAppCheck';
import type { ClientCheckEngine, ClientCheckSessionCode } from '../src/shared/contracts/edgeCodes';

const modules = import.meta.glob('./**/*.*s');
const SECRET = 'node-app-check-secret';
const NODE = '203.0.113.10';
const TAG = 'PRIVACY_REALITY';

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

/** The check service in front of the fake backend: every session answers `code`. */
function fakeService(code: (engine: ClientCheckEngine) => ClientCheckSessionCode) {
  const calls: ClientCheckEngine[] = [];
  const panelFetch = globalThis.fetch;
  vi.stubGlobal('fetch', async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(DEFAULT_CLIENT_CHECK_URL)) return panelFetch(input, init);
    const req = JSON.parse(String(init.body ?? '{}')) as { engine: ClientCheckEngine };
    calls.push(req.engine);
    const c = code(req.engine);
    return Response.json({
      ok: c === 'ok',
      engine: req.engine,
      engineVersion: '1',
      egressIp: c === 'ok' ? NODE : null,
      ms: 5,
      code: c,
    });
  });
  return calls;
}

async function until<R>(get: () => Promise<R>, done: (r: R) => boolean): Promise<R> {
  for (let i = 0; i < 600; i++) {
    await new Promise((r) => setTimeout(r, 5));
    const r = await get();
    if (done(r)) return r;
  }
  throw new Error('did not settle');
}

/** A direct REALITY node at machine_ready; `service` installs the check service first. */
async function seed(
  service?: (engine: ClientCheckEngine) => ClientCheckSessionCode,
  opts: { xray?: string } = {},
) {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  const panel = installFakeBackend();
  const calls = service
    ? (vi.stubEnv('EDGE_CLIENT_CHECK_SECRET', SECRET), fakeService(service))
    : [];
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
    lines: ['decoy-a.example'],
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
    input: {
      profileName: 'FreeSocks-Config',
      modes: [
        {
          slug: 'privacy-reality',
          name: 'Privacy-Reality',
          shape: { transport: 'reality' as const, fronting: 'direct' as const },
          familySlug: 'fam-direct',
          acceptProxyProtocol: false,
        },
      ],
      originDns: null,
      adopt: false,
    },
  });
  await until(
    () => t.run((ctx) => ctx.db.get(started.setupId)),
    (s) => !!s && !s.claim && s.state === 'ready',
  );
  const priv = panel.profiles[0].config.inbounds[0].streamSettings.realitySettings.privateKey;
  const { realityPublicKey } = await import('./lib/backend/digest');
  panel.profiles[0].publicKeyByTag[TAG] = realityPublicKey(priv);
  const { intentId } = await t.mutation(internal.nodeIntents.enroll, {
    backendServerId: serverId,
    name: 'node-a',
    mode: 'privacy-reality',
    contractVersion: 2,
    observed: {
      management: { address: '192.0.2.10', port: 2222 },
      publicIps: { v4: NODE },
      capabilities: { caddy: false, ipv6: false },
    },
  });
  await until(
    () => t.run((ctx) => ctx.db.get(intentId)),
    (i) => !!i && !i.claim,
  );
  // The node's Xray version as the panel reports it (3.x: under `versions`).
  if (opts.xray) for (const n of panel.nodes) n.versions = { xray: opts.xray, node: '3.4.2' };
  await t.mutation(internal.nodeIntents.applied, {
    intentId,
    appliedRevision: 1,
    nodeStarted: true,
  });
  // The check starts by itself at machine_ready and settles.
  const intent = await until(
    () => t.run((ctx) => ctx.db.get(intentId)),
    (i) => !!i && !i.claim && !!i.appCheck && i.appCheck.state !== 'running',
  );
  return { t, intentId, intent: intent!, calls };
}

const auditOf = (t: Awaited<ReturnType<typeof seed>>['t'], action: string) =>
  t.run((ctx) =>
    ctx.db
      .query('auditLog')
      .filter((q) => q.eq(q.field('action'), action))
      .collect(),
  );

async function handTick(
  t: Awaited<ReturnType<typeof seed>>['t'],
  intentId: Id<'panelNodeIntents'>,
) {
  const built = await t.action(internal.nodeActivation.buildDirectTestLink, { intentId });
  const { intentId: _i, issuedAt: _t, ...binding } = built.binding;
  return t.mutation(internal.nodeActivation.confirmDirect, { intentId, binding });
}

describe("FCP's app check on a direct node", () => {
  test('a pass confirms the node by itself: no hand tick', async () => {
    const { t, intent, calls } = await seed(() => 'ok');
    expect(calls).toEqual(['xray', 'sing-box']);
    expect(intent.appCheck).toMatchObject({ state: 'passed', machineRevision: 1 });
    expect(intent.activation.stage).toBe('candidates_verified');
    expect(intent.activation.evidence.map((e) => e.kind)).toContain('direct_confirmed');
    const confirmed = await auditOf(t, 'servers.node.direct_confirmed');
    expect(confirmed.map((a) => a.payload)).toEqual([
      { backendSlug: expect.any(String), name: 'node-a', by: 'app_check' },
    ]);
    const checks = await auditOf(t, 'servers.node.app_check');
    expect(checks.map((a) => a.payload)).toEqual([
      { backendSlug: expect.any(String), name: 'node-a', state: 'passed', code: '' },
    ]);
    // Codes only: never the node's address in what the check keeps.
    expect(JSON.stringify(intent.appCheck)).not.toContain(NODE);
    // The view says so.
    const view = await t.query(internal.serverAdmin.intentsView, {
      backendServerId: intent.backendServerId,
    });
    expect(view[0]!.appCheck).toMatchObject({ state: 'passed', code: null });
  });

  test('a change that discards the confirmation drops the old check and runs it again', async () => {
    const { t, intentId, intent, calls } = await seed(() => 'ok');
    expect(intent.activation.stage).toBe('candidates_verified');
    await t.run((c) =>
      c.db.patch(intentId, { claim: { attemptId: 'a-1', expiresAt: Date.now() + 60_000 } }),
    );
    const r = await t.mutation(internal.nodeIntents.observeRevisions, {
      intentId,
      generation: intent.generation,
      attemptId: 'a-1',
      configRevision: intent.configRevision!,
      authRevision: intent.authRevision ?? null,
      hostMoved: true,
      ownChange: false,
    });
    expect(r).toEqual({ ok: true, drift: true });
    await t.run((c) => c.db.patch(intentId, { claim: undefined }));
    // Never left reading `passed` at machine_ready: the check runs again and re-earns the proof.
    const after = await until(
      () => t.run((ctx) => ctx.db.get(intentId)),
      (i) => !!i && i.activation.stage === 'candidates_verified',
    );
    expect(calls).toHaveLength(4);
    expect(after!.appCheck).toMatchObject({ state: 'passed' });
    expect((await auditOf(t, 'servers.node.app_check')).length).toBe(2);
  });

  test('a failure keeps the node off the ladder and the hand tick off; Check again re-runs it', async () => {
    let code: ClientCheckSessionCode = 'timeout';
    const { t, intentId, intent } = await seed(() => code);
    expect(intent.appCheck).toMatchObject({ state: 'failed', code: 'timeout' });
    expect(intent.activation.stage).toBe('machine_ready');
    await expect(handTick(t, intentId)).rejects.toThrow(/servers\.app_check_failed/);
    // A second automatic try is not taken for the same revisions; a forced one is.
    expect(await t.action(internal.nodeAppCheck.run, { intentId })).toBeNull();
    code = 'ok';
    expect(await t.action(internal.nodeAppCheck.run, { intentId, force: true })).toEqual({
      state: 'passed',
      code: null,
    });
    const after = await t.run((ctx) => ctx.db.get(intentId));
    expect(after!.activation.stage).toBe('candidates_verified');
  });

  test('a fresh node with no origin: the refusal its own Xray predicts is excused', async () => {
    // From Xray 26.9.8 on sing-box is refused whatever the transport sets; no
    // origin (relay) holds that verdict for a node that was just enrolled.
    const { intent, calls } = await seed((e) => (e === 'sing-box' ? 'timeout' : 'ok'), {
      xray: '26.10.21',
    });
    expect(calls).toEqual(['xray', 'sing-box']);
    expect(intent.appCheck).toMatchObject({ state: 'passed' });
    expect(intent.activation.stage).toBe('candidates_verified');
  });

  test('without that prediction the same refusal fails the check', async () => {
    const { intent } = await seed((e) => (e === 'sing-box' ? 'timeout' : 'ok'), {
      xray: '26.6.27',
    });
    expect(intent.appCheck).toMatchObject({ state: 'failed', code: 'timeout' });
  });

  test('a running check whose action died: unchecked after its lease, and the hand tick counts', async () => {
    const { t, intentId, intent } = await seed(() => 'timeout');
    const lost = { ...intent.appCheck!, state: 'running' as const, code: undefined };
    await t.run((c) => c.db.patch(intentId, { appCheck: { ...lost, at: Date.now() } }));
    await expect(handTick(t, intentId)).rejects.toThrow(/servers\.app_check_running/);
    await t.run((c) =>
      c.db.patch(intentId, { appCheck: { ...lost, at: Date.now() - APP_CHECK_LEASE_MS - 1_000 } }),
    );
    const view = await t.query(internal.serverAdmin.intentsView, {
      backendServerId: intent.backendServerId,
    });
    expect(view[0]!.appCheck).toMatchObject({ state: 'unchecked', code: 'unavailable' });
    expect((await handTick(t, intentId)).stage).toBe('candidates_verified');
  });

  test('no check service: unchecked, and the hand tick is the fallback', async () => {
    const { t, intentId, intent } = await seed();
    expect(intent.appCheck).toMatchObject({ state: 'unchecked', code: 'not_configured' });
    expect(intent.activation.stage).toBe('machine_ready');
    expect((await handTick(t, intentId)).stage).toBe('candidates_verified');
    const confirmed = await auditOf(t, 'servers.node.direct_confirmed');
    expect(confirmed[0]!.payload).toMatchObject({ by: 'admin' });
  });
});
