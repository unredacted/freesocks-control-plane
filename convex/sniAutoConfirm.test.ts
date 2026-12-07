/// <reference types="vite/client" />
/**
 * FCP's own test of a send (docs/edges.md "FCP's own test of a send"):
 *
 *  - switch off (the default): a send waits for a person exactly as before,
 *    nothing is scheduled, issued or tested;
 *  - on: a minute after the backend holds the send, FCP's client check tests
 *    the witness through the node's confirmed address, with every engine the
 *    service holds (Mihomo too), against the same address with a name members
 *    get now; a pass hands the names to that node's members as the system;
 *  - a test that does not pass hands out nothing, says why, and is tried
 *    again a bounded number of times, then a day later once more by itself
 *    (`edge.sni.autoTest.retryAfterHours`), one round per wait;
 *  - a change to the live rows while the test runs voids it;
 *  - an operator's tick and FCP's test never both confirm.
 *
 * The client-check service is a fake behind the same signature checks; the
 * links come through the check's test seam. RFC 5737 addresses and `*.example`
 * names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import {
  FIXTURE_CONFIG_PROFILE as PROFILE,
  FIXTURE_INBOUND as INBOUND,
  FIXTURE_ORIGIN as ORIGIN,
  adoptL4Edge,
  insertPanelServer,
  markBackendSetUp,
  realityListener,
  registerRelay,
} from './lib/edges/testing/fixtures';
import { __setClientCheckLinks } from './edgeClientCheck';
import { DEFAULT_CLIENT_CHECK_URL } from './lib/edges/clientCheck/client';
import {
  CLIENT_CHECK_SIGNATURE_HEADER,
  CLIENT_CHECK_TIME_HEADER,
} from './lib/edges/clientCheck/protocol';
import { ReplayGuard, verifyRequest } from './lib/edges/clientCheck/signing';
import { AUTO_MAX_FAILURES, AUTO_RECEIPT_TTL_MS, AUTO_RETRY_MS } from './lib/edges/sni/autoTest';
import type { ClientCheckEngine, ClientCheckSessionCode } from '../src/shared/contracts/edgeCodes';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;
const TAG = 'VLESS_RELAY_A';
const SECRET = 'auto-confirm-test-secret';
const UUID = '00000000-0000-4000-8000-0000000000aa';
const PBK = 'jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0';
/** The name the listener hands out before the send: the control presents it. */
const CURRENT = 'a.example';

beforeEach(() => {
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  vi.stubEnv('EDGE_CLIENT_CHECK_SECRET', SECRET);
  // Scheduled functions wait until a test runs them: each step is driven here.
  vi.useFakeTimers();
});
afterEach(() => {
  __setClientCheckLinks(null);
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

/** The fake panel of sniRollouts.test.ts: one profile, one REALITY transport, one node. */
function installPanel() {
  const panel = { names: ['a.example', 'b.example'], patches: 0 };
  const json = (o: unknown) =>
    new Response(JSON.stringify({ response: o }), {
      headers: { 'content-type': 'application/json' },
    });
  const profile = () => ({
    uuid: PROFILE,
    name: 'Default',
    config: {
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
    },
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
        return json({});
      }
      if (path === '/api/nodes')
        return json([
          {
            uuid: 'n-1',
            name: 'node-one',
            isConnected: true,
            isDisabled: false,
            lastStatusChange: 't0',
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

type Answer = { code: ClientCheckSessionCode; egressIp?: string } | { status: number };
/** What the fake service answers, per engine and the server name the outbound presents. */
type Script = (engine: ClientCheckEngine, sni: string) => Answer;

/**
 * The fake client-check service in front of the fake panel: checks FCP's
 * signature like the real one, reports three engines, then answers by `script`.
 */
function installService(script: { current: Script }) {
  const calls: Array<{ engine: ClientCheckEngine; sni: string }> = [];
  const guard = new ReplayGuard();
  const inner = globalThis.fetch;
  vi.stubGlobal('fetch', async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(DEFAULT_CLIENT_CHECK_URL)) return inner(input as string, init);
    const headers = (init.headers ?? {}) as Record<string, string>;
    const body = typeof init.body === 'string' ? init.body : '';
    const path = new URL(url).pathname;
    const ok = await verifyRequest(
      SECRET,
      {
        method: init.method ?? 'GET',
        path,
        time: headers[CLIENT_CHECK_TIME_HEADER] ?? null,
        signature: headers[CLIENT_CHECK_SIGNATURE_HEADER] ?? null,
        body,
      },
      Date.now(),
      guard,
    );
    if (ok !== 'ok') return new Response('{}', { status: 401 });
    if (path === '/v1/health')
      return Response.json({
        ok: true,
        engines: [
          { engine: 'sing-box', version: '1.14.4' },
          { engine: 'xray', version: '26.10.29' },
          { engine: 'mihomo', version: '1.19.33' },
        ],
        egressHost: 'echo.example',
      });
    const req = JSON.parse(body) as { engine: ClientCheckEngine; outbound: Record<string, any> };
    const o = req.outbound;
    const sni: string =
      req.engine === 'sing-box'
        ? o.tls.server_name
        : req.engine === 'mihomo'
          ? o.servername
          : o.streamSettings.realitySettings.serverName;
    calls.push({ engine: req.engine, sni });
    const a = script.current(req.engine, sni);
    if ('status' in a) return new Response('{}', { status: a.status });
    return Response.json({
      ok: a.code === 'ok',
      engine: req.engine,
      engineVersion: 'x',
      egressIp: a.code === 'ok' ? (a.egressIp ?? ORIGIN) : null,
      ms: 5,
      code: a.code,
    });
  });
  // The receipt's test link through the address: the name asked for, else the one members get.
  __setClientCheckLinks(async (ctx, edgeId, opts) => {
    const b = await ctx.runQuery(internal.edgeVerification.binding, { edgeId });
    if (!b) return { ok: false, detail: 'edge.no_address' };
    const sni = opts?.candidateSni ?? CURRENT;
    const q = `security=reality&type=tcp&sni=${sni}&fp=chrome&pbk=${PBK}&sid=ab&flow=xtls-rprx-vision`;
    return {
      ok: true,
      link: `vless://${UUID}@${b.endpoint}?${q}#FCP%20test`,
      binding: {
        endpoint: b.endpoint,
        listenerKey: b.listenerKey,
        listenerRevision: b.listenerRevision,
        configHash: b.configHash,
      },
      credentialId: null,
    };
  });
  return calls;
}

/** The node takes the names when `taken`: before that a new name is refused by every engine. */
function nodeScript(state: { taken: boolean }): Script {
  return (_engine, sni) =>
    sni === CURRENT || state.taken ? { code: 'ok' } : { code: 'reality_refused' };
}

async function seed(opts: { auto: boolean; script?: Script } = { auto: true }) {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  installPanel();
  const script = { current: opts.script ?? (() => ({ code: 'ok' as const })) };
  const calls = installService(script);
  await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  await markBackendSetUp(t, serverId);
  await t.mutation(internal.sniFamilies.patchConfig, {
    patch: { enabled: true, autoConfirm: opts.auto },
  });
  const { relayId, listenerIds } = await registerRelay(t, { listeners: [realityListener()] });
  const listenerId = listenerIds.a as Id<'relayListeners'>;
  const { edgeId } = await adoptL4Edge(t, relayId, listenerId, { publish: true });
  await t.mutation(internal.sniFamilies.create, {
    slug: 'fam',
    label: 'Fam',
    targetAddress: 'target.example',
    targetPort: 443,
  });
  await t.mutation(internal.sniFamilies.importNames, {
    slug: 'fam',
    lines: ['fresh-1.example', 'fresh-2.example'],
  });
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
  // The service answered its health check (the edge-reconcile pass asks every 5 minutes).
  await t.action(internal.edgeClientCheck.refreshHealth, {});
  return {
    t,
    script,
    calls,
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

const receipts = (t: T) => t.run((ctx) => ctx.db.query('sniAcceptanceReceipts').collect());
const audits = async (t: T, action: string) =>
  (await t.run((ctx) => ctx.db.query('auditLog').collect())).filter((a) => a.action === action);
const scheduled = (t: T) =>
  t.run(async (ctx) =>
    (await ctx.db.system.query('_scheduled_functions').collect())
      .filter((j) => j.state.kind === 'pending')
      .map((j) => j.name),
  );

/** One sweep, then the run it started (the scheduler is frozen; each step is driven). */
async function sweepAndRun(t: T) {
  const swept = await t.mutation(internal.sniAutoConfirm.sweep, {});
  const issued = (await receipts(t)).filter(
    (r) => r.evidenceKind === 'client_check' && r.state === 'issued',
  );
  for (const r of issued) await t.action(internal.sniAutoConfirm.run, { receiptId: r._id });
  return { swept, issued };
}

describe('switch off', () => {
  test('a send waits for a person exactly as before: nothing scheduled, issued or tested', async () => {
    const { t, calls, bindingId, listenerId } = await seed({ auto: false });
    const out = await t.action(internal.sniRollouts.start, { bindingId });
    expect(out.phase).toBe('panel_confirmed');
    expect(await scheduled(t)).not.toContain('sniAutoConfirm:sweep');
    expect(await t.mutation(internal.sniAutoConfirm.sweep, {})).toEqual({
      started: 0,
      why: 'off',
    });
    expect(await receipts(t)).toEqual([]);
    expect(calls.filter((c) => c.engine)).toEqual([]);
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    const view = await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' });
    expect(view.switches.autoTest).toBe('off');
    expect(view.transports[0]!.nodes[0]!.autoTest).toBeNull();
  });
});

describe('a pass', () => {
  test('the send schedules the test; a pass hands the generation to the node, as the system', async () => {
    const { t, calls, bindingId, listenerId, relayId } = await seed();
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    expect(await scheduled(t)).toContain('sniAutoConfirm:sweep');
    const epoch0 = (await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch;
    const { swept } = await sweepAndRun(t);
    expect(swept).toEqual({ started: 1, why: null });
    // The witness, by every engine the service holds; no control was needed.
    expect(calls).toEqual([
      { engine: 'sing-box', sni: 'fresh-1.example' },
      { engine: 'xray', sni: 'fresh-1.example' },
      { engine: 'mihomo', sni: 'fresh-1.example' },
    ]);
    expect(await activeNames(t, listenerId)).toEqual([
      'a.example',
      'b.example',
      'fresh-1.example',
      'fresh-2.example',
    ]);
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch).toBe(epoch0 + 1);
    const [rc] = await receipts(t);
    expect(rc).toMatchObject({
      rolloutId,
      evidenceKind: 'client_check',
      state: 'confirmed',
      isWitness: true,
      sni: 'fresh-1.example',
      check: { verdict: 'passed', code: null, control: false },
    });
    expect(rc!.actorAdminId).toBeUndefined();
    // Audited as FCP's client check, never as an admin's tick.
    const accepted = await audits(t, 'edge.sni.names.accepted');
    expect(accepted).toHaveLength(1);
    expect(accepted[0]).toMatchObject({ actorType: 'system' });
    expect(accepted[0]!.payload).toMatchObject({
      by: 'client_check',
      count: 2,
      witness: true,
      engines: 'sing-box:ok xray:ok mihomo:ok',
    });
    // Nothing waits any more: the next sweep starts nothing.
    expect((await t.mutation(internal.sniAutoConfirm.sweep, {})).started).toBe(0);
    const node = (await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' }))
      .transports[0]!.nodes[0]!;
    expect(node).toMatchObject({ waitingTest: 0, autoTest: { state: 'passed' } });
  });

  test('sing-box refused by the node whatever the name: not the name, the send passes', async () => {
    // An Xray that wants an ML-KEM key share refuses sing-box through every name.
    const { t, calls, bindingId, listenerId } = await seed({
      auto: true,
      script: (engine) => (engine === 'sing-box' ? { code: 'reality_refused' } : { code: 'ok' }),
    });
    await t.action(internal.sniRollouts.start, { bindingId });
    await sweepAndRun(t);
    // The control: the same address with the name members get now.
    expect(calls.filter((c) => c.sni === CURRENT).map((c) => c.engine)).toEqual([
      'sing-box',
      'xray',
      'mihomo',
    ]);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'confirmed',
      check: { verdict: 'passed_with_refusals', control: true },
    });
    expect(await activeNames(t, listenerId)).toContain('fresh-2.example');
  });
});

describe('the sweep', () => {
  test('reaches a waiting send past its first page', async () => {
    const { t, bindingId, listenerId } = await seed();
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    // Thirty older confirmed sends a page sees first (each of a superseded generation).
    await t.run(async (ctx) => {
      const r = (await ctx.db.get(rolloutId!))!;
      const { _id, _creationTime, ...row } = r;
      void _id;
      void _creationTime;
      for (let i = 0; i < 30; i++)
        await ctx.db.insert('sniRollouts', { ...row, generation: 0, updatedAt: i });
    });
    expect(await t.mutation(internal.sniAutoConfirm.sweep, {})).toEqual({
      started: 0,
      why: null,
    });
    // The next page was scheduled with where the sweep got to; it finds the send.
    const next = await t.run(async (ctx) =>
      (await ctx.db.system.query('_scheduled_functions').collect()).find(
        (j) => j.name === 'sniAutoConfirm:sweep' && j.state.kind === 'pending' && j.args[0]?.cursor,
      ),
    );
    expect(next?.args[0]).toMatchObject({ started: 0 });
    expect((await t.mutation(internal.sniAutoConfirm.sweep, next!.args[0])).started).toBe(1);
    const [issued] = await receipts(t);
    await t.action(internal.sniAutoConfirm.run, { receiptId: issued!._id });
    expect(await activeNames(t, listenerId)).toContain('fresh-1.example');
  });
});

describe('names that prove only themselves', () => {
  test('no witness: one name per test, the next one after each pass', async () => {
    const { t, bindingId, listenerId } = await seed();
    // Both names were listed by this transport before: neither is a witness.
    await t.run(async (ctx) => {
      const b = (await ctx.db.get(bindingId))!;
      for (const name of ['fresh-1.example', 'fresh-2.example'])
        await ctx.db.insert('sniInboundNameHistory', {
          backendServerId: b.backendServerId,
          inboundUuid: b.inboundUuid,
          name,
          firstSeenGeneration: 0,
        });
    });
    await t.action(internal.sniRollouts.start, { bindingId });
    await sweepAndRun(t);
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example', 'fresh-1.example']);
    // The pass asked for the next sweep of this send; it tests the next name.
    expect(await scheduled(t)).toContain('sniAutoConfirm:sweep');
    await sweepAndRun(t);
    expect(await activeNames(t, listenerId)).toEqual([
      'a.example',
      'b.example',
      'fresh-1.example',
      'fresh-2.example',
    ]);
    expect((await receipts(t)).map((r) => [r.sni, r.isWitness, r.state])).toEqual([
      ['fresh-1.example', false, 'confirmed'],
      ['fresh-2.example', false, 'confirmed'],
    ]);
  });
});

describe('a test that does not pass', () => {
  test('the node has not taken the names: nothing handed out, the page says why, tried again later', async () => {
    const node = { taken: false };
    const { t, bindingId, listenerId } = await seed({ auto: true, script: nodeScript(node) });
    await t.action(internal.sniRollouts.start, { bindingId });
    await sweepAndRun(t);
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'failed',
      check: { verdict: 'address_failed', control: true },
    });
    expect(await audits(t, 'edge.sni.names.accepted')).toEqual([]);
    const tested = await audits(t, 'edge.sni.names.tested');
    expect(tested.map((a) => [a.actorType, a.payload])).toEqual([
      [
        'system',
        expect.objectContaining({
          outcome: 'failed',
          verdict: 'address_failed',
          engines: 'sing-box:reality_refused xray:reality_refused mihomo:reality_refused',
        }),
      ],
    ]);
    const view = await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' });
    expect(view.switches.autoTest).toBe('ready');
    expect(view.transports[0]!.nodes[0]).toMatchObject({
      waitingTest: 2,
      autoTest: { state: 'failed', verdict: 'address_failed', failures: 1, sni: 'fresh-1.example' },
    });
    // Too soon to try again; after the retry interval it is, and the node has the names by then.
    expect((await t.mutation(internal.sniAutoConfirm.sweep, {})).started).toBe(0);
    vi.setSystemTime((await t.run(async () => Date.now())) + AUTO_RETRY_MS);
    node.taken = true;
    await sweepAndRun(t);
    expect(await activeNames(t, listenerId)).toContain('fresh-1.example');
    expect((await receipts(t)).map((r) => r.state).sort()).toEqual(['confirmed', 'failed']);
  });

  test('a name that keeps failing is tried a bounded number of times, then left to a person', async () => {
    const { t, bindingId } = await seed({ auto: true, script: nodeScript({ taken: false }) });
    await t.action(internal.sniRollouts.start, { bindingId });
    for (let i = 0; i < AUTO_MAX_FAILURES + 2; i++) {
      // The real reconcile refreshes service health every five minutes; the
      // frozen scheduler does not. Keep that independent gate fresh here.
      await t.action(internal.edgeClientCheck.refreshHealth, {});
      await sweepAndRun(t);
      vi.setSystemTime((await t.run(async () => Date.now())) + AUTO_RETRY_MS);
    }
    expect((await receipts(t)).filter((r) => r.state === 'failed')).toHaveLength(AUTO_MAX_FAILURES);
    const node = (await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' }))
      .transports[0]!.nodes[0]!;
    expect(node.autoTest).toMatchObject({ state: 'stopped', failures: AUTO_MAX_FAILURES });
    // A person's test still works.
    expect(node.testable).toHaveLength(1);
  });

  test('"Test again" after FCP stopped: its tries set aside, a test starts now, a pass hands out', async () => {
    const node = { taken: false };
    const { t, bindingId, listenerId } = await seed({ auto: true, script: nodeScript(node) });
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    const again = () =>
      t.mutation(internal.sniAutoConfirm.testAgain, {
        rolloutId: rolloutId as Id<'sniRollouts'>,
        relaySlug: 'node-one',
      });
    // Not stopped yet: nothing to give more tries to.
    await sweepAndRun(t);
    await expect(again()).rejects.toThrow(/has not stopped testing/);
    for (let i = 1; i < AUTO_MAX_FAILURES; i++) {
      vi.setSystemTime((await t.run(async () => Date.now())) + AUTO_RETRY_MS);
      await t.action(internal.edgeClientCheck.refreshHealth, {});
      await sweepAndRun(t);
    }
    const nodeView = async () =>
      (await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' })).transports[0]!
        .nodes[0]!;
    expect((await nodeView()).autoTest).toMatchObject({ state: 'stopped' });
    // The node takes the names now; without "Test again" FCP would never look.
    node.taken = true;
    expect(await again()).toEqual({ ok: true, setAside: AUTO_MAX_FAILURES });
    expect((await receipts(t)).every((r) => r.setAsideAt !== undefined)).toBe(true);
    expect(await scheduled(t)).toContain('sniAutoConfirm:sweep');
    expect((await nodeView()).autoTest).toMatchObject({ state: 'failed', failures: 0 });
    // No wait: the first test after "Test again" starts at once (a second on, so the
    // fake service's replay guard takes the health check's fresh signature).
    vi.setSystemTime((await t.run(async () => Date.now())) + 1000);
    await t.action(internal.edgeClientCheck.refreshHealth, {});
    const { swept } = await sweepAndRun(t);
    expect(swept).toEqual({ started: 1, why: null });
    expect(await activeNames(t, listenerId)).toContain('fresh-1.example');
    expect((await nodeView()).autoTest).toMatchObject({ state: 'passed' });
    const audit = await audits(t, 'edge.sni.names.test_again');
    expect(audit.map((a) => a.payload)).toEqual([
      expect.objectContaining({ relaySlug: 'node-one', count: AUTO_MAX_FAILURES }),
    ]);
    // Done: nothing stopped any more.
    await expect(again()).rejects.toThrow(/has not stopped testing/);
  });

  test('"Test again": a run that died is set aside too, an older round is deleted, this node is swept', async () => {
    const { t, bindingId } = await seed({ auto: true, script: nodeScript({ taken: false }) });
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    const id = rolloutId as Id<'sniRollouts'>;
    const tick = async (ms: number) => vi.setSystemTime((await t.run(async () => Date.now())) + ms);
    /** Four tries that do not pass, the last a run that died (issued, never run). */
    async function fourFailures() {
      for (let i = 0; i < AUTO_MAX_FAILURES - 1; i++) {
        await tick(AUTO_RETRY_MS);
        await t.action(internal.edgeClientCheck.refreshHealth, {});
        await sweepAndRun(t);
      }
      await tick(AUTO_RETRY_MS);
      await t.action(internal.edgeClientCheck.refreshHealth, {});
      expect((await t.mutation(internal.sniAutoConfirm.sweep, {})).started).toBe(1);
      await tick(AUTO_RECEIPT_TTL_MS + 1);
    }
    await fourFailures();
    const again = () =>
      t.mutation(internal.sniAutoConfirm.testAgain, { rolloutId: id, relaySlug: 'node-one' });
    expect(await again()).toEqual({ ok: true, setAside: AUTO_MAX_FAILURES });
    const first = await receipts(t);
    expect(first.every((r) => r.setAsideAt !== undefined && r.state !== 'issued')).toBe(true);
    // The sweep it schedules is this node's.
    const jobs = await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect());
    const listenerId = first[0]!.listenerId;
    expect(
      jobs.some(
        (j) =>
          j.name === 'sniAutoConfirm:sweep' &&
          j.state.kind === 'pending' &&
          (j.args[0] as { listenerId?: string }).listenerId === listenerId,
      ),
    ).toBe(true);
    // A second round: the first one is deleted, the second kept, so history stays bounded.
    await fourFailures();
    expect(await again()).toEqual({ ok: true, setAside: AUTO_MAX_FAILURES });
    const second = await receipts(t);
    expect(second).toHaveLength(AUTO_MAX_FAILURES);
    expect(second.some((r) => first.some((f) => f._id === r._id))).toBe(false);
  });

  test('"Test again" is refused with testing by FCP off, and for a node off the transport', async () => {
    const { t, bindingId } = await seed({ auto: true, script: nodeScript({ taken: false }) });
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    const id = rolloutId as Id<'sniRollouts'>;
    await expect(
      t.mutation(internal.sniAutoConfirm.testAgain, { rolloutId: id, relaySlug: 'nobody' }),
    ).rejects.toThrow(/does not serve/);
    await t.mutation(internal.sniFamilies.patchConfig, { patch: { autoConfirm: false } });
    await expect(
      t.mutation(internal.sniAutoConfirm.testAgain, { rolloutId: id, relaySlug: 'node-one' }),
    ).rejects.toThrow(/switched off/);
  });

  test('the service not answering: could not check, nothing handed out', async () => {
    const { t, bindingId, listenerId, script } = await seed();
    script.current = () => ({ status: 503 });
    await t.action(internal.sniRollouts.start, { bindingId });
    await sweepAndRun(t);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'failed',
      check: { verdict: null, code: 'not_configured' },
    });
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    const node = (await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' }))
      .transports[0]!.nodes[0]!;
    expect(node.autoTest).toMatchObject({ state: 'could_not_check', code: 'not_configured' });
  });
});

describe('FCP tries again by itself after it stopped', () => {
  const HOUR = 3_600_000;
  const tick = async (t: T, ms: number) =>
    vi.setSystemTime((await t.run(async () => Date.now())) + ms);
  /** One sweep a little later, the service's health fresh (the real reconcile keeps it so). */
  async function later(t: T, ms: number) {
    await tick(t, ms);
    await t.action(internal.edgeClientCheck.refreshHealth, {});
    return sweepAndRun(t);
  }
  /** A round of tries that do not pass, from its first test: FCP stops. */
  async function failRound(t: T) {
    await later(t, 1000);
    for (let i = 1; i < AUTO_MAX_FAILURES; i++) await later(t, AUTO_RETRY_MS);
  }
  const nodeView = async (t: T) =>
    (await t.query(internal.sniTransports.status, { backendSlug: 'panel-a' })).transports[0]!
      .nodes[0]!;
  const counted = async (t: T) => (await receipts(t)).filter((r) => r.setAsideAt === undefined);

  test('a day after it stopped: one more round, as the system, never two at once; a pass hands out', async () => {
    const node = { taken: false };
    const { t, bindingId, listenerId } = await seed({ auto: true, script: nodeScript(node) });
    await t.action(internal.sniRollouts.start, { bindingId });
    await failRound(t);
    const stopped = (await nodeView(t)).autoTest!;
    expect(stopped).toMatchObject({ state: 'stopped', failures: AUTO_MAX_FAILURES });
    const stoppedAt = Math.max(...(await receipts(t)).map((r) => r.check!.at));
    expect(stopped.retryAt).toBe(new Date(stoppedAt + 24 * HOUR).toISOString());

    // Not before the wait is over.
    expect((await later(t, 24 * HOUR - 10 * 60_000)).swept.started).toBe(0);
    expect(await audits(t, 'edge.sni.names.auto_retry')).toEqual([]);

    // Then one round: the stopped one set aside, its first test started, in one write.
    expect((await later(t, 10 * 60_000)).swept.started).toBe(1);
    const audit = await audits(t, 'edge.sni.names.auto_retry');
    expect(audit.map((a) => [a.actorType, a.actorId, a.payload])).toEqual([
      [
        'system',
        undefined,
        expect.objectContaining({ relaySlug: 'node-one', count: AUTO_MAX_FAILURES, hours: 24 }),
      ],
    ]);
    expect(await audits(t, 'edge.sni.names.test_again')).toEqual([]);
    expect((await receipts(t)).filter((r) => r.setAsideAt !== undefined)).toHaveLength(
      AUTO_MAX_FAILURES,
    );
    expect((await counted(t)).map((r) => r.state)).toEqual(['failed']);

    // Still failing: the new round stops after its own tries, and waits a day again.
    for (let i = 1; i < AUTO_MAX_FAILURES; i++) await later(t, AUTO_RETRY_MS);
    expect((await nodeView(t)).autoTest).toMatchObject({ state: 'stopped' });
    // Hours later nothing more: one round per wait, never a second.
    expect((await later(t, 6 * HOUR)).swept.started).toBe(0);
    expect(await audits(t, 'edge.sni.names.auto_retry')).toHaveLength(1);
    // History stays bounded: the newest round set aside, the one before it deleted.
    expect(await receipts(t)).toHaveLength(2 * AUTO_MAX_FAILURES);

    // The next day the node takes the names: the round's first test passes.
    node.taken = true;
    const third = await later(t, 18 * HOUR);
    expect(third.swept.started).toBe(1);
    expect(await audits(t, 'edge.sni.names.auto_retry')).toHaveLength(2);
    expect(await receipts(t)).toHaveLength(AUTO_MAX_FAILURES + 1);
    expect(await activeNames(t, listenerId)).toContain('fresh-1.example');
    expect((await nodeView(t)).autoTest).toMatchObject({ state: 'passed', retryAt: null });
  });

  test('a test in the restarted round runs once: the sweep right after starts nothing', async () => {
    const { t, bindingId } = await seed({ auto: true, script: nodeScript({ taken: false }) });
    await t.action(internal.sniRollouts.start, { bindingId });
    await failRound(t);
    await tick(t, 24 * HOUR);
    await t.action(internal.edgeClientCheck.refreshHealth, {});
    expect((await t.mutation(internal.sniAutoConfirm.sweep, {})).started).toBe(1);
    expect((await t.mutation(internal.sniAutoConfirm.sweep, {})).started).toBe(0);
    expect((await nodeView(t)).autoTest).toMatchObject({ state: 'testing', failures: 0 });
    expect(await audits(t, 'edge.sni.names.auto_retry')).toHaveLength(1);
  });

  test('0: never by itself, the page says so; a person\'s "Test again" still works', async () => {
    const { t, bindingId } = await seed({ auto: true, script: nodeScript({ taken: false }) });
    await t.mutation(internal.sniFamilies.patchConfig, { patch: { autoTestRetryAfterHours: 0 } });
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    await failRound(t);
    expect((await nodeView(t)).autoTest).toMatchObject({ state: 'stopped', retryAt: null });
    expect((await later(t, 30 * 24 * HOUR)).swept.started).toBe(0);
    expect(await audits(t, 'edge.sni.names.auto_retry')).toEqual([]);
    expect(
      await t.mutation(internal.sniAutoConfirm.testAgain, {
        rolloutId: rolloutId as Id<'sniRollouts'>,
        relaySlug: 'node-one',
      }),
    ).toEqual({ ok: true, setAside: AUTO_MAX_FAILURES });
    expect((await later(t, 1000)).swept.started).toBe(1);
  });

  test('a person\'s "Test again" starts the wait over from where its round stops', async () => {
    const { t, bindingId } = await seed({ auto: true, script: nodeScript({ taken: false }) });
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    await failRound(t);
    const firstRetry = Date.parse((await nodeView(t)).autoTest!.retryAt!);
    await tick(t, 12 * HOUR);
    await t.mutation(internal.sniAutoConfirm.testAgain, {
      rolloutId: rolloutId as Id<'sniRollouts'>,
      relaySlug: 'node-one',
    });
    await failRound(t);
    const view = (await nodeView(t)).autoTest!;
    expect(view.state).toBe('stopped');
    const secondRetry = Date.parse(view.retryAt!);
    expect(secondRetry).toBeGreaterThan(firstRetry + 12 * HOUR);
    // The first wait's end passes with nothing: the person's round reset it.
    vi.setSystemTime(firstRetry + 60_000);
    await t.action(internal.edgeClientCheck.refreshHealth, {});
    expect((await sweepAndRun(t)).swept.started).toBe(0);
    vi.setSystemTime(secondRetry);
    await t.action(internal.edgeClientCheck.refreshHealth, {});
    expect((await sweepAndRun(t)).swept.started).toBe(1);
    expect(await audits(t, 'edge.sni.names.auto_retry')).toHaveLength(1);
    expect(await audits(t, 'edge.sni.names.test_again')).toHaveLength(1);
  });

  test('a wait that ends while the service is not answering is not used up', async () => {
    const { t, bindingId } = await seed({ auto: true, script: nodeScript({ taken: false }) });
    await t.action(internal.sniRollouts.start, { bindingId });
    await failRound(t);
    // No health check for a day: the gate is closed, nothing is set aside.
    await tick(t, 24 * HOUR);
    expect(await t.mutation(internal.sniAutoConfirm.sweep, {})).toEqual({
      started: 0,
      why: 'unhealthy',
    });
    expect((await receipts(t)).every((r) => r.setAsideAt === undefined)).toBe(true);
    expect((await later(t, 5 * 60_000)).swept.started).toBe(1);
  });
});

describe('guards', () => {
  test('the live rows change while the test runs: voided, nothing handed out', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.action(internal.sniRollouts.start, { bindingId });
    await t.mutation(internal.sniAutoConfirm.sweep, {});
    const [issued] = await receipts(t);
    // The listener changed materially after the receipt was made: the endpoint needs a retest.
    await t.run(async (ctx) => {
      const l = (await ctx.db.get(listenerId))!;
      await ctx.db.patch(listenerId, { revision: l.revision + 1 });
    });
    await t.action(internal.sniAutoConfirm.run, { receiptId: issued!._id });
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'superseded',
      check: { verdict: 'passed', code: 'edge.sni.binding_changed' },
    });
    expect(await audits(t, 'edge.sni.names.accepted')).toEqual([]);
  });

  test('the profile moves on the backend while the test runs: voided by the same guard as a tick', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.action(internal.sniRollouts.start, { bindingId });
    await t.mutation(internal.sniAutoConfirm.sweep, {});
    const [issued] = await receipts(t);
    const profile = (await t.run((ctx) => ctx.db.query('panelProfiles').collect()))[0]!;
    // The transport's own scope moved (its entry was edited on the backend).
    await t.run((ctx) =>
      ctx.db.patch(profile._id, {
        inbounds: profile.inbounds.map((i) => ({ ...i, scopeToken: 'someone-else-wrote' })),
      }),
    );
    await t.action(internal.sniAutoConfirm.run, { receiptId: issued!._id });
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'superseded',
      check: { code: 'edge.sni.profile_moved' },
    });
  });

  test('switched off while the test runs: the pass is recorded, nothing handed out', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.action(internal.sniRollouts.start, { bindingId });
    await t.mutation(internal.sniAutoConfirm.sweep, {});
    const [issued] = await receipts(t);
    await t.mutation(internal.sniFamilies.patchConfig, { patch: { autoConfirm: false } });
    await t.action(internal.sniAutoConfirm.run, { receiptId: issued!._id });
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'superseded',
      check: { verdict: 'passed', code: 'switched_off' },
    });
  });

  test("an operator's receipt-confirm route never confirms FCP's receipt", async () => {
    const { t, bindingId } = await seed();
    await t.action(internal.sniRollouts.start, { bindingId });
    await t.mutation(internal.sniAutoConfirm.sweep, {});
    const [issued] = await receipts(t);
    await expect(
      t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: issued!._id }),
    ).rejects.toThrow(/FCP's own test/);
  });

  test('a misrouted address: both names come out of another node, nothing handed out', async () => {
    // The address reaches another node that knows the credential and took the
    // names: the same-address control goes there too, so it vouches for nothing.
    const { t, bindingId, listenerId } = await seed({
      auto: true,
      script: (engine) =>
        engine === 'sing-box'
          ? { code: 'reality_refused' }
          : { code: 'ok', egressIp: '198.51.100.99' },
    });
    await t.action(internal.sniRollouts.start, { bindingId });
    await sweepAndRun(t);
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'failed',
      check: { verdict: 'egress_mismatch', control: true },
    });
  });

  test('a name list switched off: nothing is tested; switched off mid-test, nothing handed out', async () => {
    const { t, bindingId, listenerId } = await seed();
    await t.action(internal.sniRollouts.start, { bindingId });
    await t.mutation(internal.sniFamilies.update, { slug: 'fam', enabled: false });
    expect((await t.mutation(internal.sniAutoConfirm.sweep, {})).started).toBe(0);
    expect(await receipts(t)).toEqual([]);
    await t.mutation(internal.sniFamilies.update, { slug: 'fam', enabled: true });
    await t.mutation(internal.sniAutoConfirm.sweep, {});
    const [issued] = await receipts(t);
    await t.mutation(internal.sniFamilies.update, { slug: 'fam', enabled: false });
    await t.action(internal.sniAutoConfirm.run, { receiptId: issued!._id });
    expect(await activeNames(t, listenerId)).toEqual(['a.example', 'b.example']);
    expect((await receipts(t))[0]).toMatchObject({
      state: 'superseded',
      check: { verdict: 'passed', code: 'list_off' },
    });
  });

  test('a node with no confirmed address is left to a person', async () => {
    const { t, bindingId, edgeId } = await seed();
    await t.run((ctx) => ctx.db.patch(edgeId, { verification: undefined }));
    await t.action(internal.sniRollouts.start, { bindingId });
    expect((await t.mutation(internal.sniAutoConfirm.sweep, {})).started).toBe(0);
    expect(await receipts(t)).toEqual([]);
  });
});

describe('an operator and FCP on the same send', () => {
  /** An operator's receipt through the same address (the link builder has its own suite). */
  async function operatorReceipt(t: T, rolloutId: Id<'sniRollouts'>, edgeId: Id<'edges'>) {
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

  test("the operator's tick lands while FCP tests: FCP's pass confirms nothing again", async () => {
    const { t, bindingId, edgeId, relayId } = await seed();
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    await t.mutation(internal.sniAutoConfirm.sweep, {});
    const auto = (await receipts(t))[0]!;
    const theirs = await operatorReceipt(t, rolloutId!, edgeId);
    const ticked = await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: theirs });
    expect(ticked).toMatchObject({ ok: true, activated: 2 });
    const epoch = (await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch;
    await t.action(internal.sniAutoConfirm.run, { receiptId: auto._id });
    expect(await t.run((ctx) => ctx.db.get(auto._id))).toMatchObject({
      state: 'superseded',
      check: { verdict: 'passed', code: 'already_proven' },
    });
    // One confirmation, one epoch bump, one accepted entry: the operator's.
    const accepted = await audits(t, 'edge.sni.names.accepted');
    expect(accepted.map((a) => a.actorType)).toEqual(['admin']);
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch).toBe(epoch);
  });

  test("FCP's pass lands first: the operator's later tick is recorded and moves nothing", async () => {
    const { t, bindingId, edgeId, relayId, listenerId } = await seed();
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    const theirs = await operatorReceipt(t, rolloutId!, edgeId);
    await sweepAndRun(t);
    const revision = (await t.run((ctx) => ctx.db.get(listenerId)))!.namesRevision;
    const epoch = (await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch;
    const ticked = await t.mutation(internal.sniRollouts.confirmReceipt, { receiptId: theirs });
    expect(ticked).toEqual({ ok: true, activated: 0, witness: true });
    expect((await t.run((ctx) => ctx.db.get(theirs)))!.state).toBe('confirmed');
    expect((await t.run((ctx) => ctx.db.get(listenerId)))!.namesRevision).toBe(revision);
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch).toBe(epoch);
    expect((await audits(t, 'edge.sni.names.accepted')).map((a) => a.actorType)).toEqual([
      'system',
    ]);
  });
});

describe('rollback', () => {
  test("FCP's receipts are removed; an operator's stay", async () => {
    const { t, bindingId, edgeId } = await seed({
      auto: true,
      script: nodeScript({ taken: false }),
    });
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    await sweepAndRun(t);
    const c = await t.query(internal.sniRollouts.receiptContext, { rolloutId: rolloutId!, edgeId });
    await t.mutation(internal.sniRollouts.recordReceipt, {
      rolloutId: rolloutId!,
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
    expect(await t.mutation(internal.sniAutoConfirm.clearForRollback, {})).toEqual({
      cleared: 1,
      done: true,
    });
    expect((await receipts(t)).map((r) => r.evidenceKind)).toEqual(['operator_test_link']);
  });
});

describe('re-prove', () => {
  test('a Re-prove tests the names a node already offers again, once each', async () => {
    const { t, bindingId, listenerId, edgeId } = await seed();
    const { rolloutId } = await t.action(internal.sniRollouts.start, { bindingId });
    // A person proved the send (the witness): every name is offered on the node.
    const c = await t.query(internal.sniRollouts.receiptContext, {
      rolloutId: rolloutId!,
      edgeId,
    });
    const receiptId = await t.mutation(internal.sniRollouts.recordReceipt, {
      rolloutId: rolloutId!,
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
    expect(await activeNames(t, listenerId)).toContain('fresh-1.example');
    // The transport's own scope moved (its entry was edited on the backend).
    await t.run(async (ctx) => {
      const p = (await ctx.db.query('panelProfiles').first())!;
      await ctx.db.patch(p._id, {
        inbounds: p.inbounds.map((i) => ({ ...i, scopeToken: 'moved-scope' })),
      });
    });
    const re = await t.mutation(internal.sniRouter.reprove, { bindingId });
    expect(re.already).toBe(false);
    // Every name is active already; the Re-prove still gets its fresh receipt.
    const first = await t.mutation(internal.sniAutoConfirm.sweep, { rolloutId: re.rolloutId });
    expect(first.started).toBe(1);
    const issued = (await receipts(t)).filter(
      (r) => r.rolloutId === re.rolloutId && r.state === 'issued',
    );
    for (const r of issued) await t.action(internal.sniAutoConfirm.run, { receiptId: r._id });
    expect(
      (await receipts(t)).filter((r) => r.rolloutId === re.rolloutId && r.state === 'confirmed'),
    ).toHaveLength(1);
    // Proven (a witness covers the generation): nothing more to test.
    expect(
      (await t.mutation(internal.sniAutoConfirm.sweep, { rolloutId: re.rolloutId })).started,
    ).toBe(0);
  });
});
