/// <reference types="vite/client" />
/**
 * Replacing a blocked address without a spare (docs/edges.md § "Replacing a
 * blocked address without a spare"): with FCP's own client check on and
 * answering, a replace with no tested spare provisions a new load balancer in a
 * location an operator assigned to the node (one of its picks, or trusted by
 * hand; nobody tests an address there first), proves it in `verifying` against the
 * address in use, and publishes it; a failed check publishes nothing and holds
 * the next try; "could not check" leaves an untested spare that the next
 * replace takes instead of buying again; a replacement blocked again soon holds
 * automatic replacement of its transport; who receives the replacement is one
 * decision (`inherit`).
 *
 * The provider and the backend's Host table are faked (UpCloud + a panel), the
 * client-check service is a fetch stub that checks FCP's signature, and the
 * check's test link comes from a seam (no panel serves credential bodies here).
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { jsonRes, mockFetch } from './lib/edges/testing/mockFetch';
import {
  adoptL4Edge,
  createAccount,
  FIXTURE_CONFIG_PROFILE,
  insertPanelServer,
  realityListener,
  registerRelay,
  verifyL4Edge,
} from './lib/edges/testing/fixtures';
import { defaultLocationRow } from './lib/edges/testing/reads';
import { upsertSettingRow } from './appSettings';
import { __setClientCheckLinks } from './edgeClientCheck';
import { CLIENT_CHECK_FAIL_COOLDOWN_MS, reblockedSoon, selectionContext } from './edgeRotations';
import { PASSING_REFUSAL_HOLD_MS, REFUSED_LOCATION_HOLD_MS } from './lib/edges/refusedLocations';
import { TRANSPORT_BLOCKED_HOLD_MS } from './lib/edges/autoReplaceHolds';
import { checkPublishable } from './relays';
import { resolveEdgeConfig } from './lib/edgeConfig';
import { DEFAULT_CLIENT_CHECK_URL } from './lib/edges/clientCheck/client';
import {
  CLIENT_CHECK_SIGNATURE_HEADER,
  CLIENT_CHECK_TIME_HEADER,
} from './lib/edges/clientCheck/protocol';
import { ReplayGuard, verifyRequest } from './lib/edges/clientCheck/signing';
import { replacementPlacement, replacementPolicyOf } from './lib/edges/replacementHolders';
import type { ClientCheckEngine, ClientCheckSessionCode } from '../src/shared/contracts/edgeCodes';

const modules = import.meta.glob('./**/*.*s');

afterEach(() => {
  __setClientCheckLinks(null);
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

const SECRET = 'replace-test-secret';
const ORIGIN = '203.0.113.10';
const OLD_EDGE = '198.51.100.1';
const NEW_EDGE = '198.51.100.50';
const SECOND_NEW = '198.51.100.51';
const HOST_UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const INBOUND = '22222222-2222-4222-8222-222222222222';
const UUID = '00000000-0000-4000-8000-000000000001';
const PBK = 'jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0';

type Answer = { code: ClientCheckSessionCode; egressIp?: string } | { status: number };

/**
 * UpCloud + a panel Host table (as edgeRotations.test.ts) and, in front, the
 * client-check service answering `script(engine, address)` for each signed call.
 * `refuseIn`: zones whose load balancer create the provider refuses for good
 * (a quota, as a 400); each refused create's zone is kept in `refused`.
 * `signIn`: how many creates are answered 401 with an empty body first.
 * `refuseAddress`: the floating address for a created load balancer is refused.
 */
function world(
  script: (engine: ClientCheckEngine, address: string) => Answer,
  opts: { refuseIn?: string[]; refuseAddress?: boolean; signIn?: number } = {},
) {
  const panelHosts = [
    {
      uuid: HOST_UUID,
      remark: 'node-one-relay-u',
      address: OLD_EDGE,
      port: 443,
      sni: 'a.example',
      inbound: { configProfileUuid: FIXTURE_CONFIG_PROFILE, configProfileInboundUuid: INBOUND },
    },
  ];
  const lbs = new Map<string, { uuid: string; name: string; operational_state: string }>();
  const mint = [NEW_EDGE, SECOND_NEW];
  let minted = 0;
  const refused: string[] = [];
  const stub = mockFetch((c) => {
    if (new URL(c.url).hostname === 'panel.example') {
      if (c.path === '/api/hosts' && c.method === 'GET') return jsonRes({ response: panelHosts });
      if (c.path === '/api/hosts' && c.method === 'PATCH') {
        const body = c.body as { uuid: string; address: string; port: number; sni?: string };
        const h = panelHosts.find((x) => x.uuid === body.uuid);
        if (h) {
          h.address = body.address;
          h.port = body.port;
          if (body.sni !== undefined) h.sni = body.sni;
        }
        return jsonRes({ response: h ?? null });
      }
      return jsonRes({ message: 'not found' }, 404);
    }
    if (c.path === '/1.3/load-balancer' && c.method === 'POST') {
      const zone = (c.body as { zone: string }).zone;
      if (refused.length < (opts.signIn ?? 0)) {
        refused.push(zone);
        return jsonRes({}, 401);
      }
      if (opts.refuseIn?.includes(zone)) {
        refused.push(zone);
        return jsonRes(
          {
            error: {
              error_code: 'QUOTA_EXCEEDED',
              error_message: 'The account has reached its load balancer quota.',
            },
          },
          400,
        );
      }
      const uuid = `lb-${lbs.size + 1}`;
      lbs.set(uuid, {
        uuid,
        name: (c.body as { name: string }).name,
        operational_state: 'running',
      });
      return jsonRes(lbs.get(uuid));
    }
    if (c.path === '/1.3/ip_address' && c.method === 'POST' && opts.refuseAddress)
      return jsonRes(
        { error: { error_code: 'QUOTA_EXCEEDED', error_message: 'No more addresses.' } },
        400,
      );
    if (c.path === '/1.3/ip_address' && c.method === 'POST')
      return jsonRes({ ip_address: { address: mint[minted++] ?? NEW_EDGE, floating: 'yes' } });
    if (/^\/1\.3\/load-balancer\/[^/]+\/ip-addresses$/.test(c.path) && c.method === 'POST')
      return jsonRes({});
    const get = c.path.match(/^\/1\.3\/load-balancer\/([^/]+)$/);
    if (get && c.method === 'GET') {
      const lb = lbs.get(get[1]!);
      return lb ? jsonRes(lb) : jsonRes({ error: { error_code: 'LB_NOT_FOUND' } }, 404);
    }
    throw new Error(`unexpected ${c.method} ${c.url}`);
  });
  const checks: Array<{ engine: ClientCheckEngine; address: string }> = [];
  const guard = new ReplayGuard();
  const inner = globalThis.fetch;
  vi.stubGlobal('fetch', async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(DEFAULT_CLIENT_CHECK_URL)) return inner(input, init);
    const headers = (init.headers ?? {}) as Record<string, string>;
    const body = typeof init.body === 'string' ? init.body : '';
    const ok = await verifyRequest(
      SECRET,
      {
        method: init.method ?? 'GET',
        path: new URL(url).pathname,
        time: headers[CLIENT_CHECK_TIME_HEADER] ?? null,
        signature: headers[CLIENT_CHECK_SIGNATURE_HEADER] ?? null,
        body,
      },
      Date.now(),
      guard,
    );
    if (ok !== 'ok') return new Response('{}', { status: 401 });
    const req = JSON.parse(body) as { engine: ClientCheckEngine; outbound: Record<string, any> };
    const address: string =
      req.engine === 'sing-box' ? req.outbound.server : req.outbound.settings.address;
    checks.push({ engine: req.engine, address });
    const a = script(req.engine, address);
    if ('status' in a) return new Response('{}', { status: a.status });
    return Response.json({
      ok: a.code === 'ok',
      engine: req.engine,
      engineVersion: null,
      egressIp: a.code === 'ok' ? (a.egressIp ?? ORIGIN) : null,
      ms: 5,
      code: a.code,
    });
  });
  return { stub, lbs, panelHosts, checks, refused };
}

/** The check's test link: the address's own binding, as `edgeTestLinks.build` would show it. */
function linkSeam() {
  __setClientCheckLinks(async (ctx, edgeId) => {
    const b = await ctx.runQuery(internal.edgeVerification.binding, { edgeId });
    if (!b) return { ok: false, detail: 'edge.no_address' };
    const q = `security=reality&type=tcp&sni=a.example&fp=chrome&pbk=${PBK}&sid=ab&flow=xtls-rprx-vision`;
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
}

/**
 * backend + a trusted UpCloud account + origin node-one (REALITY listener `u`)
 * with a hand-made edge published at index 0, the client check on and
 * answering, and (unless `ticked: false`) the account's location ticked: an
 * endpoint the owner confirmed there is its trust evidence.
 */
async function seed(opts: { ticked?: boolean; enabled?: boolean } = {}) {
  vi.stubEnv('EDGE_CLIENT_CHECK_SECRET', SECRET);
  const t = convexTest(schema, modules);
  await insertPanelServer(t);
  const accountId = await createAccount(t, {
    provider: 'upcloud',
    name: 'acct-u',
    qualified: true,
  });
  const { relayId, listenerIds } = await registerRelay(t, {
    listeners: [
      realityListener({
        listenerKey: 'u',
        tlsNames: ['a.example'],
        panelBinding: {
          inboundTag: 'VLESS_RELAY_U',
          configProfileUuid: FIXTURE_CONFIG_PROFILE,
          configProfileInboundUuid: INBOUND,
        },
      }),
    ],
  });
  const listenerId = listenerIds.u!;
  const { edgeId } = await adoptL4Edge(t, relayId, listenerId, { ipv4: OLD_EDGE, publish: true });
  const oldEdgeId = edgeId as Id<'edges'>;
  const location = (await defaultLocationRow(t, accountId))!;
  if (opts.ticked !== false)
    await t.run((ctx) =>
      ctx.db.patch(location._id, {
        qualification: {
          by: 'admin',
          at: Date.now(),
          evidence: {
            edgeId: oldEdgeId,
            endpoint: `${OLD_EDGE}:443`,
            accountTestedAt: Date.now(),
            templateHash: 'tpl',
            listenerId,
            listenerRevision: 1,
          },
        },
      }),
    );
  await t.run((ctx) =>
    upsertSettingRow(ctx, 'edge.clientCheck.enabled', JSON.stringify(opts.enabled !== false)),
  );
  await t.mutation(internal.edgeClientCheck.recordHealth, {
    ok: true,
    code: null,
    engines: [
      { engine: 'sing-box', version: '1.14.3' },
      { engine: 'xray', version: '26.10.21' },
    ],
    egressHost: 'echo.example',
  });
  linkSeam();
  return { t, accountId, relayId, listenerId, oldEdgeId, locationId: location._id };
}

async function drain(t: ReturnType<typeof convexTest>, rotationId: Id<'edgeRotations'>) {
  for (let i = 0; i < 600; i++) {
    await vi.runAllTimersAsync();
    await t.finishInProgressScheduledFunctions();
    const r = await t.query(internal.edgeRotations.get, { id: rotationId });
    if (r && ['done', 'failed', 'rolled_back', 'quarantined', 'cancelled'].includes(r.phase)) {
      await vi.runAllTimersAsync();
      await t.finishInProgressScheduledFunctions();
      return r;
    }
  }
  throw new Error('drain: the rotation did not settle');
}

const replace = (
  t: ReturnType<typeof convexTest>,
  relayId: Id<'relays'>,
  targetEdgeId: Id<'edges'>,
  trigger: 'manual' | 'detector' = 'manual',
) =>
  t.mutation(internal.edgeRotations.start, {
    relayId,
    kind: 'replace',
    trigger,
    burn: true,
    targetEdgeId,
  });

/**
 * An untested spare: made while the check is off (with it on, FCP checks every
 * address it makes in an assigned location), then the check back on.
 */
async function untestedSpare(
  t: ReturnType<typeof convexTest>,
  relayId: Id<'relays'>,
  listenerId: Id<'relayListeners'>,
): Promise<Id<'edges'>> {
  await t.run((ctx) => upsertSettingRow(ctx, 'edge.clientCheck.enabled', 'false'));
  const r = await drain(
    t,
    (
      await t.mutation(internal.edgeRotations.start, {
        relayId,
        kind: 'provision',
        trigger: 'manual',
        publishOnDone: false,
        listenerId,
      })
    ).rotationId,
  );
  await t.run((ctx) => upsertSettingRow(ctx, 'edge.clientCheck.enabled', 'true'));
  return r.toEdgeId!;
}

describe('replacing a blocked address without a spare', () => {
  test('no spare: a new address in the assigned location, checked by FCP, published; the old one drains', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId, oldEdgeId } = await seed();
    const { rotationId } = await replace(t, relayId, oldEdgeId);
    const r = await drain(t, rotationId);
    expect(r).toMatchObject({ phase: 'done', outcome: 'published' });
    expect(r.events.map((e) => e.code)).toEqual(
      expect.arrayContaining(['selected_provision', 'client_check', 'verified', 'published']),
    );
    expect(w.lbs.size).toBe(1);
    const fresh = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(fresh).toMatchObject({ publication: 'published', poolIndex: 0, listenerId });
    expect(fresh.addresses.v4).toBe(NEW_EDGE);
    // FCP's own check confirmed it, bound like a tick, with the engines that proved it.
    expect(fresh.verification).toMatchObject({
      rung: 'verified',
      by: 'system',
      method: 'client_check',
      endpoint: `${NEW_EDGE}:443`,
    });
    expect(fresh.verification!.engines!.map((e) => e.engine)).toEqual(['sing-box', 'xray']);
    expect(fresh.clientCheck).toMatchObject({ verdict: 'passed', by: 'system' });
    expect(fresh.replacementOf).toMatchObject({ edgeId: oldEdgeId, trigger: 'manual' });
    const old = (await t.query(internal.edges.get, { id: oldEdgeId }))!;
    expect(old).toMatchObject({ publication: 'draining', status: 'draining' });
    expect(w.checks.every((c) => c.address === NEW_EDGE)).toBe(true);
    // The backend Host moved to the new address.
    expect(w.panelHosts[0]!.address).toBe(NEW_EDGE);
  });

  test('the country wait after a pass does not run the check again on every poll', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId } = await seed();
    // Country checks on: `verifying` comes back for the country round, poll after poll.
    await t.run(async (ctx) => {
      await upsertSettingRow(ctx, 'edge.probe.enabled', 'true');
      await upsertSettingRow(ctx, 'edge.country.enabled', 'true');
      await upsertSettingRow(ctx, 'edge.country.preUseWaitMinutes', '1');
    });
    const r = await drain(t, (await replace(t, relayId, oldEdgeId)).rotationId);
    expect(r).toMatchObject({ phase: 'done', outcome: 'published' });
    expect(r.events.map((e) => e.code)).toContain('progress');
    expect(r.events.filter((e) => e.code === 'client_check')).toHaveLength(1);
    // One session per engine through the new address, however long the wait.
    expect(w.checks.filter((c) => c.address === NEW_EDGE)).toHaveLength(2);
  }, 60_000);

  test('a new address that fails the check: nothing published, the edge failed, the next try waits an hour', async () => {
    vi.useFakeTimers();
    // sing-box gets through the address in use, never through the new one.
    const w = world((engine, address) =>
      engine === 'sing-box' && address === NEW_EDGE ? { code: 'timeout' } : { code: 'ok' },
    );
    const { t, relayId, oldEdgeId } = await seed();
    const { rotationId } = await replace(t, relayId, oldEdgeId);
    const startedAt = Date.now();
    const r = await drain(t, rotationId);
    expect(r).toMatchObject({ phase: 'failed', outcome: 'client_check_failed' });
    // Three tries, each against the control (the address in use).
    expect(w.checks.filter((c) => c.address === NEW_EDGE && c.engine === 'sing-box')).toHaveLength(
      3,
    );
    expect(w.checks.some((c) => c.address === OLD_EDGE)).toBe(true);
    const fresh = (await t.query(internal.edges.get, { id: r.createdEdgeId! }))!;
    expect(fresh.status).toBe('failed');
    expect(fresh.verification).toBeUndefined();
    expect(fresh.clientCheck).toMatchObject({ verdict: 'address_failed', control: true });
    const origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.publishedEdgeIds).toEqual([oldEdgeId]);
    expect(origin.cooldownUntil).toBeGreaterThanOrEqual(
      startedAt + CLIENT_CHECK_FAIL_COOLDOWN_MS - 1,
    );
    // The cooldown refuses the next automatic and manual start alike (force passes).
    await expect(replace(t, relayId, oldEdgeId)).rejects.toThrow(/cooldown|cooling/i);
  });

  test('could not check: the new address stays an untested spare, and the next replace takes it instead of buying', async () => {
    vi.useFakeTimers();
    let down = true;
    const w = world(() => (down ? { status: 500 } : { code: 'ok' }));
    const { t, relayId, oldEdgeId } = await seed();
    const { rotationId } = await replace(t, relayId, oldEdgeId);
    const r = await drain(t, rotationId);
    expect(r.phase).toBe('done');
    expect(r.events.map((e) => e.code)).toContain('unverified_standby');
    const spare = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(spare).toMatchObject({ publication: 'unpublished', status: 'active' });
    expect(spare.verification).toBeUndefined();
    expect(w.lbs.size).toBe(1);
    // The service is back: a second replace checks that spare, buys nothing.
    down = false;
    await t.mutation(internal.edgeClientCheck.recordHealth, {
      ok: true,
      code: null,
      engines: [],
      egressHost: null,
    });
    await t.run((ctx) => ctx.db.patch(relayId, { cooldownUntil: undefined }));
    const second = await drain(t, (await replace(t, relayId, oldEdgeId)).rotationId);
    expect(second).toMatchObject({ phase: 'done', outcome: 'published', toEdgeId: spare._id });
    expect(second.viaStandby).toBe(true);
    expect(w.lbs.size).toBe(1);
    const now = (await t.query(internal.edges.get, { id: spare._id }))!;
    expect(now.verification).toMatchObject({ method: 'client_check' });
  });

  test('a spare whose check found the address at fault is not taken again; the next replace buys a new one', async () => {
    vi.useFakeTimers();
    // The first address minted (the spare) never carries a session; the rest do.
    const w = world((_engine, address) =>
      address === NEW_EDGE ? { code: 'timeout' } : { code: 'ok' },
    );
    const { t, relayId, listenerId, oldEdgeId } = await seed();
    const spare = await untestedSpare(t, relayId, listenerId);
    const first = await drain(t, (await replace(t, relayId, oldEdgeId)).rotationId);
    expect(first).toMatchObject({ phase: 'failed', outcome: 'client_check_failed' });
    expect(first.viaStandby).toBe(true);
    const failed = (await t.query(internal.edges.get, { id: spare }))!;
    expect(failed).toMatchObject({ status: 'active', publication: 'unpublished' });
    expect(failed.clientCheck).toMatchObject({ verdict: 'address_failed' });
    await t.run((ctx) => ctx.db.patch(relayId, { cooldownUntil: undefined, rotationsToday: 0 }));
    vi.advanceTimersByTime(1000);
    const second = await drain(t, (await replace(t, relayId, oldEdgeId)).rotationId);
    expect(second).toMatchObject({ phase: 'done', outcome: 'published' });
    expect(second.viaStandby).toBeFalsy();
    expect(second.toEdgeId).not.toBe(spare);
    expect(w.lbs.size).toBe(2);
  });

  test('a confirmation FCP wrote opens the publication gate only on its terms: the switch on, the location assigned', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId, locationId } = await seed();
    const spare = (
      await drain(
        t,
        (
          await t.mutation(internal.edgeRotations.start, {
            relayId,
            kind: 'provision',
            trigger: 'manual',
            publishOnDone: false,
            listenerId,
          })
        ).rotationId,
      )
    ).toEdgeId!;
    expect(await t.action(internal.edgeClientCheck.check, { edgeId: spare })).toMatchObject({
      confirmed: true,
    });
    const gate = () =>
      t.run(async (ctx) => checkPublishable(ctx, (await ctx.db.get(spare))!, false));
    expect(await gate()).toEqual({ ok: true });
    // The switch off: the record stays, but stands in for nobody's tick.
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.clientCheck.enabled', 'false'));
    expect(await gate()).toEqual({ ok: false, code: 'unverified_endpoint' });
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.clientCheck.enabled', 'true'));
    expect(await gate()).toEqual({ ok: true });
    // Its tick's evidence gone: still trusted by an operator, so still assigned.
    await t.run((ctx) =>
      ctx.db.patch(locationId, { qualification: { by: 'admin', at: Date.now() } }),
    );
    expect(await gate()).toEqual({ ok: true });
    // No longer trusted and not one of the node's picks: assigned no more.
    await t.run((ctx) => ctx.db.patch(locationId, { qualified: false, qualification: undefined }));
    expect(await gate()).toEqual({ ok: false, code: 'unverified_endpoint' });
    // One of the node's picks, trusted or not: assigned again.
    await t.run((ctx) =>
      ctx.db.patch(relayId, { providerSet: [{ locationId, addedAt: Date.now() }] }),
    );
    expect(await gate()).toEqual({ ok: true });
  });

  test('one address in use of 2 wanted while replacements count on the check: single_address', async () => {
    world(() => ({ code: 'ok' }));
    const { t, relayId } = await seed();
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.render.enabled', 'true'));
    expect(await t.run(async (ctx) => (await ctx.db.get(relayId))!.desiredPublished)).toBe(2);
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'single_address')).toMatchObject({
      severity: 'warning',
      facts: { published: 1, desired: 2 },
    });
    // A real gap: the node row says so.
    expect(attention.origins.find((o) => o.relayId === relayId)?.status).toMatchObject({
      kind: 'needs-you',
      code: 'single_address',
    });
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.clientCheck.enabled', 'false'));
    const off = await t.query(internal.edgeOperator.attention, {});
    expect(off.items.some((i) => i.kind === 'single_address')).toBe(false);
  });

  test('one address in use of 1 wanted: what the node asked for, nothing raised', async () => {
    world(() => ({ code: 'ok' }));
    const { t, relayId } = await seed();
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.render.enabled', 'true'));
    await t.run((ctx) => ctx.db.patch(relayId, { desiredPublished: 1 }));
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.some((i) => i.kind === 'single_address')).toBe(false);
    expect(attention.items.filter((i) => i.relayId === relayId && i.severity !== 'info')).toEqual(
      [],
    );
    expect(attention.origins.find((o) => o.relayId === relayId)?.status).toMatchObject({
      kind: 'protected',
      published: 1,
    });
    expect(attention.fleet.kind).toBe('protected');
  });

  test('trusted by hand with no address ever tested there: nobody tests, FCP makes and checks it', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId } = await seed({ ticked: false });
    const r = await drain(t, (await replace(t, relayId, oldEdgeId)).rotationId);
    expect(r).toMatchObject({ phase: 'done', outcome: 'published' });
    expect(w.lbs.size).toBe(1);
    expect((await t.query(internal.edges.get, { id: r.toEdgeId! }))!.verification).toMatchObject({
      method: 'client_check',
      by: 'system',
    });
  });

  test("one of the node's picks, never trusted or tested: FCP makes and checks it there", async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId, locationId } = await seed({ ticked: false });
    await t.run(async (ctx) => {
      await ctx.db.patch(locationId, { qualified: false, qualification: undefined });
      await ctx.db.patch(relayId, { providerSet: [{ locationId, addedAt: Date.now() }] });
    });
    const r = await drain(t, (await replace(t, relayId, oldEdgeId)).rotationId);
    expect(r).toMatchObject({ phase: 'done', outcome: 'published' });
    expect(w.lbs.size).toBe(1);
  });

  test('no location assigned to the node: refused before anything is bought', async () => {
    world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId, locationId } = await seed({ ticked: false });
    await t.run((ctx) => ctx.db.patch(locationId, { qualified: false, qualification: undefined }));
    await expect(replace(t, relayId, oldEdgeId)).rejects.toThrow(/no_assigned_location/);
  });

  test("a location untrusted by hand is not assigned, even as one of the node's picks", async () => {
    world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId, locationId } = await seed({ ticked: false });
    await t.run((ctx) =>
      ctx.db.patch(relayId, { providerSet: [{ locationId, addedAt: Date.now() }] }),
    );
    await t.mutation(internal.edgeLocations.setQualified, { id: locationId, qualified: false });
    await expect(replace(t, relayId, oldEdgeId)).rejects.toThrow(/no_assigned_location/);
  });

  test('upkeep fills a pick nobody tested: the new address is checked by FCP and put in use', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId, locationId } = await seed({ ticked: false });
    await t.run(async (ctx) => {
      await ctx.db.patch(locationId, { qualified: false, qualification: undefined });
      await ctx.db.patch(relayId, {
        providerSet: [{ locationId, addedAt: Date.now() }],
        desiredPublished: 2,
      });
    });
    const r = await drain(
      t,
      (
        await t.mutation(internal.edgeRotations.start, {
          relayId,
          kind: 'provision',
          trigger: 'reconcile',
          publishOnDone: true,
          listenerId,
        })
      ).rotationId,
    );
    expect(r).toMatchObject({ phase: 'done', outcome: 'published' });
    expect(r.events.map((e) => e.code)).toEqual(expect.arrayContaining(['client_check']));
    expect(w.lbs.size).toBe(1);
    expect((await t.query(internal.edges.get, { id: r.toEdgeId! }))!).toMatchObject({
      publication: 'published',
      verification: { method: 'client_check', by: 'system' },
    });
  });

  test('with the check off, upkeep never buys in a pick nobody tested', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId, locationId } = await seed({ ticked: false, enabled: false });
    await t.run(async (ctx) => {
      await ctx.db.patch(locationId, { qualified: false, qualification: undefined });
      await ctx.db.patch(relayId, { providerSet: [{ locationId, addedAt: Date.now() }] });
    });
    const r = await drain(
      t,
      (
        await t.mutation(internal.edgeRotations.start, {
          relayId,
          kind: 'provision',
          trigger: 'reconcile',
          publishOnDone: true,
          listenerId,
        })
      ).rotationId,
    );
    expect(r.phase).toBe('failed');
    expect(w.lbs.size).toBe(0);
  });

  test("an operator's spare is checked by FCP as it is made: nobody tests it", async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId } = await seed();
    const r = await drain(
      t,
      (
        await t.mutation(internal.edgeRotations.start, {
          relayId,
          kind: 'provision',
          trigger: 'manual',
          publishOnDone: false,
          listenerId,
        })
      ).rotationId,
    );
    expect(r.phase).toBe('done');
    expect((await t.query(internal.edges.get, { id: r.toEdgeId! }))!).toMatchObject({
      publication: 'unpublished',
      verification: { method: 'client_check', by: 'system' },
    });
  });

  test('the switch off: today’s rule (a tested spare or nothing)', async () => {
    world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId } = await seed({ enabled: false });
    await expect(replace(t, relayId, oldEdgeId)).rejects.toThrow(/no_verified_spare/);
  });

  test('turning automation on keeps a spare unless the check answers its health check', async () => {
    world(() => ({ code: 'ok' }));
    const { t } = await seed({ enabled: false });
    const cfg = () => t.run((ctx) => resolveEdgeConfig(ctx.db));
    await t.mutation(internal.edgeAdmin.setAutomation, { on: true });
    expect(await cfg()).toMatchObject({ standbyPerListener: 0, clientCheck: { enabled: true } });
    await t.mutation(internal.edgeAdmin.setAutomation, { on: false });
    await t.mutation(internal.edgeClientCheck.recordHealth, {
      ok: false,
      code: 'unavailable',
      engines: [],
      egressHost: null,
    });
    await t.mutation(internal.edgeAdmin.setAutomation, { on: true });
    expect(await cfg()).toMatchObject({ standbyPerListener: 1, clientCheck: { enabled: true } });
  });

  test('the service not answering its health check: no waiver', async () => {
    world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId } = await seed();
    await t.mutation(internal.edgeClientCheck.recordHealth, {
      ok: false,
      code: 'unavailable',
      engines: [],
      egressHost: null,
    });
    await expect(replace(t, relayId, oldEdgeId)).rejects.toThrow(/no_verified_spare/);
  });

  test('a replacement blocked again soon: the detector holds its transport; the operator resumes it', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId, oldEdgeId } = await seed();
    await t.run(async (ctx) => {
      await upsertSettingRow(ctx, 'edge.enabled', 'true');
      await upsertSettingRow(ctx, 'edge.autoRotate', 'true');
      await ctx.db.patch(relayId, { autoRotate: true });
      // The address in use was put in use by a replace a moment ago.
      await ctx.db.patch(oldEdgeId, {
        publishedAt: Date.now(),
        replacementOf: { edgeId: oldEdgeId, at: Date.now(), trigger: 'detector' },
      });
    });
    await expect(replace(t, relayId, oldEdgeId, 'detector')).rejects.toThrow(
      /replacement_reblocked/,
    );
    await t.mutation(internal.edgeRotations.holdAutoReplace, {
      relayId,
      edgeId: oldEdgeId,
      code: 'replacement_reblocked',
    });
    // Held now, even once the window has passed.
    await t.run((ctx) => ctx.db.patch(oldEdgeId, { publishedAt: Date.now() - 48 * 3_600_000 }));
    await expect(replace(t, relayId, oldEdgeId, 'detector')).rejects.toThrow(/auto_replace_held/);
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.find((i) => i.kind === 'auto_replace_held')).toMatchObject({
      severity: 'critical',
      code: 'replacement_reblocked',
      listenerKey: 'u',
    });
    // An operator's own replace is never held.
    const manual = await replace(t, relayId, oldEdgeId);
    expect(manual.rotationId).toBeTruthy();
    await t.run((ctx) => ctx.db.patch(relayId, { activeRotationId: undefined }));
    const resumed = await t.mutation(internal.edgeRotations.resumeAutoReplace, {
      relayId,
      listenerId,
    });
    expect(resumed).toEqual({ ok: true, lifted: 1 });
    expect((await t.query(internal.relays.get, { id: relayId }))!.autoReplaceHolds).toBeUndefined();
  });

  test('the detector holds a rapid re-block whatever blocker its start named', async () => {
    world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId } = await seed();
    // What the detector asks after ANY refused start (a fleet brake, the daily cap...).
    const ask = () =>
      t.mutation(internal.edgeRotations.holdAutoReplace, {
        relayId,
        edgeId: oldEdgeId,
        code: 'replacement_reblocked',
        ifReblocked: true,
      });
    // Not a replacement: nothing to hold.
    expect(await ask()).toEqual({ held: false });
    await t.run((ctx) =>
      ctx.db.patch(oldEdgeId, {
        publishedAt: Date.now(),
        replacementOf: { edgeId: oldEdgeId, at: Date.now(), trigger: 'detector' },
      }),
    );
    expect(await ask()).toEqual({ held: true });
    expect((await t.query(internal.relays.get, { id: relayId }))!.autoReplaceHolds).toEqual([
      expect.objectContaining({ code: 'replacement_reblocked', edgeId: oldEdgeId }),
    ]);
  });
});

/**
 * A second location of the account, ticked like the first (an address the owner
 * confirmed there), after the first in the node's provider set: the set's order
 * makes the first location automatic selection's pick.
 */
async function withSecondLocation(
  t: ReturnType<typeof convexTest>,
  s: Awaited<ReturnType<typeof seed>>,
) {
  const second = (
    await t.mutation(internal.edgeLocations.create, {
      accountId: s.accountId,
      placement: { zone: 'nl-ams1' },
      label: 'Zone two',
    })
  ).id as Id<'edgeLocations'>;
  await t.mutation(internal.edgeLocations.setQualified, { id: second, qualified: true });
  await t.run(async (ctx) => {
    const first = (await ctx.db.get(s.locationId))!;
    await ctx.db.patch(second, { qualification: first.qualification });
    await ctx.db.patch(s.relayId, {
      providerSet: [
        { locationId: s.locationId, addedAt: 1 },
        { locationId: second, addedAt: 2 },
      ],
    });
  });
  return second;
}

/** The detector may replace on this node (the switches it asks for). */
async function detectorOn(t: ReturnType<typeof convexTest>, relayId: Id<'relays'>) {
  await t.run(async (ctx) => {
    await upsertSettingRow(ctx, 'edge.enabled', 'true');
    await upsertSettingRow(ctx, 'edge.autoRotate', 'true');
    await ctx.db.patch(relayId, { autoRotate: true });
  });
}

describe('a location whose provider refused the create', () => {
  test('a quota refusal holds that location for the node: the next automatic replace provisions in the next one', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }), { refuseIn: ['de-fra1'] });
    const s = await seed();
    const { t, accountId, relayId, oldEdgeId, locationId } = s;
    const second = await withSecondLocation(t, s);
    await detectorOn(t, relayId);
    const allocations = async () => (await t.run((ctx) => ctx.db.get(accountId)))!.allocationsToday;

    const first = await drain(t, (await replace(t, relayId, oldEdgeId, 'detector')).rotationId);
    expect(first).toMatchObject({ phase: 'failed', outcome: 'create_refused' });
    expect(w.refused).toEqual(['de-fra1']);
    expect(first.events.map((e) => e.code)).toEqual(
      expect.arrayContaining(['create_refused', 'location_held', 'allocation_refunded']),
    );
    // Nothing was built: the edge fails like any other (no operator needed), its
    // record keeps the provider's reason, and the day's allocation is given back.
    const closed = (await t.query(internal.edges.get, { id: first.createdEdgeId! }))!;
    expect(closed).toMatchObject({
      status: 'failed',
      resources: [],
      failure: { step: 'lb', code: 'create_refused', status: 400 },
    });
    expect(closed.steps.every((x) => x.state === 'pending')).toBe(true);
    expect(await allocations()).toBe(0);
    const origin = (await t.query(internal.relays.get, { id: relayId }))!;
    expect(origin.refusedLocations).toEqual([
      expect.objectContaining({ locationId, code: 'create_refused', status: 400 }),
    ]);
    expect(origin.refusedLocations![0]!.until - origin.refusedLocations![0]!.at).toBe(
      REFUSED_LOCATION_HOLD_MS,
    );
    const attention = await t.query(internal.edgeOperator.attention, {});
    expect(attention.items.some((i) => i.kind === 'needs_operator')).toBe(false);
    expect(attention.items.find((i) => i.kind === 'location_refused')).toMatchObject({
      severity: 'warning',
      relayId,
      accountId,
      code: 'create_refused',
      action: 'open_account',
      facts: { location: expect.any(String), minutesLeft: 360 },
    });
    // The node's set card says it too.
    const view = await t.query(internal.edgeProviderSets.view, { relayId });
    expect(view!.picks.find((p) => p.locationId === locationId)!.refusedUntil).not.toBeNull();
    expect(view!.picks.find((p) => p.locationId === second)!.refusedUntil).toBeNull();

    // Automatic selection takes the next location; an operator's own is not held.
    const select = (trigger: 'detector' | 'manual') =>
      t.run(async (ctx) =>
        selectionContext(
          ctx,
          { kind: 'replace', trigger },
          (await ctx.db.get(relayId))!,
          (await ctx.db.get(oldEdgeId))!,
          await resolveEdgeConfig(ctx.db),
        ),
      );
    expect((await select('detector')).account?.locationId).toBe(second);
    expect((await select('manual')).account?.locationId).toBe(locationId);

    const next = await drain(t, (await replace(t, relayId, oldEdgeId, 'detector')).rotationId);
    expect(next).toMatchObject({ phase: 'done', outcome: 'published' });
    const fresh = (await t.query(internal.edges.get, { id: next.toEdgeId! }))!;
    expect(fresh).toMatchObject({ publication: 'published', locationId: second });
    expect(fresh.addresses.v4).toBe(NEW_EDGE);
    // The refusing location was never asked again.
    expect(w.refused).toEqual(['de-fra1']);
    expect(w.lbs.size).toBe(1);
    // The refused edge has nothing to delete at the provider: the reconcile closes it.
    await t.mutation(internal.edgeClientCheck.recordHealth, {
      ok: true,
      code: null,
      engines: [],
      egressHost: null,
    });
    await t.action(internal.edgeReconcile.run, {});
    expect((await t.query(internal.edges.get, { id: closed._id }))!.status).toBe('destroyed');
  });

  test('a 401 that passes costs the run a short wait, not the replacement', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }), { signIn: 2 });
    const { t, relayId, oldEdgeId, locationId } = await seed();
    await detectorOn(t, relayId);

    const from = Date.now();
    const r = await drain(t, (await replace(t, relayId, oldEdgeId, 'detector')).rotationId);
    expect(r).toMatchObject({ phase: 'done', outcome: 'published' });
    expect(w.refused).toHaveLength(2);
    expect(w.lbs.size).toBe(1);
    const edge = (await t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(edge).toMatchObject({ publication: 'published', locationId });
    expect(edge.failure).toBeUndefined();
    // Discovery's settle window runs from the create that was last sent, after
    // both waits (30 s and 90 s), never from the first refused one.
    const sentAt = edge.steps.find((x) => x.stepId === 'lb')!.startedAt!;
    expect(sentAt - from).toBeGreaterThanOrEqual(120_000);
    expect((await t.query(internal.relays.get, { id: relayId }))!.refusedLocations ?? []).toEqual(
      [],
    );
    expect(r.events.map((e) => e.detail)).toContain(
      'step lb refused, retry 1 in 30 s (HTTP 401, with no explanation)',
    );
  });

  test('a 401 on every try ends the run with its status in words, and holds the location for an hour', async () => {
    vi.useFakeTimers();
    const w = world(() => ({ code: 'ok' }), { signIn: 99 });
    const { t, accountId, relayId, oldEdgeId, locationId } = await seed();
    await detectorOn(t, relayId);

    const from = Date.now();
    const r = await drain(t, (await replace(t, relayId, oldEdgeId, 'detector')).rotationId);
    expect(r).toMatchObject({ phase: 'failed', outcome: 'create_unauthorized' });
    expect(w.refused).toHaveLength(4);
    expect(r.finishedAt! - from).toBeGreaterThanOrEqual(5 * 60_000);
    // Nothing was built, nothing is counted, and the address in use stays.
    const edge = (await t.query(internal.edges.get, { id: r.createdEdgeId! }))!;
    expect(edge).toMatchObject({
      status: 'failed',
      resources: [],
      failure: { step: 'lb', code: 'create_unauthorized', status: 401 },
    });
    const account = (await t.run((ctx) => ctx.db.get(accountId)))!;
    expect(account).toMatchObject({ allocationsToday: 0, apiFailures: 4, lastApiError: '401' });
    expect((await t.query(internal.edges.get, { id: oldEdgeId }))!.publication).toBe('published');
    const [hold] = (await t.query(internal.relays.get, { id: relayId }))!.refusedLocations!;
    expect(hold).toMatchObject({ locationId, code: 'create_unauthorized', status: 401 });
    expect(hold!.until - hold!.at).toBe(PASSING_REFUSAL_HOLD_MS);
    const { items } = await t.query(internal.edgeOperator.attention, {});
    expect(items.find((i) => i.kind === 'rotation_failed')?.facts.answer).toBe(
      'HTTP 401, with no explanation',
    );
    expect(items.some((i) => i.kind === 'account_api_failing')).toBe(true);
  });

  test('every location refused recently: the automatic start is refused as such; a create that succeeds there lifts the hold', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const s = await seed();
    const { t, relayId, listenerId, oldEdgeId, locationId } = s;
    const second = await withSecondLocation(t, s);
    await detectorOn(t, relayId);
    const until = Date.now() + 60 * 60_000;
    await t.run((ctx) =>
      ctx.db.patch(relayId, {
        refusedLocations: [locationId, second].map((id) => ({
          locationId: id,
          code: 'create_refused',
          status: 400,
          at: Date.now(),
          until,
        })),
      }),
    );
    await expect(replace(t, relayId, oldEdgeId, 'detector')).rejects.toThrow(/locations_refused/);
    // The operator raised the quota and adds an address there by hand (a named
    // location asks for a tested account).
    await t.run((ctx) => ctx.db.patch(s.accountId, { lastTestOkAt: Date.now() }));
    const r = await drain(
      t,
      (
        await t.mutation(internal.edgeRotations.start, {
          relayId,
          kind: 'provision',
          trigger: 'manual',
          publishOnDone: false,
          listenerId,
          requestedLocationId: locationId,
        })
      ).rotationId,
    );
    expect((await t.query(internal.edges.get, { id: r.toEdgeId! }))!.locationId).toBe(locationId);
    expect(
      (await t.query(internal.relays.get, { id: relayId }))!.refusedLocations!.map(
        (x) => x.locationId,
      ),
    ).toEqual([second]);
    // Before a rollback: every hold goes, the field with it.
    expect(await t.mutation(internal.edgeRotations.clearRefusedLocations, {})).toEqual({
      cleared: 1,
    });
    expect((await t.query(internal.relays.get, { id: relayId }))!.refusedLocations).toBeUndefined();
  });

  test('a refusal after something was built still needs the operator; the location is held all the same', async () => {
    vi.useFakeTimers();
    // The load balancer is created; the address for it is refused for good.
    world(() => ({ code: 'ok' }), { refuseAddress: true });
    const { t, relayId, listenerId, locationId } = await seed();
    const r = await drain(
      t,
      (
        await t.mutation(internal.edgeRotations.start, {
          relayId,
          kind: 'provision',
          trigger: 'manual',
          publishOnDone: false,
          listenerId,
        })
      ).rotationId,
    );
    expect(r).toMatchObject({ phase: 'failed', outcome: 'create_refused' });
    const edge = (await t.query(internal.edges.get, { id: r.createdEdgeId! }))!;
    expect(edge.status).toBe('needs_operator');
    expect(edge.resources.map((x) => x.kind)).toEqual(['lb']);
    expect(r.events.map((e) => e.code)).not.toContain('allocation_refunded');
    expect(
      (await t.query(internal.relays.get, { id: relayId }))!.refusedLocations!.map(
        (x) => x.locationId,
      ),
    ).toEqual([locationId]);
  });
});

describe('the pieces', () => {
  test('who receives a replacement: the policy follows the origin’s pick, the index is kept', () => {
    expect(replacementPolicyOf({})).toBe('inherit');
    expect(replacementPolicyOf({ edgePick: 'hrw1' })).toBe('spread');
    for (const policy of ['inherit', 'spread'] as const)
      expect(replacementPlacement({ policy, target: { poolIndex: 3 } })).toEqual({
        poolIndex: 3,
      });
  });

  test('rollback: the new fields go, an address FCP confirmed keeps serving as a named connection', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const { t, relayId, oldEdgeId } = await seed();
    const r = await drain(t, (await replace(t, relayId, oldEdgeId)).rotationId);
    const id = r.toEdgeId!;
    await t.mutation(internal.edgeRotations.holdAutoReplace, {
      relayId,
      edgeId: id,
      code: 'replacement_reblocked',
    });
    await t.mutation(internal.edgeClientCheck.clearForRollback, {});
    await vi.runAllTimersAsync();
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    const e = (await t.query(internal.edges.get, { id }))!;
    expect(e.clientCheck).toBeUndefined();
    expect(e.replacementOf).toBeUndefined();
    expect(e.verification).toMatchObject({ method: 'named_connection', by: 'system' });
    expect(e.verification!.engines).toBeUndefined();
    const rot = (await t.query(internal.edgeRotations.get, { id: r._id }))!;
    expect(rot.clientCheckGate).toBeUndefined();
    expect((await t.query(internal.relays.get, { id: relayId }))!.autoReplaceHolds).toBeUndefined();
  });

  test('reblockedSoon: only a replacement, only inside the window, 0 = never', async () => {
    const cfg = { replacement: { reblockHours: 24 } };
    const now = 1_800_000_000_000;
    const rep = {
      replacementOf: { edgeId: 'e' as Id<'edges'>, at: now - 1000, trigger: 'detector' },
    };
    expect(reblockedSoon({ ...rep, publishedAt: now - 3_600_000 }, cfg, now)).toBe(true);
    expect(reblockedSoon({ ...rep, publishedAt: now - 25 * 3_600_000 }, cfg, now)).toBe(false);
    expect(reblockedSoon({ publishedAt: now }, cfg, now)).toBe(false);
    expect(reblockedSoon(rep, { replacement: { reblockHours: 0 } }, now)).toBe(false);
  });

  test('a passing check by hand confirms a spare only in an assigned location with the switch on; an untrust clears it', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId, locationId } = await seed();
    // A spare in that location (provisioned, untested).
    const spare = await untestedSpare(t, relayId, listenerId);
    expect((await t.query(internal.edges.get, { id: spare }))!.verification).toBeUndefined();
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.clientCheck.enabled', 'false'));
    expect(await t.action(internal.edgeClientCheck.check, { edgeId: spare })).toMatchObject({
      verdict: 'passed',
      confirmed: false,
    });
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.clientCheck.enabled', 'true'));
    // A signature is accepted once: the frozen test clock must move between two checks.
    vi.advanceTimersByTime(1000);
    expect(await t.action(internal.edgeClientCheck.check, { edgeId: spare })).toMatchObject({
      verdict: 'passed',
      confirmed: true,
    });
    expect((await t.query(internal.edges.get, { id: spare }))!.verification).toMatchObject({
      method: 'client_check',
      by: 'system',
    });
    // The owner untrusts the location: the spare needs a test again.
    await t.mutation(internal.edgeLocations.setQualified, { id: locationId, qualified: false });
    expect((await t.query(internal.edges.get, { id: spare }))!.verification).toBeUndefined();
  });

  test('a tick in a location trusted by the override becomes its evidence; the reconcile fills older ones', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const { t, relayId, listenerId, accountId, locationId } = await seed({ ticked: false });
    await t.run((ctx) => ctx.db.patch(accountId, { lastTestOkAt: Date.now() }));
    const loc = async () => (await t.run((ctx) => ctx.db.get(locationId)))!;
    expect((await loc()).qualification?.evidence).toBeUndefined();
    const r = await drain(
      t,
      (
        await t.mutation(internal.edgeRotations.start, {
          relayId,
          kind: 'provision',
          trigger: 'manual',
          publishOnDone: false,
          listenerId,
        })
      ).rotationId,
    );
    await verifyL4Edge(t, r.toEdgeId!);
    expect((await loc()).qualification?.evidence?.edgeId).toBe(r.toEdgeId);
    // Cleared, then filled again by the reconcile from the same ticked address.
    await t.run((ctx) =>
      ctx.db.patch(locationId, { qualification: { by: 'admin', at: Date.now() } }),
    );
    expect(await t.mutation(internal.edgeVerification.fillTickedEvidence, {})).toEqual({
      filled: 1,
    });
    expect((await loc()).qualification?.evidence?.edgeId).toBe(r.toEdgeId);
  });
});

describe('an address made for some countries (a pick keeping addresses for them)', () => {
  /** Steering on, the rendezvous walk, and the node's one pick keeping one address for Iran. */
  async function forIran(s: Awaited<ReturnType<typeof seed>>) {
    await s.t.run(async (ctx) => {
      await upsertSettingRow(ctx, 'delivery.country.steer', 'true');
      await upsertSettingRow(
        ctx,
        'censorship.countries',
        JSON.stringify([{ code: 'IR', checkEdges: true, checkNamesInside: false }]),
      );
      await ctx.db.patch(s.relayId, {
        edgePick: 'hrw1',
        desiredPublished: 2,
        providerSet: [{ locationId: s.locationId, addedAt: 1 }],
      });
    });
    await s.t.mutation(internal.edgeAudiences.setPickAudience, {
      relayId: s.relayId,
      locationId: s.locationId,
      codes: ['IR'],
      want: 1,
    });
  }

  test('a provision for them makes it theirs: checked by FCP, published contained, never the template', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const s = await seed();
    await forIran(s);
    const r = await drain(
      s.t,
      (
        await s.t.mutation(internal.edgeRotations.start, {
          relayId: s.relayId,
          kind: 'provision',
          trigger: 'reconcile',
          publishOnDone: true,
          listenerId: s.listenerId,
          onlyLocationId: s.locationId,
          audience: ['IR'],
        })
      ).rotationId,
    );
    expect(r).toMatchObject({ phase: 'done', audience: ['IR'] });
    const made = (await s.t.query(internal.edges.get, { id: r.toEdgeId! }))!;
    expect(made).toMatchObject({
      audienceIntent: ['IR'],
      audience: ['IR'],
      publication: 'published',
    });
    const listener = await s.t.run(async (c) => (await c.db.get(s.listenerId))!);
    expect(listener.templateEdgeId).toBe(s.oldEdgeId);
  });

  test('a replacement of an address of theirs is theirs too', async () => {
    vi.useFakeTimers();
    world(() => ({ code: 'ok' }));
    const s = await seed();
    await forIran(s);
    const first = await drain(
      s.t,
      (
        await s.t.mutation(internal.edgeRotations.start, {
          relayId: s.relayId,
          kind: 'provision',
          trigger: 'reconcile',
          publishOnDone: true,
          listenerId: s.listenerId,
          audience: ['IR'],
        })
      ).rotationId,
    );
    const theirs = first.toEdgeId!;
    const r = await drain(s.t, (await replace(s.t, s.relayId, theirs)).rotationId);
    expect(r).toMatchObject({ phase: 'done', outcome: 'published' });
    expect((await s.t.query(internal.edges.get, { id: r.toEdgeId! }))!).toMatchObject({
      audienceIntent: ['IR'],
      audience: ['IR'],
    });
  });
});

describe('every address in use is blocked in the same country', () => {
  const OTHER_EDGE = '198.51.100.2';
  type T = ReturnType<typeof convexTest>;

  /** Two addresses in use, automatic replacement and the checks from each country on. */
  async function two() {
    vi.useFakeTimers();
    vi.stubEnv('EDGE_SIMULATOR_ALLOW', 'simulate-blocks');
    const w = world(() => ({ code: 'ok' }));
    const s = await seed();
    await s.t.run(async (ctx) => {
      await ctx.db.patch(s.relayId, { desiredPublished: 2 });
      await upsertSettingRow(ctx, 'edge.probe.enabled', 'true');
      await upsertSettingRow(ctx, 'edge.country.enabled', 'true');
    });
    await detectorOn(s.t, s.relayId);
    const { edgeId } = await adoptL4Edge(s.t, s.relayId, s.listenerId, {
      ipv4: OTHER_EDGE,
      publish: true,
    });
    return { ...s, w, otherEdgeId: edgeId as Id<'edges'> };
  }

  /** A test block on both; uneven reporters, so the reports still point at one address. */
  async function blockBoth(s: Awaited<ReturnType<typeof two>>) {
    for (const [edgeId, reporters] of [
      [s.oldEdgeId, 12],
      [s.otherEdgeId, 4],
    ] as const) {
      await s.t.mutation(internal.edgeSimulations.end, { edgeId });
      await s.t.mutation(internal.edgeSimulations.start, {
        edgeId,
        country: 'IR',
        reporters,
        minutes: 360,
      });
    }
  }

  const relay = (t: T, relayId: Id<'relays'>) =>
    t.query(internal.relays.get, { id: relayId }).then((r) => r!);
  /** The client-check service answered its health check just now (the clock was moved). */
  const healthy = (t: T) =>
    t.mutation(internal.edgeClientCheck.recordHealth, {
      ok: true,
      code: null,
      engines: [],
      egressHost: 'echo.example',
    });
  const detect = (t: T) => t.action(internal.edgeDetector.run, {});

  /** Step a run to its end; its new address's round from IR lands once it exists (`null` = none does). */
  async function drive(t: T, rotationId: Id<'edgeRotations'>, ir: 'ok' | 'fail' | null) {
    let landed = false;
    for (let i = 0; i < 600; i++) {
      await vi.advanceTimersByTimeAsync(5_000);
      await t.finishInProgressScheduledFunctions();
      const r = (await t.query(internal.edgeRotations.get, { id: rotationId }))!;
      if (['done', 'failed', 'rolled_back', 'quarantined', 'cancelled'].includes(r.phase)) return r;
      if (landed || ir === null || !r.provisionedAt || !r.createdEdgeId) continue;
      landed = true;
      await t.run(async (ctx) => {
        const edge = (await ctx.db.get(r.createdEdgeId!))!;
        const now = Date.now();
        const base = {
          targetKind: 'edge' as const,
          targetRef: edge._id as string,
          target: `${edge.addresses.v4}:443`,
          port: 443,
          ipVersion: 4 as const,
          addressKind: 'ip' as const,
          requestedFamily: 4 as const,
          status: 'finished' as const,
          trigger: 'qualification' as const,
          requestedAt: now,
          finishedAt: now,
          roundId: `edge:${edge._id}:${now}`,
        };
        const row = (country: string, asn: string, ok: boolean, control = false) => ({
          country,
          asn,
          vantageClass: 'eyeball' as const,
          ok,
          ...(control ? { control: true } : {}),
        });
        await ctx.db.insert('probeRuns', {
          ...base,
          source: 'globalping',
          probeProtocol: 'tcp',
          controls: ['DE', 'US'],
          results: [
            ...['AS1', 'AS2', 'AS3'].map((asn) => row('IR', asn, ir === 'ok')),
            row('DE', 'AS8', true, true),
            row('US', 'AS9', true, true),
          ],
        });
        await ctx.db.insert('probeRuns', {
          ...base,
          source: 'internal',
          probeProtocol: 'tls-sni',
          results: [{ country: 'XX', vantageClass: 'datacenter' as const, ok: true }],
        });
      });
    }
    throw new Error('drive: the rotation did not settle');
  }

  /** The detector's try, driven to its end. */
  async function tryOne(s: Awaited<ReturnType<typeof two>>, ir: 'ok' | 'fail' | null) {
    await blockBoth(s);
    expect((await detect(s.t)).rotated).toBe(1);
    const id = (await relay(s.t, s.relayId)).activeRotationId!;
    expect(await s.t.query(internal.edgeRotations.get, { id })).toMatchObject({
      tryOne: true,
      targetEdgeId: s.oldEdgeId,
      affectedCountries: ['IR'],
    });
    return drive(s.t, id, ir);
  }

  test('the new address works there: it goes out, then the other blocked one is replaced as usual', async () => {
    const s = await two();
    await blockBoth(s);
    expect((await detect(s.t)).rotated).toBe(1);
    const id = (await relay(s.t, s.relayId)).activeRotationId!;
    // One try at a time: the other blocked address starts nothing meanwhile,
    // and both stay in use until the new one has passed.
    expect((await detect(s.t)).rotated).toBe(0);
    expect(await relay(s.t, s.relayId)).toMatchObject({
      activeRotationId: id,
      publishedEdgeIds: [s.oldEdgeId, s.otherEdgeId],
    });
    const r = await drive(s.t, id, 'ok');
    expect(r).toMatchObject({ phase: 'done', outcome: 'published', tryOne: true });
    let origin = await relay(s.t, s.relayId);
    expect(origin.publishedEdgeIds).toEqual([r.toEdgeId, s.otherEdgeId]);
    expect(origin.autoReplaceHolds ?? []).toEqual([]);
    // After the cooldown, by the ordinary rule: no second try.
    vi.setSystemTime(Date.now() + 121 * 60_000);
    await healthy(s.t);
    await s.t.mutation(internal.edgeSimulations.end, { edgeId: s.otherEdgeId });
    await s.t.mutation(internal.edgeSimulations.start, {
      edgeId: s.otherEdgeId,
      country: 'IR',
      reporters: 12,
    });
    expect((await detect(s.t)).rotated).toBe(1);
    origin = await relay(s.t, s.relayId);
    const next = (await s.t.query(internal.edgeRotations.get, { id: origin.activeRotationId! }))!;
    expect(next.targetEdgeId).toBe(s.otherEdgeId);
    expect(next.tryOne).toBeUndefined();
  }, 60_000);

  test('blocked there too: nothing goes out, the operator is told, one more try a day later', async () => {
    const s = await two();
    const r = await tryOne(s, 'fail');
    const failedAt = r.finishedAt!;
    expect(r).toMatchObject({ phase: 'failed', outcome: 'replacement_blocked' });
    // The new address is on its way out; nobody was moved and nothing was burned.
    expect((await s.t.query(internal.edges.get, { id: r.createdEdgeId! }))!).toMatchObject({
      status: 'failed',
      publication: 'unpublished',
    });
    const origin = await relay(s.t, s.relayId);
    expect(origin.publishedEdgeIds).toEqual([s.oldEdgeId, s.otherEdgeId]);
    expect((await s.t.query(internal.edges.get, { id: s.oldEdgeId }))!.burnedAt).toBeUndefined();
    expect(origin.autoReplaceHolds).toEqual([
      expect.objectContaining({
        code: 'transport_blocked',
        listenerId: s.listenerId,
        countries: ['IR'],
        until: failedAt + TRANSPORT_BLOCKED_HOLD_MS,
      }),
    ]);
    const kinds = async () => (await s.t.query(internal.edgeOperator.attention, {})).items;
    expect((await kinds()).find((i) => i.kind === 'transport_blocked')).toMatchObject({
      severity: 'warning',
      listenerKey: 'u',
      facts: { countries: ['IR'] },
    });
    expect((await kinds()).some((i) => i.kind === 'auto_replace_held')).toBe(false);
    const audit = await s.t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audit.find((a) => a.action === 'edge.transport_blocked')?.payload).toMatchObject({
      countries: 'IR',
      code: 'blocked_before_use',
    });
    // Within the day: no other address is bought, whichever one looks blocked.
    await blockBoth(s);
    expect((await detect(s.t)).rotated).toBe(0);
    expect((await relay(s.t, s.relayId)).suspicion?.veto).toBe('protocol_level_block');
    await expect(
      s.t.mutation(internal.edgeRotations.start, {
        relayId: s.relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: s.otherEdgeId,
        affectedCountries: ['IR'],
      }),
    ).rejects.toThrow(/transport_blocked/);
    // A day later: one new address again, and still on the operator's list meanwhile.
    vi.setSystemTime(failedAt + TRANSPORT_BLOCKED_HOLD_MS + 1_000);
    await healthy(s.t);
    const again = await tryOne(s, 'ok');
    expect(again).toMatchObject({ phase: 'done', outcome: 'published' });
    // It works now: the hold is gone.
    expect((await relay(s.t, s.relayId)).autoReplaceHolds ?? []).toEqual([]);
    expect(s.w.lbs.size).toBe(2);
  }, 60_000);

  test('no answer from there: not counted as blocked, nothing goes out, the cooldown spaces the next try', async () => {
    const s = await two();
    const r = await tryOne(s, null);
    expect(r).toMatchObject({ phase: 'failed', outcome: 'qualification_inconclusive' });
    expect((await s.t.query(internal.edges.get, { id: r.createdEdgeId! }))!.status).toBe('failed');
    const origin = await relay(s.t, s.relayId);
    expect(origin.publishedEdgeIds).toEqual([s.oldEdgeId, s.otherEdgeId]);
    expect(origin.autoReplaceHolds).toBeUndefined();
    expect(origin.cooldownUntil).toBe(r.finishedAt! + 120 * 60_000);
  }, 60_000);

  test('addresses blocked again within a day of going out: the same day-long wait, never the operator', async () => {
    const s = await two();
    await s.t.run((ctx) =>
      ctx.db.patch(s.oldEdgeId, {
        publishedAt: Date.now(),
        replacementOf: { edgeId: s.oldEdgeId, at: Date.now(), trigger: 'detector' },
      }),
    );
    await blockBoth(s);
    expect((await detect(s.t)).rotated).toBe(0);
    expect((await relay(s.t, s.relayId)).autoReplaceHolds).toEqual([
      expect.objectContaining({
        code: 'transport_blocked',
        countries: ['IR'],
        until: expect.any(Number),
      }),
    ]);
    expect(s.w.lbs.size).toBe(0);
  });

  test('without the checks from each country nothing could be tested, so nothing is bought', async () => {
    const s = await two();
    await s.t.run((ctx) => upsertSettingRow(ctx, 'edge.country.enabled', 'false'));
    await blockBoth(s);
    expect((await detect(s.t)).rotated).toBe(0);
    expect((await relay(s.t, s.relayId)).suspicion?.veto).toBe('protocol_level_untested');
    // Nor by a start of its own: a load balancer (new, or a spare) is never the one tried.
    await untestedSpare(s.t, s.relayId, s.listenerId);
    await expect(
      s.t.mutation(internal.edgeRotations.start, {
        relayId: s.relayId,
        kind: 'replace',
        trigger: 'detector',
        targetEdgeId: s.oldEdgeId,
        affectedCountries: ['IR'],
        tryOne: true,
      }),
    ).rejects.toThrow(/protocol_level_untested/);
  });

  test('a longer re-block window never renews the wait past its day', async () => {
    const s = await two();
    await s.t.run(async (ctx) => {
      await upsertSettingRow(ctx, 'edge.replacement.reblockHours', '168');
      await ctx.db.patch(s.oldEdgeId, {
        publishedAt: Date.now(),
        replacementOf: { edgeId: s.oldEdgeId, at: Date.now(), trigger: 'detector' },
      });
    });
    await blockBoth(s);
    expect((await detect(s.t)).rotated).toBe(0);
    const until = (await relay(s.t, s.relayId)).autoReplaceHolds![0]!.until!;
    vi.setSystemTime(until + 1_000);
    await healthy(s.t);
    expect(await tryOne(s, 'ok')).toMatchObject({ phase: 'done', outcome: 'published' });
  }, 60_000);

  test('a spare already known blocked there is not the one tried', async () => {
    const s = await two();
    const spare = await untestedSpare(s.t, s.relayId, s.listenerId);
    const pick = (tryOne?: true) =>
      s.t.run(async (ctx) =>
        selectionContext(
          ctx,
          {
            kind: 'replace',
            trigger: 'detector',
            listenerId: s.listenerId,
            affectedCountries: ['IR'],
            ...(tryOne ? { tryOne } : {}),
          },
          (await ctx.db.get(s.relayId))!,
          await ctx.db.get(s.oldEdgeId),
          await resolveEdgeConfig(ctx.db),
        ),
      );
    expect((await pick(true)).standbyId).toBe(spare);
    await s.t.run((ctx) =>
      ctx.db.patch(spare, {
        countryState: {
          byCountry: [{ country: 'IR', state: 'blocked', from: 'edge' }],
          updatedAt: Date.now(),
        },
      }),
    );
    expect((await pick(true)).standbyId).toBeNull();
    expect((await pick()).standbyId).toBe(spare);
  });

  test('rollback: the runs and the holds lose what an older build does not know', async () => {
    const s = await two();
    const r = await tryOne(s, 'fail');
    expect(await s.t.mutation(internal.edgeRotations.clearTriesForRollback, {})).toEqual({
      cleared: 2,
      done: true,
    });
    expect((await s.t.query(internal.edgeRotations.get, { id: r._id }))!.tryOne).toBeUndefined();
    expect((await relay(s.t, s.relayId)).autoReplaceHolds).toBeUndefined();
  }, 60_000);
});
