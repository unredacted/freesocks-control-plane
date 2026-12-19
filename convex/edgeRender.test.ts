/// <reference types="vite/client" />
/**
 * Origin rendering through the FCP-fronted subscription route under the
 * EDGE-REQUIRED delivery policy: a subscription whose resolved place an origin
 * covers is served a rendered body that passed every check, or a 503 with the
 * reason in `x-fcp-delivery`; the origin body only ever leaves for a place no
 * origin covers. The cache token follows the binding's policy version and the
 * origin's publication epoch, and every render is snapshotted on the row.
 */
import { setCacheBlob, withBodies } from './lib/subscriptionBodies.testing';
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { upsertSettingRow } from './appSettings';
import { defaultClientRule } from './lib/edgeConfig';
import { qualificationBinding } from './lib/edges/frontCheck/binding';
import { publishedEdgesOf } from './edgeRender';
import { resolveEdgeAttribution } from './edgeAttribution';
import {
  FIXTURE_NODE,
  FIXTURE_ORIGIN,
  realityListener,
  seedEdgeFixture,
  wsListener,
  type ListenerSpecFixture,
} from './lib/edges/testing/fixtures';
import { bumpEpoch } from './lib/edges/testing/reads';
import { signValue } from './lib/cookies';
import { DEFAULT_CENSORED_COUNTRIES } from './lib/censoredCountries';
import { AUTO_GROUP_NAME } from '../src/shared/entryNames';
import { __setSubscriptionClockForTests } from './lib/subscriptionEtag';
import { askMlkemKeyShareInLinks } from './lib/realityKeyShares';

const modules = import.meta.glob('./**/*.*s');

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

const NODE = FIXTURE_NODE;
const ORIGIN = FIXTURE_ORIGIN;
const EDGE_A = '198.51.100.1';
const EDGE_A6 = '2001:db8::1';
const EDGE_B = '198.51.100.2';
const UUID = '11111111-2222-4333-8444-555555555555';
const REALITY_QS =
  'encryption=none&flow=xtls-rprx-vision&security=reality&sni=target.example&fp=chrome&pbk=PUBKEY&sid=abcd&type=tcp';
const NAMES = ['a.example', 'b.example', 'c.example'];
/** The REALITY listener's template Host remark (`<node>-origin-<listenerKey>`). */
const TEMPLATE = `${NODE}-relay-a`;
/** What the backend serves for the origin node: the template Host, pointing at the pool-index-0 edge. */
const panelBody = `vless://${UUID}@${EDGE_A}:443?${REALITY_QS}#${TEMPLATE}`;

let fetchCalls = 0;
function stubPanel(body = panelBody) {
  fetchCalls = 0;
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => {
      fetchCalls += 1;
      return new Response(body, { status: 200, headers: { 'content-type': 'text/plain' } });
    }),
  );
}

/**
 * An L7 front is only rendered while an authenticated end-to-end session has
 * PROVEN the configuration that would be published, so a hostname edge in a
 * test needs the same frozen intent + proof a provisioned one carries.
 */
async function proveFront(
  t: ReturnType<typeof convexTest>,
  edgeId: Id<'edges'>,
  hostname: string,
  ok = true,
) {
  await t.run(async (ctx) => {
    const edge = (await ctx.db.get(edgeId))!;
    const listener = (await ctx.db.get(edge.listenerId))!;
    const intent = {
      hostname,
      zoneId: 'z'.repeat(32),
      zoneName: 'example',
      originTransport: listener.originTransport ?? {
        scheme: 'https' as const,
        certPublic: true,
        certNames: [],
        acceptsHostHeader: 'any' as const,
      },
      originPort: listener.originPort,
      zoneSslMode: 'full',
      templateHash: 'h1',
      templateParams: {},
    };
    const now = Date.now();
    await ctx.db.patch(edgeId, {
      provisionIntent: JSON.stringify(intent),
      frontQualification: {
        ok,
        ...(ok ? {} : { code: 'front_error' }),
        checkedAt: now,
        expiresAt: now + 3_600_000,
        binding: qualificationBinding({ listener, intent, params: listener.transportParams ?? {} }),
      },
    });
  });
}

async function seed(
  opts: {
    renderEnabled?: boolean;
    pinned?: boolean;
    listeners?: ListenerSpecFixture[];
    publish?: boolean;
  } = {},
) {
  const t = convexTest(schema, modules);
  const fx = await seedEdgeFixture(t, {
    listeners: opts.listeners ?? [realityListener({ tlsNames: NAMES })],
  });
  const subId = await t.run(async (ctx) => {
    const tierId = await ctx.db.insert('tiers', {
      slug: 'free',
      name: 'Free',
      backend: 'remnawave',
      monthlyTrafficGb: 50,
      deviceLimit: 1,
      hwidLimit: 1,
      hwidEnabled: false,
      trafficStrategy: 'MONTH',
      isDefaultFree: true,
      isActive: true,
      priority: 0,
      expirationDaysAfterMembershipLapse: 0,
      updatedAt: Date.now(),
    });
    const userId = await ctx.db.insert('users', {
      tierId,
      status: 'active',
      supportId: 'SUP-1',
      updatedAt: Date.now(),
    });
    const subId = await ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendUserId: 'uuid-1',
      backendShortId: 'short-1',
      backendServerId: fx.serverId,
      subscriptionUrl: 'https://panel.example/sub/short-1',
      subscriptionMirrors: [],
      subToken: 'tok_abc',
      state: 'active',
      ...(opts.pinned === false ? {} : { pinnedNode: NODE }),
      updatedAt: Date.now(),
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
    if (opts.renderEnabled !== false) await upsertSettingRow(ctx, 'edge.render.enabled', 'true');
    return subId;
  });
  const a = await t.mutation(internal.relays.adoptEdge, {
    relayId: fx.relayId,
    listenerId: fx.listenerId,
    ipv4: EDGE_A,
    ipv6: EDGE_A6,
    publish: opts.publish ?? true,
    // An import of a live front: the operator's own statement (named_connection).
    verified: true,
  });
  return {
    t,
    serverId: fx.serverId,
    subId,
    relayId: fx.relayId,
    listenerId: fx.listenerId,
    edgeA: a.edgeId as Id<'edges'>,
  };
}

const get = (t: ReturnType<typeof convexTest>, ua = 'v2rayNG/1.9.0') =>
  t.fetch('/api/v1/sub/tok_abc', { headers: { 'user-agent': ua } });

const proxyLines = (body: string) =>
  body.split('\n').filter((l) => /^(vless|ss|trojan):\/\//.test(l));
const labelOf = (line: string) => decodeURIComponent(line.split('#')[1] ?? '');
// What members read (src/shared/entryNames.ts) for these adopted edges, which
// have no location (so no member-facing place): lettered in body order.
const PRIMARY = 'via relay A';
const BACKUP = 'via relay B';

type CacheEntry = { relay: string | null; renderedEpoch: number | null; at: number };
const cacheOf = (sub: Doc<'subscriptions'>) => JSON.parse(sub.subCache!) as CacheEntry[];

async function expireCache(t: ReturnType<typeof convexTest>, subId: Id<'subscriptions'>) {
  await t.run(async (ctx) => {
    const s = (await withBodies(ctx.db, await ctx.db.get(subId)))!;
    const entries = cacheOf(s);
    await setCacheBlob(
      ctx.db,
      subId,
      JSON.stringify(entries.map((e) => ({ ...e, at: e.at - 120_000 }))),
    );
  });
}

describe('edgeRender: fronted route (edge-required delivery)', () => {
  test('replaces the template with labelled primary (+ IPv6) entries, stores the string cache token and the render snapshot', async () => {
    stubPanel();
    const { t, subId, relayId, edgeA } = await seed();
    const res = await get(t);
    expect(res.status).toBe(200);
    const body = await res.text();
    const lines = proxyLines(body);
    expect(body).not.toContain(`#${TEMPLATE}`);
    expect(body).not.toContain(ORIGIN);
    const primary = lines.filter((l) => labelOf(l).startsWith(PRIMARY));
    expect(primary).toHaveLength(2); // v4 + v6 of the single published edge, no backup
    expect(primary[0]).toContain(`@${EDGE_A}:443?`);
    expect(primary[1]).toContain(`@[${EDGE_A6}]:443?`);
    // One SNI per emitted connection, from the listener's active names; REALITY params kept.
    for (const l of primary) {
      const qs = new URLSearchParams(l.slice(l.indexOf('?') + 1, l.indexOf('#')));
      expect(NAMES).toContain(qs.get('sni'));
      expect(qs.get('security')).toBe('reality');
      expect(qs.get('pbk')).toBe('PUBKEY');
    }
    expect(lines.some((l) => labelOf(l).startsWith(BACKUP))).toBe(false);
    // The sub got a render key; the cache entry carries the `<policyVersion>:<epoch>` token.
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    const relay = (await t.run((ctx) => ctx.db.get(relayId)))!;
    expect(sub.renderKey).toMatch(/^[0-9a-f]{64}$/);
    const cache = cacheOf(sub);
    expect(cache[0].relay).toBe(`1:${relay.publicationEpoch}`);
    expect(cache[0].renderedEpoch).toBe(relay.publicationEpoch);
    // markDelivered persisted the eligibility snapshot of this render.
    expect(sub.lastRenderedEpoch).toBe(relay.publicationEpoch);
    expect(sub.lastRender).toMatchObject({
      epoch: relay.publicationEpoch,
      family: 'v2rayng',
      listenerKeys: ['a'],
      primaryEdgeId: edgeA,
    });
    expect(sub.lastRender!.backupEdgeId).toBeUndefined();
    expect(sub.lastRender!.at).toBeGreaterThan(0);
  });

  test('stable per subscriber: repeated fetches (cache hit and re-fetch) emit the same SNI', async () => {
    stubPanel();
    const { t, subId } = await seed();
    const first = await (await get(t)).text();
    expect(fetchCalls).toBe(1);
    const second = await (await get(t)).text();
    expect(fetchCalls).toBe(1); // cache hit: same UA, same token
    expect(second).toBe(first);
    // Expire the cache → re-fetch + re-render → byte-identical again (same renderKey + epoch).
    await expireCache(t, subId);
    const third = await (await get(t)).text();
    expect(fetchCalls).toBe(2);
    expect(third).toBe(first);
  });

  test('a pool change invalidates the cache within one request, adds the backup entry and updates the snapshot', async () => {
    stubPanel();
    const { t, subId, relayId, listenerId } = await seed();
    const first = await (await get(t)).text();
    expect(first).not.toContain(encodeURIComponent(BACKUP));
    expect(fetchCalls).toBe(1);
    // Publish a second edge (epoch bump) → the fresh cache entry is no longer valid.
    const b = await t.mutation(internal.relays.adoptEdge, {
      relayId,
      listenerId,
      ipv4: EDGE_B,
      publish: true,
      verified: true,
    });
    const body = await (await get(t)).text();
    expect(fetchCalls).toBe(2);
    const lines = proxyLines(body);
    const labels = lines.map(labelOf);
    expect(labels.filter((l) => l.startsWith(PRIMARY)).length).toBeGreaterThan(0);
    expect(labels.filter((l) => l.startsWith(BACKUP)).length).toBeGreaterThan(0);
    // Primary and backup are different edges.
    const addrOf = (l: string) => l.slice(l.indexOf('@') + 1, l.indexOf(':443'));
    const primaryAddr = addrOf(
      lines.find((l) => labelOf(l).startsWith(PRIMARY) && !l.includes('['))!,
    );
    const backupAddr = addrOf(lines.find((l) => labelOf(l).startsWith(BACKUP))!);
    expect(primaryAddr).not.toBe(backupAddr);
    expect([EDGE_A, EDGE_B]).toContain(primaryAddr);
    expect([EDGE_A, EDGE_B]).toContain(backupAddr);
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(new Set([sub.lastRender!.primaryEdgeId, sub.lastRender!.backupEdgeId])).toEqual(
      new Set([b.edgeId, (await t.run((ctx) => ctx.db.get(relayId)))!.publishedEdgeIds[0]]),
    );
  });

  test('render switch off: 503 render_disabled (never the origin body); turning it on re-renders within one request', async () => {
    stubPanel();
    const { t, serverId } = await seed({ renderEnabled: false });
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('render_disabled');
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    expect(await res.text()).not.toContain('vless://');
    // The token says "edge-required, nothing publishable" while the switch is off.
    expect(
      await t.query(internal.edgeRender.epochFor, { backendServerId: serverId, nodeName: NODE }),
    ).toBe('1:-1');
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.render.enabled', 'true'));
    const after = await get(t);
    expect(after.status).toBe(200);
    expect(await after.text()).toContain(encodeURIComponent(PRIMARY));
    expect(fetchCalls).toBe(2);
  });

  test('a disabled origin: 503 relay_disabled', async () => {
    stubPanel();
    const { t, relayId, serverId } = await seed();
    await t.mutation(internal.relays.update, { id: relayId, enabled: false });
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('relay_disabled');
    expect(
      await t.query(internal.edgeRender.epochFor, { backendServerId: serverId, nodeName: NODE }),
    ).toBe('1:-1');
  });

  test('a binding whose origin row is gone (keep-dark): 503 relay_missing', async () => {
    stubPanel();
    const { t, relayId, subId } = await seed();
    await t.run((ctx) => ctx.db.delete(relayId));
    expect(
      await t.query(internal.edgeRender.decideForSubscription, {
        subscriptionId: subId,
        family: 'other',
      }),
    ).toEqual({ kind: 'unavailable', reason: 'relay_missing', relaySlug: NODE });
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('relay_missing');
  });

  test('a body without the listener template: 503 no_match, nothing cached, no snapshot', async () => {
    // A direct Host that is not this listener's template (and not at the origin).
    stubPanel(`vless://${UUID}@198.51.100.50:443?${REALITY_QS}#${NODE}-reality`);
    const { t, subId } = await seed();
    const res = await get(t);
    expect(res.status).toBe(503);
    // No listener resolves in the body, so every edge is ineligible and the
    // pipeline judges the pool empty before any codec runs.
    expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(sub.subCache).toBeUndefined();
    expect(sub.lastRender).toBeUndefined();
    expect(sub.lastRenderedEpoch).toBeUndefined();
  });

  test('a body that still hands out the origin address is refused: 503 leak_detected', async () => {
    stubPanel(
      [panelBody, `vless://${UUID}@${ORIGIN}:443?${REALITY_QS}#${NODE}-reality`].join('\n'),
    );
    const { t } = await seed();
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('leak_detected');
  });

  test('a disabled client family is unavailable too (never the origin body) while others render', async () => {
    stubPanel();
    const { t } = await seed();
    await t.run((ctx) =>
      upsertSettingRow(ctx, 'edge.render.clients.v2rayng', JSON.stringify({ enabled: false })),
    );
    const v2 = await get(t, 'v2rayNG/1.9.0');
    expect(v2.status).toBe(503);
    expect(v2.headers.get('x-fcp-delivery')).toBe('family_disabled');
    const other = await get(t, 'curl/8.0');
    expect(other.status).toBe(200);
    expect(await other.text()).toContain(encodeURIComponent(PRIMARY));
  });

  test('the raw body is served ONLY for a place no origin covers (token null, decision raw)', async () => {
    const raw = `vless://${UUID}@198.51.100.60:443?${REALITY_QS}#node-nine-relay-a`;
    stubPanel(raw);
    const { t, subId, serverId } = await seed({ pinned: false });
    const res = await get(t);
    expect(res.status).toBe(200);
    // The backend's body, under the member-facing entry name (docs/servers.md
    // "A direct node's addresses"), asking for the REALITY key share Mihomo's
    // link import reads (lib/realityKeyShares.ts): nothing else changes.
    expect(await res.text()).toBe(
      askMlkemKeyShareInLinks(
        `${raw.slice(0, raw.indexOf('#'))}#${encodeURIComponent('FreeSocks · Direct')}`,
      ).content,
    );
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(sub.pinnedNode).toBe('node-nine');
    expect(cacheOf(sub)[0].relay).toBeNull();
    expect(sub.lastRender).toBeUndefined();
    expect(
      await t.query(internal.edgeRender.epochFor, {
        backendServerId: serverId,
        nodeName: 'node-nine',
      }),
    ).toBeNull();
    expect(
      await t.query(internal.edgeRender.decideForSubscription, {
        subscriptionId: subId,
        family: 'other',
      }),
    ).toEqual({ kind: 'raw' });
    expect(
      await t.query(internal.edgeRender.deliveryPolicy, {
        backendServerId: serverId,
        nodeName: 'node-nine',
      }),
    ).toMatchObject({ required: false, bindingVersion: null, relayId: null, relaySlug: null });
  });

  test("the backend's placeholder (no node entry, no pin) is answered but never cached: the node going live is seen at once", async () => {
    // What the backend serves a key whose node serves nothing yet: no Host
    // remark names a node, so the pin resolves nothing.
    const placeholder = `vless://${UUID}@0.0.0.0:1?${REALITY_QS}#No%20hosts`;
    stubPanel(placeholder);
    const { t, subId } = await seed({ pinned: false });
    const first = await get(t);
    expect(first.status).toBe(200);
    expect(await first.text()).toBe(askMlkemKeyShareInLinks(placeholder).content);
    expect(first.headers.get('cache-control')).toBe('private, no-store');
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(sub.pinnedNode).toBeUndefined();
    expect(sub.subCache).toBeUndefined();
    // The node goes live: its body is what the very next request gets (no 30 s placeholder).
    stubPanel();
    const next = await get(t);
    expect(next.status).toBe(200);
    expect(await next.text()).toContain(encodeURIComponent(PRIMARY));
    expect(fetchCalls).toBe(1);
  });

  test('every edge-required refusal is counted per reason, with its node and app family, never the member', async () => {
    vi.useFakeTimers();
    stubPanel();
    const { t } = await seed({ renderEnabled: false });
    expect((await get(t)).status).toBe(503);
    expect((await get(t, 'curl/8.0')).status).toBe(503);
    // The answer never waited on the shared counter rows: the count is a scheduled write.
    const before = await t.run((ctx) => ctx.db.query('appState').collect());
    expect(before.filter((r) => r.key.startsWith('edge:refusals:'))).toEqual([]);
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    const a = await t.query(internal.edgeOperator.attention, {});
    const item = a.items.find((i) => i.kind === 'delivery_refusals')!;
    expect(item).toMatchObject({
      severity: 'warning',
      code: 'render_disabled',
      relaySlug: null,
      facts: { total: 2, byReason: { render_disabled: 2 }, windowMinutes: 60 },
    });
    // Where: the node the body resolved to and the app family that asked.
    expect(item.facts.topSources).toEqual([
      { reason: 'render_disabled', node: NODE, family: 'other', count: 1 },
      { reason: 'render_disabled', node: NODE, family: 'v2rayng', count: 1 },
    ]);
    // The rows hold reason codes, node names, app families and counts: never a
    // token, a member or an address.
    const rows = await t.run((ctx) => ctx.db.query('appState').collect());
    const shards = rows.filter((r) => r.key.startsWith('edge:refusals:'));
    expect(shards.length).toBeGreaterThan(0);
    for (const r of shards) expect(r.value).not.toMatch(/tok_|short-1|uuid-|198\.51|203\.0/);
  });

  test('the cache token follows the delivery binding policy version', async () => {
    stubPanel();
    const { t, subId, serverId, relayId } = await seed();
    await get(t);
    const epoch = (await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch;
    expect(
      await t.query(internal.edgeRender.epochFor, { backendServerId: serverId, nodeName: NODE }),
    ).toBe(`1:${epoch}`);
    expect(
      await t.query(internal.edgeRender.deliveryPolicy, {
        backendServerId: serverId,
        nodeName: NODE,
      }),
    ).toMatchObject({ required: true, bindingVersion: 1, relayId, relaySlug: NODE });
    // The binding is re-claimed (policy version bump): the token changes and a
    // fresh cache entry is no longer valid even inside its TTL.
    await t.run(async (ctx) => {
      const b = (await ctx.db
        .query('edgeDeliveryBindings')
        .withIndex('by_server_node', (q) => q.eq('backendServerId', serverId).eq('nodeName', NODE))
        .unique())!;
      await ctx.db.patch(b._id, { policyVersion: b.policyVersion + 1 });
    });
    expect(
      await t.query(internal.edgeRender.epochFor, { backendServerId: serverId, nodeName: NODE }),
    ).toBe(`2:${epoch}`);
    expect(fetchCalls).toBe(1);
    await get(t);
    expect(fetchCalls).toBe(2);
    expect(
      cacheOf((await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!)[0].relay,
    ).toBe(`2:${epoch}`);
  });

  test('the listener sni pick version reaches the renderer, and is absent by default', async () => {
    stubPanel();
    const { t, relayId, listenerId } = await seed();
    const pool = async () =>
      (
        await t.run(async (ctx) =>
          publishedEdgesOf(ctx, (await ctx.db.get(relayId))!, { kind: 'member' }),
        )
      ).published;
    expect((await pool())[0].sniPick).toBeUndefined();
    await t.mutation(internal.relayListeners.setSniPick, { id: listenerId, version: 'hrw1' });
    expect((await pool())[0].sniPick).toBe('hrw1');
  });

  test('decideForSubscription: an app capped by its version gets the lower of its cap and its family rule', async () => {
    stubPanel();
    const { t, subId } = await seed();
    // The Hiddify family is encrypted-only here.
    await t.run((ctx) =>
      upsertSettingRow(
        ctx,
        'edge.render.clients.hiddify',
        JSON.stringify({ ...defaultClientRule('hiddify'), encryption: 'only' }),
      ),
    );
    const ruleOf = async (encryptionCap?: 'prefer' | 'plain') => {
      const d = await t.query(internal.edgeRender.decideForSubscription, {
        subscriptionId: subId,
        family: 'hiddify',
        ...(encryptionCap === undefined ? {} : { encryptionCap }),
      });
      expect(d.kind).toBe('render');
      return d.kind === 'render' ? d.context.rule : null;
    };
    expect((await ruleOf())?.encryption).toBe('only');
    expect((await ruleOf('plain'))?.encryption).toBe('plain');
    expect((await ruleOf('prefer'))?.encryption).toBe('prefer');
    // Everything else of the family's rule stands.
    const { encryption: _a, ...rest } = (await ruleOf())!;
    const { encryption: _b, ...restOld } = (await ruleOf('plain'))!;
    void _a;
    void _b;
    expect(restOld).toEqual(rest);
  });

  test('publishedEdgesOf returns the pool with listener matchers; decideForSubscription hands the route a render context', async () => {
    stubPanel();
    const { t, subId, relayId, listenerId, edgeA } = await seed();
    const view = await t.run(async (ctx) =>
      publishedEdgesOf(ctx, (await ctx.db.get(relayId))!, { kind: 'member' }),
    );
    expect(view.matchers).toEqual([
      {
        listenerKey: 'a',
        rule: { kind: 'remark', remark: TEMPLATE },
        legacyRemarks: [],
        proto: { protocol: 'vless', streamTransport: 'raw', security: 'reality' },
        originAddress: ORIGIN,
        originPort: 443,
      },
    ]);
    expect(view.published).toHaveLength(1);
    expect(view.published[0]).toMatchObject({
      edgeId: edgeA,
      poolIndex: 0,
      provider: 'adopted',
      listenerId,
      listenerKey: 'a',
      matchRule: { kind: 'remark', remark: TEMPLATE },
      proto: { protocol: 'vless', streamTransport: 'raw', security: 'reality' },
      layer: 'l4',
      addresses: { v4: EDGE_A, v6: EDGE_A6 },
    });
    expect(view.published[0].serverNames.map((s) => s.sni)).toEqual(NAMES);
    expect(view.published[0].eligible).toBeUndefined();
    // Before the first fetch there is no render key: the route mints one, so
    // the decision is still `render` (a never-rendered key must not 503 forever).
    const fresh = await t.query(internal.edgeRender.decideForSubscription, {
      subscriptionId: subId,
      family: 'singbox',
    });
    expect(fresh.kind).toBe('render');
    if (fresh.kind === 'render') expect(fresh.context.renderKey).toBeNull();
    await get(t);
    const decision = await t.query(internal.edgeRender.decideForSubscription, {
      subscriptionId: subId,
      family: 'singbox',
    });
    expect(decision.kind).toBe('render');
    if (decision.kind !== 'render') throw new Error('unreachable');
    expect(decision.context.published.map((p) => p.edgeId)).toEqual([edgeA]);
    expect(decision.context.matchers.map((m) => m.listenerKey)).toEqual(['a']);
    expect(decision.context.rule.autoGroup).toBe(true);
    expect(decision.context.originAddress).toBe(ORIGIN);
    expect(decision.context.deliveryStyle).toBe('subscription');
    expect(decision.context.renderKey).toMatch(/^[0-9a-f]{64}$/);
    // A disabled listener keeps its pool index but is ineligible (default view drops it).
    await t.run((ctx) => ctx.db.patch(listenerId, { enabled: false }));
    const relay = (await t.run((ctx) => ctx.db.get(relayId)))!;
    expect(
      (await t.run((ctx) => publishedEdgesOf(ctx, relay, { kind: 'member' }))).published,
    ).toEqual([]);
    const all = await t.run((ctx) =>
      publishedEdgesOf(ctx, relay, { kind: 'member' }, { includeIneligible: true }),
    );
    expect(all.published[0]).toMatchObject({ edgeId: edgeA, poolIndex: 0, eligible: false });
    expect(all.matchers).toEqual([]);
  });

  test("an expired key pinned to a bound node gets the backend's placeholder as it is; an EMPTY body is still refused", async () => {
    const placeholder = [
      `vless://${UUID}@0.0.0.0:1?${REALITY_QS}#${encodeURIComponent('⌛ Subscription expired')}`,
      `vless://${UUID}@0.0.0.0:1?${REALITY_QS}#Contact%20support`,
    ].join('\n');
    stubPanel(placeholder);
    const expired = await seed();
    const res = await get(expired.t);
    expect(res.status).toBe(200);
    const text = await res.text();
    const lines = proxyLines(text.includes('://') ? text : atob(text));
    expect(lines.map((l) => new URL(l).hostname)).toEqual(['0.0.0.0', '0.0.0.0']);
    expect(labelOf(lines[0])).toBe('⌛ Subscription expired');
    // Nothing was rendered for it (no snapshot, no rendered epoch), and it is
    // never cached: the account may be usable again on the next fetch.
    const sub = (await expired.t.run(async (ctx) =>
      withBodies(ctx.db, await ctx.db.get(expired.subId)),
    ))!;
    expect(sub.lastRender).toBeUndefined();
    expect(sub.lastRenderedEpoch).toBeUndefined();
    expect(sub.subCache).toBeUndefined();
    expect(res.headers.get('cache-control')).toContain('no-store');
    // An empty body is not a placeholder: an empty 200 would wipe the client.
    stubPanel('');
    const emptied = await seed();
    const refused = await get(emptied.t);
    expect(refused.status).toBe(503);
  });

  test('a placeholder on a bound node with no edge left to serve it is refused empty_pool', async () => {
    stubPanel(`vless://${UUID}@0.0.0.0:1?${REALITY_QS}#Expired`);
    const { t, relayId, edgeA } = await seed();
    await t.mutation(internal.relays.unpublishEdge, { relayId, edgeId: edgeA, keepActive: true });
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
  });

  test('a placeholder that names the node anywhere is refused, never handed out', async () => {
    // A link list with another line (no codec reads it) is not a placeholder at all.
    stubPanel(
      [
        `vless://${UUID}@0.0.0.0:1?${REALITY_QS}#${encodeURIComponent('⌛ Subscription expired')}`,
        `socks://${ORIGIN}:1080`,
      ].join('\n'),
    );
    const extraLine = await seed();
    const r1 = await get(extraLine.t);
    expect(r1.status).toBe(503);
    expect(await r1.text()).not.toContain(ORIGIN);
    // A config placeholder whose other fields name the node: the leak check refuses it.
    stubPanel(
      JSON.stringify({
        dns: { servers: [{ address: `https://${ORIGIN}/dns-query` }] },
        outbounds: [{ type: 'vless', tag: 'expired', server: '0.0.0.0', server_port: 1 }],
      }),
    );
    const inField = await seed();
    const r2 = await get(inField.t, 'SFA/1.10.0 (sing-box 1.10.0)');
    expect(r2.status).toBe(503);
    expect(r2.headers.get('x-fcp-delivery')).toBe('leak_detected');
    expect(await r2.text()).not.toContain(ORIGIN);
  });

  test('an emptied pool is 503 empty_pool, never a body with the template dropped', async () => {
    stubPanel();
    const { t, relayId, edgeA, serverId } = await seed();
    const before = await (await get(t)).text();
    expect(before).toContain(encodeURIComponent(PRIMARY));
    const epochBefore = (await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch;
    await t.mutation(internal.relays.unpublishEdge, { relayId, edgeId: edgeA, keepActive: true });
    // The epoch bump invalidated the cache within one request.
    expect(
      await t.query(internal.edgeRender.epochFor, { backendServerId: serverId, nodeName: NODE }),
    ).toBe(`1:${epochBefore + 1}`);
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
    expect(fetchCalls).toBe(2);
  });

  test('an L7 (hostname) edge renders as ONE hostname entry; a failed requalification takes it out at once', async () => {
    const WS_TEMPLATE = `${NODE}-relay-w`;
    const wsBody = `vless://${UUID}@${EDGE_A}:443?encryption=none&security=tls&sni=ws.example&fp=chrome&type=ws&path=%2Fws&host=ws.example#${WS_TEMPLATE}`;
    stubPanel(wsBody);
    const { t, subId, edgeA, relayId } = await seed({ listeners: [wsListener()] });
    const HOSTNAME = 'front-a.example';
    // What the CDN provider's adapter leaves on the row: a hostname, no literal.
    await t.run((ctx) => ctx.db.patch(edgeA, { layer: 'l7', addresses: { hostname: HOSTNAME } }));
    await proveFront(t, edgeA, HOSTNAME);
    const view = await t.run(async (ctx) =>
      publishedEdgesOf(
        ctx,
        (await ctx.db.get(relayId))!,
        { kind: 'member' },
        { includeIneligible: true },
      ),
    );
    expect(view.published).toHaveLength(1);
    expect(view.published[0]).toMatchObject({ layer: 'l7', addresses: { hostname: HOSTNAME } });
    expect(view.published[0].eligible).toBeUndefined(); // a hostname IS a publish address
    const lines = proxyLines(await (await get(t)).text());
    const primary = lines.filter((l) => labelOf(l) === '🌐 via CDN 1');
    // One entry only: an L7 front has no address families of its own.
    expect(primary).toHaveLength(1);
    expect(primary[0]).toContain(`@${HOSTNAME}:443?`);
    const qs = new URLSearchParams(
      primary[0].slice(primary[0].indexOf('?') + 1, primary[0].indexOf('#')),
    );
    // The hostname is the SNI and the HTTP Host, whatever the listener's origin-facing names say.
    expect(qs.get('sni')).toBe(HOSTNAME);
    expect(qs.get('host')).toBe(HOSTNAME);
    expect(qs.get('path')).toBe('/ws');
    expect(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.lastRender,
    ).toMatchObject({
      listenerKeys: ['w'],
      primaryEdgeId: edgeA,
    });

    // A requalification that comes back FAILED takes the front out of
    // assignment at once: DNS keeps answering long after a front stops carrying
    // the transport, so the stored proof is the only thing that may keep it
    // live. Recording the failure also bumps the epoch, so cached bodies stop
    // handing the hostname out; with no other edge the pool is empty → 503.
    const epochBefore = (await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch;
    const binding = await t.run(async (ctx) => {
      const edge = (await ctx.db.get(edgeA))!;
      const listener = (await ctx.db.get(edge.listenerId))!;
      return qualificationBinding({
        listener,
        intent: JSON.parse(edge.provisionIntent!),
        params: listener.transportParams ?? {},
      });
    });
    const rec = await t.mutation(internal.frontQualify.record, {
      edgeId: edgeA,
      binding,
      result: { ok: false, code: 'front_error', steps: [], checkedAt: Date.now() },
    });
    expect(rec).toEqual({ ok: false, code: 'front_error' });
    const failed = await t.run(async (ctx) =>
      publishedEdgesOf(
        ctx,
        (await ctx.db.get(relayId))!,
        { kind: 'member' },
        { includeIneligible: true },
      ),
    );
    expect(failed.published[0].eligible).toBe(false);
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch).toBe(epochBefore + 1);
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
    // A failed proof expires SOON (a few poll intervals), so the reconcile cron
    // re-runs the check instead of waiting out a whole qualification TTL.
    const after = await t.run((ctx) => ctx.db.get(edgeA));
    const q = after!.frontQualification!;
    expect(q.expiresAt - q.checkedAt).toBeLessThan(60 * 60_000);
  });

  test('a published L4 edge whose verification is no longer current is not rendered (re-addressed: dropped from the body; revision bump: empty pool) and attention says retest_needed', async () => {
    stubPanel();
    const { t, relayId, listenerId, edgeA } = await seed();
    const b = await t.mutation(internal.relays.adoptEdge, {
      relayId,
      listenerId,
      ipv4: EDGE_B,
      publish: true,
      verified: true,
    });
    const edgeB = b.edgeId as Id<'edges'>;
    // A provider re-addressing of B after its tick (what `recordDescribe` does
    // for an active edge): the record no longer describes the live endpoint.
    await t.run((ctx) => ctx.db.patch(edgeB, { addresses: { v4: '198.51.100.9' } }));
    const view = await t.run(async (ctx) =>
      publishedEdgesOf(
        ctx,
        (await ctx.db.get(relayId))!,
        { kind: 'member' },
        { includeIneligible: true },
      ),
    );
    expect(view.published.map((p) => [p.edgeId, p.eligible ?? true])).toEqual([
      [edgeA, true],
      [edgeB, false],
    ]);
    const body = await (await get(t)).text();
    expect(body).toContain(`@${EDGE_A}:443?`);
    expect(body).not.toContain('198.51.100.9');
    expect(body).not.toContain(encodeURIComponent(BACKUP));
    // Still published: nothing unpublishes automatically; the operator retests.
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.publishedEdgeIds).toEqual([edgeA, edgeB]);
    const { items } = await t.query(internal.edgeOperator.attention, {});
    expect(items.find((i) => i.kind === 'retest_needed')).toMatchObject({
      edgeId: edgeB,
      listenerKey: 'a',
      action: 'verify_endpoint',
    });
    // A listener revision bump stales EVERY endpoint of the listener: with no
    // current confirmation left, the pool is empty for rendering (503), the
    // edges stay published.
    await t.mutation(internal.relayListeners.setEnabled, { id: listenerId, enabled: false });
    await t.mutation(internal.relayListeners.setEnabled, { id: listenerId, enabled: true });
    const res = await get(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.publishedEdgeIds).toEqual([edgeA, edgeB]);
    expect(
      (await t.query(internal.edgeOperator.attention, {})).items.filter(
        (i) => i.kind === 'retest_needed',
      ),
    ).toHaveLength(2);
  });

  test('backend outage: the stale fallback is served only while its edge token is still current', async () => {
    stubPanel();
    const { t, relayId, edgeA, subId } = await seed();
    const first = await (await get(t)).text();
    expect(first).toContain(encodeURIComponent(PRIMARY));
    // Backend down, pool unchanged → the last-known body for this UA is fine.
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('connect ECONNREFUSED');
      }),
    );
    await expireCache(t, subId);
    const stale = await get(t);
    expect(stale.status).toBe(200);
    expect(await stale.text()).toBe(first);
    // Unpublish (epoch bump) while the backend is still down: the cached body
    // carries the removed edge and must NOT be served as a fallback.
    await t.mutation(internal.relays.unpublishEdge, { relayId, edgeId: edgeA, keepActive: true });
    const refused = await get(t);
    expect(refused.status).toBe(502);
  });

  test('an old report still maps to its edge: a snapshot from before the names (no autoGroup) replays to the new names, each role to its own address', async () => {
    stubPanel();
    const { t, subId, relayId, listenerId } = await seed();
    await t.mutation(internal.relays.adoptEdge, {
      relayId,
      listenerId,
      ipv4: EDGE_B,
      publish: true,
      verified: true,
    });
    const lines = proxyLines(await (await get(t)).text());
    // A snapshot written by an older build: no `autoGroup`, the family alone.
    await t.run(async (ctx) => {
      const s = (await ctx.db.get(subId))!;
      const { autoGroup: _was, ...older } = s.lastRender!;
      await ctx.db.patch(subId, { lastRender: older });
    });
    const view = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
    expect(view.known).toBe(true);
    // The same names the body carries, in its order, each with its address's name.
    expect(view.connections.map((c) => c.label)).toEqual(lines.map(labelOf));
    const baseOf = (role: 'primary' | 'backup') =>
      new Set(view.connections.filter((c) => c.role === role).map((c) => c.base));
    expect(baseOf('primary')).toEqual(new Set([PRIMARY]));
    expect(baseOf('backup')).toEqual(new Set([BACKUP]));
    // A report naming either connection lands on the edge whose address that name carries.
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    for (const [choice, base] of [
      ['primary', PRIMARY],
      ['backup', BACKUP],
    ] as const) {
      const attributed = await t.run((ctx) =>
        resolveEdgeAttribution(ctx.db, sub, choice, Date.now()),
      );
      const edge = (await t.run((ctx) => ctx.db.get(attributed!.relayEdgeId as Id<'edges'>)))!;
      const line = lines.find((l) => labelOf(l).startsWith(base) && !l.includes('['))!;
      expect(line).toContain(`@${edge.addresses.v4}:443?`);
    }
  });

  test('memberView: an address the body carried twice is listed twice, as the app shows it', async () => {
    stubPanel();
    const { t, subId } = await seed();
    await get(t);
    // The body handed the member's address out encrypted with the plain entry
    // behind it (the snapshot says so: never guessed from today's settings).
    await t.run(async (ctx) => {
      const sub = (await ctx.db.get(subId))!;
      await ctx.db.patch(subId, {
        lastRender: { ...sub.lastRender!, primaryTwin: 'fallback', twinNames: 'tagged' },
      });
    });
    let view = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
    // The encrypted entries first, then the plain ones under the address's name.
    expect(view.connections.map((c) => [c.label, c.base, c.role, c.entry])).toEqual([
      [`${PRIMARY} · IPv4 · Encrypted`, `${PRIMARY} · Encrypted`, 'primary', 'encrypted'],
      [`${PRIMARY} · IPv6 · Encrypted`, `${PRIMARY} · Encrypted`, 'primary', 'encrypted'],
      [`${PRIMARY} · IPv4`, PRIMARY, 'primary', 'plain'],
      [`${PRIMARY} · IPv6`, PRIMARY, 'primary', 'plain'],
    ]);
    // Encrypted alone: one entry per address.
    await t.run(async (ctx) => {
      const sub = (await ctx.db.get(subId))!;
      await ctx.db.patch(subId, {
        lastRender: { ...sub.lastRender!, primaryTwin: 'only', twinNames: 'tagged' },
      });
    });
    view = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
    // Alone, the encrypted entry has the address's name.
    expect(view.connections.map((c) => [c.label, c.entry])).toEqual([
      [`${PRIMARY} · IPv4`, 'encrypted'],
      [`${PRIMARY} · IPv6`, 'encrypted'],
    ]);
    // A body rendered before that naming: its app shows the encrypted entry
    // under the name and the plain one as … · Old apps until it fetches again,
    // and the view lists them so (the entry each name is stays right).
    await t.run(async (ctx) => {
      const sub = (await ctx.db.get(subId))!;
      const { twinNames, ...rest } = sub.lastRender!;
      void twinNames;
      await ctx.db.patch(subId, { lastRender: { ...rest, primaryTwin: 'fallback' } });
    });
    view = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
    expect(view.connections.map((c) => [c.label, c.base, c.entry])).toEqual([
      [`${PRIMARY} · IPv4`, PRIMARY, 'encrypted'],
      [`${PRIMARY} · IPv6`, PRIMARY, 'encrypted'],
      [`${PRIMARY} · IPv4 · Old apps`, `${PRIMARY} · Old apps`, 'plain'],
      [`${PRIMARY} · IPv6 · Old apps`, `${PRIMARY} · Old apps`, 'plain'],
    ]);
    // The plain entry alone on a twin's listener: one entry, with nothing to tell apart.
    await t.run(async (ctx) => {
      const sub = (await ctx.db.get(subId))!;
      await ctx.db.patch(subId, { lastRender: { ...sub.lastRender!, primaryTwin: 'plain' } });
    });
    view = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
    expect(view.connections.map((c) => [c.label, c.entry])).toEqual([
      [`${PRIMARY} · IPv4`, undefined],
      [`${PRIMARY} · IPv6`, undefined],
    ]);
  });

  test('memberView: labels only from the persisted snapshot; known:false without one; nudge once the epoch moved', async () => {
    stubPanel();
    const { t, subId, relayId } = await seed();
    // Not fetched yet: no snapshot → labels unknown, no nudge (never rotated).
    let view = await t.query(internal.edgeRender.memberView, { subscriptionId: subId });
    expect(view).toEqual({ refreshSuggested: false, known: false, connections: [] });
    await get(t); // delivers + mints the render key + stores the snapshot
    view = await t.query(internal.edgeRender.memberView, { subscriptionId: subId });
    expect(view?.refreshSuggested).toBe(false);
    expect(view?.known).toBe(true);
    expect(view?.connections.map((c) => [c.role, c.family])).toEqual([
      ['primary', 'v4'],
      ['primary', 'v6'],
    ]);
    // The names the member's app shows, and one name per address beside them.
    expect(view?.connections.map((c) => [c.label, c.base])).toEqual([
      [`${PRIMARY} · IPv4`, PRIMARY],
      [`${PRIMARY} · IPv6`, PRIMARY],
    ]);
    expect(JSON.stringify(view)).not.toContain(EDGE_A);
    // The delivery stamped the epoch the body was rendered against.
    const relay = (await t.run((ctx) => ctx.db.get(relayId)))!;
    expect(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.lastRender!.epoch,
    ).toBe(relay.publicationEpoch);
    // A rotation stamps lastRotatedAt but the epoch comparison is what counts
    // now: an unchanged epoch means the member already holds the current pool.
    await t.run((ctx) => ctx.db.patch(relayId, { lastRotatedAt: Date.now() + 1 }));
    view = await t.query(internal.edgeRender.memberView, { subscriptionId: subId });
    expect(view?.refreshSuggested).toBe(false);
    // Any epoch bump after this key's last render → nudge, and the stale
    // snapshot's labels are no longer trusted.
    await bumpEpoch(t, { relayId });
    view = await t.query(internal.edgeRender.memberView, { subscriptionId: subId });
    expect(view).toEqual({ refreshSuggested: true, known: false, connections: [] });
    // …until the next delivery renders against the new epoch.
    await get(t);
    view = await t.query(internal.edgeRender.memberView, { subscriptionId: subId });
    expect(view?.refreshSuggested).toBe(false);
    expect(view?.known).toBe(true);
    // A key behind a disabled origin gets null.
    await t.mutation(internal.relays.update, { id: relayId, enabled: false });
    expect(await t.query(internal.edgeRender.memberView, { subscriptionId: subId })).toBeNull();
  });

  test("the node's own place leads every name, in the body and the account page alike; names off = as before", async () => {
    stubPanel();
    const { t, subId, serverId } = await seed();
    // The backend instance's member-facing place and its node's country: the
    // place its direct entries read, so the edge entries read it too.
    await t.run(async (ctx) => {
      await ctx.db.patch(serverId, { locationLabel: 'Example Port, EX' });
      await ctx.db.insert('backendNodeInventory', {
        backendServerId: serverId,
        nodeUuid: 'n-1',
        name: NODE,
        usersOnline: 0,
        online: true,
        lastStatsAt: Date.now(),
        countryCode: 'CA',
      });
    });
    const labels = proxyLines(await (await get(t)).text()).map(labelOf);
    expect(labels).toEqual([
      `🇨🇦 Example Port ${PRIMARY} · IPv4`,
      `🇨🇦 Example Port ${PRIMARY} · IPv6`,
    ]);
    const view = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
    expect(view.connections.map((c) => [c.label, c.base])).toEqual([
      [labels[0], `🇨🇦 Example Port ${PRIMARY}`],
      [labels[1], `🇨🇦 Example Port ${PRIMARY}`],
    ]);
    // A new label re-keys the cached body (the cache token carries the place):
    // the next fetch reads it, with no wait for the cache to age.
    await t.run((ctx) => ctx.db.patch(serverId, { locationLabel: 'Other Port' }));
    expect(proxyLines(await (await get(t)).text()).map(labelOf)).toEqual([
      `🇨🇦 Other Port ${PRIMARY} · IPv4`,
      `🇨🇦 Other Port ${PRIMARY} · IPv6`,
    ]);
    // Names off: the edge entries read as they did before the exit was shown.
    await t.run((ctx) => upsertSettingRow(ctx, 'subscription.entryNames', 'false'));
    expect(proxyLines(await (await get(t)).text()).map(labelOf)).toEqual([
      `${PRIMARY} · IPv4`,
      `${PRIMARY} · IPv6`,
    ]);
  });

  test('the snapshot records whether the body had an auto group; the rollback strip removes only that', async () => {
    stubPanel();
    const { t, subId } = await seed();
    await get(t); // a v2rayNG list: no auto group
    const before = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!
      .lastRender!;
    expect(before.autoGroup).toBe(false);
    const labels = await t.query(internal.edgeRender.memberView, { subscriptionId: subId });
    expect(await t.action(internal.edgeRender.clearSnapshotAutoGroupForRollback, {})).toEqual({
      stripped: 1,
    });
    const after = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!
      .lastRender!;
    expect(after).not.toHaveProperty('autoGroup');
    const { autoGroup, ...rest } = before;
    void autoGroup;
    expect(after).toEqual(rest);
    // Without it a replay falls back to the family's usual format: the same labels here.
    expect(await t.query(internal.edgeRender.memberView, { subscriptionId: subId })).toEqual(
      labels,
    );
  });
});

// The REAL topology: one mode group per node, so every member body carries exactly
// ONE node. Pinning must still report that node (there is nothing to filter)
// or the pin is never recorded and the delivery policy never sees the place.
// Each body family is exercised with a sub that has NO stored pin.
describe("edgeRender: server names for the member's country", () => {
  // Distinct names in entry order (the IPv6 sibling repeats the first name).
  const sniOf = (body: string) => [
    ...new Set(
      proxyLines(body).map((l) =>
        new URLSearchParams(l.slice(l.indexOf('?') + 1).split('#')[0]).get('sni'),
      ),
    ),
  ];
  const from = (t: ReturnType<typeof convexTest>, country?: string) =>
    t.fetch('/api/v1/sub/tok_abc', {
      headers: { 'user-agent': 'v2rayNG/1.9.0', ...(country ? { 'cf-ipcountry': country } : {}) },
    });
  // A link list carries the endpoint's first name only: here, one of CN's proven two.
  const provenInCn = (names: Array<string | null>) => {
    expect(names).toHaveLength(1);
    expect(['cn-ok-1.example', 'cn-ok-2.example']).toContain(names[0]);
  };

  /** A listener on hrw1 with four names: two proven in CN, one blocked in CN, one unjudged. */
  async function seedCountry() {
    const s = await seed({
      listeners: [
        realityListener({
          tlsNames: ['cn-ok-1.example', 'cn-ok-2.example', 'cn-blocked.example', 'plain.example'],
        }),
      ],
    });
    await s.t.run(async (ctx) => {
      const l = (await ctx.db.get(s.listenerId))!;
      const mark: Record<string, { provenIn?: string[]; blockedIn?: string[] }> = {
        'cn-ok-1.example': { provenIn: ['CN'] },
        'cn-ok-2.example': { provenIn: ['CN'] },
        'cn-blocked.example': { blockedIn: ['CN'] },
      };
      await ctx.db.patch(s.listenerId, {
        sniPick: 'hrw1',
        tlsNames: l.tlsNames!.map((n) => ({ ...n, ...mark[n.name] })),
      });
    });
    return s;
  }

  test('a member in a curated country gets names proven there, never one blocked there, and nothing is stored', async () => {
    stubPanel();
    vi.stubEnv('CF_FRONTED', 'true');
    const { t, subId } = await seedCountry();
    const res = await from(t, 'CN');
    expect(res.status).toBe(200);
    const names = sniOf(await res.text());
    expect(names).not.toContain('cn-blocked.example');
    // A proven name comes first (an auto group's further slots are the assignment's tests).
    provenInCn(names);
    // The inferred country shaped this body: not cached, not shareable, kept nowhere.
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(sub.subCache ?? '[]').not.toContain('CN');
    expect(JSON.stringify(sub)).not.toContain('"CN"');
    expect(sub.sniRegion).toBeUndefined();
  });

  test('no country: the universal pool, never a name blocked somewhere curated; and it caches as ever', async () => {
    stubPanel();
    vi.stubEnv('CF_FRONTED', 'true');
    const { t, subId } = await seedCountry();
    const res = await from(t);
    expect(sniOf(await res.text())).not.toContain('cn-blocked.example');
    expect(res.headers.get('cache-control')).toMatch(/^public/);
    expect(
      cacheOf((await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!),
    ).toHaveLength(1);
    // A later request from a curated country is NOT served that cached body.
    const cn = await from(t, 'CN');
    expect(cn.headers.get('cache-control')).toBe('private, no-store');
    provenInCn(sniOf(await cn.text()));
  });

  test('no country and every name blocked somewhere: the least blocked names, never a 503', async () => {
    stubPanel();
    vi.stubEnv('CF_FRONTED', 'true');
    const s = await seedCountry();
    const blocked: Record<string, string[]> = {
      'cn-ok-1.example': ['IR'],
      'cn-ok-2.example': ['IR', 'RU'],
      'cn-blocked.example': ['CN'],
      'plain.example': ['CN', 'IR', 'RU'],
    };
    await s.t.run(async (ctx) => {
      const l = (await ctx.db.get(s.listenerId))!;
      await ctx.db.patch(s.listenerId, {
        tlsNames: l.tlsNames!.map((n) => ({ ...n, blockedIn: blocked[n.name] })),
      });
    });
    const res = await from(s.t);
    expect(res.status).toBe(200);
    const names = sniOf(await res.text());
    // A name blocked in one country leads; the one blocked in three is never first.
    expect(['cn-ok-1.example', 'cn-blocked.example']).toContain(names[0]);
    expect(names[0]).not.toBe('plain.example');
    // A member in CN still never gets a name blocked there.
    const cn = sniOf(await (await from(s.t, 'CN')).text());
    expect(cn.length).toBeGreaterThan(0);
    expect(cn).not.toContain('cn-blocked.example');
    expect(cn).not.toContain('plain.example');
  });

  test('the country header counts only behind the CDN; otherwise a client could forge it', async () => {
    stubPanel();
    const { t } = await seedCountry();
    const res = await from(t, 'CN');
    expect(res.headers.get('cache-control')).toMatch(/^public/);
  });

  test("the member's own answer wins over the request, and caches under that answer only", async () => {
    stubPanel();
    vi.stubEnv('CF_FRONTED', 'true');
    const { t, subId } = await seedCountry();
    const userId = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!
      .userId;
    // The choices are the censored-country list (here: the default one).
    expect(await t.query(internal.memberCountry.memberView, { userId })).toMatchObject({
      applies: true,
      choice: null,
      options: DEFAULT_CENSORED_COUNTRIES.codes,
    });
    await expect(
      t.mutation(internal.memberCountry.setChoice, { userId, region: 'DE' }),
    ).rejects.toThrow(/unknown region/);
    await t.mutation(internal.memberCountry.setChoice, { userId, region: 'cn' });
    // The request says RU; the member said CN.
    const res = await from(t, 'RU');
    provenInCn(sniOf(await res.text()));
    expect(res.headers.get('cache-control')).toMatch(/^public/);
    const entries = JSON.parse(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.subCache!,
    ) as {
      region?: string;
    }[];
    expect(entries.map((e) => e.region)).toEqual(['CN']);
    // Back to automatic: the answer is gone from the row, and the CN body is not reused.
    await t.mutation(internal.memberCountry.setChoice, { userId, region: null });
    expect(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.sniRegion,
    ).toBeUndefined();
    const auto = await from(t);
    expect(auto.headers.get('cache-control')).toMatch(/^public/);
    expect(sniOf(await auto.text())).not.toContain('cn-blocked.example');
  });

  test('a listener nobody judged per country behaves exactly as before', async () => {
    stubPanel();
    vi.stubEnv('CF_FRONTED', 'true');
    const { t, subId } = await seed();
    const res = await from(t, 'CN');
    expect(res.headers.get('cache-control')).toMatch(/^public/);
    expect(
      cacheOf((await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!),
    ).toHaveLength(1);
  });
});

describe('edgeRender: single-node bodies (one mode group per node)', () => {
  const singleLinks = panelBody;
  const singleSingbox = JSON.stringify({
    outbounds: [
      { type: 'selector', tag: 'proxy', outbounds: [TEMPLATE, 'direct'], default: TEMPLATE },
      {
        type: 'vless',
        tag: TEMPLATE,
        server: EDGE_A,
        server_port: 443,
        uuid: UUID,
        flow: 'xtls-rprx-vision',
        tls: {
          enabled: true,
          server_name: 'target.example',
          reality: { enabled: true, public_key: 'PUBKEY', short_id: 'abcd' },
        },
      },
      { type: 'direct', tag: 'direct' },
    ],
    route: { final: 'proxy' },
  });
  const singleClash = [
    'mixed-port: 7890',
    'proxies:',
    `  - {name: ${TEMPLATE}, type: vless, server: ${EDGE_A}, port: 443, uuid: ${UUID}, tls: true, servername: target.example, network: tcp, flow: xtls-rprx-vision, reality-opts: {public-key: PUBKEY, short-id: abcd}}`,
    'proxy-groups:',
    `  - {name: proxy, type: select, proxies: [${TEMPLATE}]}`,
    'rules:',
    '  - MATCH,proxy',
  ].join('\n');

  test('links: the template line is replaced by the assigned edge, the pin is recorded, the token stored', async () => {
    stubPanel(singleLinks);
    const { t, subId, relayId } = await seed({ pinned: false });
    const body = await (await get(t)).text();
    const lines = proxyLines(body);
    expect(body).not.toContain(`#${TEMPLATE}`);
    const primary = lines.filter((l) => labelOf(l).startsWith(PRIMARY));
    expect(primary).toHaveLength(2); // v4 + v6 of the one published edge
    expect(primary.map(labelOf)).toEqual([`${PRIMARY} · IPv4`, `${PRIMARY} · IPv6`]);
    expect(primary[0]).toContain(`@${EDGE_A}:443?`);
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(sub.pinnedNode).toBe(NODE);
    expect(sub.renderKey).toMatch(/^[0-9a-f]{64}$/);
    const relay = (await t.run((ctx) => ctx.db.get(relayId)))!;
    expect(sub.lastRenderedEpoch).toBe(relay.publicationEpoch);
    expect(cacheOf(sub)[0].relay).toBe(`1:${relay.publicationEpoch}`);
    // Second poll: cache hit (the token computed from the recorded pin matches).
    await get(t);
    expect(fetchCalls).toBe(1);
  });

  test('sing-box: the template outbound is cloned per endpoint and the auto group added', async () => {
    stubPanel(singleSingbox);
    const { t, subId } = await seed({ pinned: false });
    const res = await get(t, 'SFA/1.10.0 (sing-box 1.10.0)');
    expect(res.status).toBe(200);
    const cfg = JSON.parse(await res.text()) as { outbounds: Array<Record<string, unknown>> };
    const tags = cfg.outbounds.map((o) => o.tag);
    expect(tags).not.toContain(TEMPLATE);
    expect(tags).toContain(`${PRIMARY} · IPv4`);
    expect(tags).toContain(AUTO_GROUP_NAME);
    const emitted = cfg.outbounds.find((o) => o.tag === `${PRIMARY} · IPv4`)!;
    expect(emitted).toMatchObject({ server: EDGE_A, server_port: 443, uuid: UUID });
    expect(NAMES).toContain((emitted.tls as { server_name: string }).server_name);
    const selector = cfg.outbounds.find((o) => o.type === 'selector')!;
    expect(selector.default).toBe(AUTO_GROUP_NAME);
    expect(JSON.stringify(cfg)).not.toContain(JSON.stringify(TEMPLATE));
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(sub.pinnedNode).toBe(NODE);
    expect(sub.lastRender?.family).toBe('singbox');
  });

  test('Clash / Mihomo: the template proxy is cloned, the url-test group listed first', async () => {
    stubPanel(singleClash);
    const { t, subId } = await seed({ pinned: false });
    const res = await get(t, 'clash-verge/v1.7.0');
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).not.toContain(TEMPLATE);
    expect(text).toContain(`${PRIMARY} · IPv4`);
    expect(text).toContain(AUTO_GROUP_NAME);
    expect(text).toContain(`server: ${EDGE_A}`);
    expect(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.pinnedNode,
    ).toBe(NODE);
  });

  test('empty pool: every family gets 503 empty_pool (nothing of the former edge, and no empty body)', async () => {
    for (const [body, ua] of [
      [singleLinks, 'v2rayNG/1.9.0'],
      [singleSingbox, 'SFA/1.10.0 (sing-box 1.10.0)'],
      [singleClash, 'clash-verge/v1.7.0'],
    ] as const) {
      stubPanel(body);
      const { t, relayId, edgeA, subId } = await seed({ pinned: false });
      await t.mutation(internal.relays.unpublishEdge, { relayId, edgeId: edgeA, keepActive: true });
      const res = await get(t, ua);
      expect(res.status).toBe(503);
      expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
      const text = await res.text();
      expect(text).not.toContain(TEMPLATE);
      expect(text).not.toContain(EDGE_A);
      // The pin was still recorded (the place is known), but nothing was cached.
      const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
      expect(sub.pinnedNode).toBe(NODE);
      expect(sub.subCache).toBeUndefined();
    }
  });
});

/**
 * Asking whether the configuration changed (docs/edges.md): the weak tag, the
 * 304, the revalidation path that answers from a cache entry still under the
 * current edge token, the refresh hint on an edge-rendered body, and the cap a
 * front's proof puts on every cached copy and on the freshness a cache is told.
 */
describe('edgeRender: conditional requests and freshness', () => {
  const WS_TEMPLATE = `${NODE}-relay-w`;
  const wsBody = `vless://${UUID}@${EDGE_A}:443?encryption=none&security=tls&sni=ws.example&fp=chrome&type=ws&path=%2Fws&host=ws.example#${WS_TEMPLATE}`;
  const FRONT_A = 'front-a.example';
  const FRONT_B = 'front-b.example';

  function stubPanelWith(body: string, headers: Record<string, string>) {
    fetchCalls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        fetchCalls += 1;
        return new Response(body, { status: 200, headers });
      }),
    );
  }
  const panelDown = () =>
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('backend down');
      }),
    );
  const getIf = (t: ReturnType<typeof convexTest>, tag: string) =>
    t.fetch('/api/v1/sub/tok_abc', {
      headers: { 'user-agent': 'v2rayNG/1.9.0', 'if-none-match': tag },
    });
  const patchEntries = (
    t: ReturnType<typeof convexTest>,
    subId: Id<'subscriptions'>,
    edit: (e: Record<string, unknown>) => void,
  ) =>
    t.run(async (ctx) => {
      const sub = (await withBodies(ctx.db, await ctx.db.get(subId)))!;
      const entries = JSON.parse(sub.subCache!) as Array<Record<string, unknown>>;
      for (const e of entries) edit(e);
      await setCacheBlob(ctx.db, subId, JSON.stringify(entries));
    });
  const setProofExpiry = (t: ReturnType<typeof convexTest>, edgeId: Id<'edges'>, at: number) =>
    t.run(async (ctx) => {
      const edge = (await ctx.db.get(edgeId))!;
      await ctx.db.patch(edgeId, {
        frontQualification: { ...edge.frontQualification!, expiresAt: at },
      });
    });
  /** The WebSocket listener behind ONE proven front (`FRONT_A`). */
  async function seedFront() {
    stubPanelWith(wsBody, { 'content-type': 'text/plain' });
    const s = await seed({ listeners: [wsListener()] });
    await s.t.run((ctx) =>
      ctx.db.patch(s.edgeA, { layer: 'l7', addresses: { hostname: FRONT_A } }),
    );
    await proveFront(s.t, s.edgeA, FRONT_A);
    return s;
  }

  afterEach(() => {
    __setSubscriptionClockForTests(null);
    vi.useRealTimers();
  });

  test('an edge-rendered body carries FCP’s refresh hint, not the backend’s; the hint is in the tag', async () => {
    stubPanelWith(panelBody, { 'content-type': 'text/plain', 'profile-update-interval': '12' });
    const { t } = await seed();
    const res = await get(t);
    expect(res.status).toBe(200);
    expect(res.headers.get('profile-update-interval')).toBe('1');
    expect(res.headers.get('cache-control')).toBe('public, max-age=30'); // L4 only: no proof bound
    const tag = res.headers.get('etag')!;
    expect(tag).toMatch(/^W\/"fs1-/);
    expect((await getIf(t, tag)).status).toBe(304);
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.updateIntervalHours', '6'));
    const six = await getIf(t, tag);
    expect(six.status).toBe(200);
    expect(six.headers.get('profile-update-interval')).toBe('6');
    expect(six.headers.get('etag')).not.toBe(tag);
    expect(fetchCalls).toBe(1); // both answers came from the cached body
  });

  test('revalidation answers from the cache under the current token; a pool change always takes the full path', async () => {
    stubPanel();
    const { t, subId, relayId, listenerId, edgeA } = await seed();
    const tag = (await get(t)).headers.get('etag')!;
    await expireCache(t, subId); // past the 30 s cache, inside the revalidation window
    const kept = await getIf(t, tag);
    expect(kept.status).toBe(304);
    expect(fetchCalls).toBe(1);
    // Rotate: B in, A out. The token moves, so the old tag gets the new body.
    await t.mutation(internal.relays.adoptEdge, {
      relayId,
      listenerId,
      ipv4: EDGE_B,
      publish: true,
      verified: true,
    });
    await t.mutation(internal.relays.unpublishEdge, { relayId, edgeId: edgeA, keepActive: true });
    const moved = await getIf(t, tag);
    expect(moved.status).toBe(200);
    expect(fetchCalls).toBe(2);
    const body = await moved.text();
    expect(body).toContain(`@${EDGE_B}:443?`);
    expect(body).not.toContain(`@${EDGE_A}:443?`);
    expect(moved.headers.get('etag')).not.toBe(tag);
    // A bare epoch bump with the same pool re-renders the same bytes: still a 304.
    const tag2 = moved.headers.get('etag')!;
    await bumpEpoch(t, { relayId });
    expect((await getIf(t, tag2)).status).toBe(304);
    expect(fetchCalls).toBe(3);
  });

  test('an edge-required refusal never carries a tag, whatever the client holds', async () => {
    stubPanel();
    const { t, relayId, edgeA } = await seed();
    const tag = (await get(t)).headers.get('etag')!;
    await t.mutation(internal.relays.unpublishEdge, { relayId, edgeId: edgeA, keepActive: true });
    for (const header of [tag, '*']) {
      const res = await getIf(t, header);
      expect(res.status).toBe(503);
      expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
      expect(res.headers.get('etag')).toBeNull();
    }
  });

  test('a body holding a front is never called fresh past its proof, and a 304 does not extend it', async () => {
    const { t, subId, edgeA } = await seedFront();
    const first = await get(t);
    expect(first.status).toBe(200);
    expect(first.headers.get('cache-control')).toBe('public, max-age=30, must-revalidate');
    const proof = (await t.run((ctx) => ctx.db.get(edgeA)))!.frontQualification!;
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(JSON.parse(sub.subCache!)[0]).toMatchObject({ v: 2, validUntil: proof.expiresAt });
    // Five seconds of proof left: the next render says so, and so does its 304.
    await setProofExpiry(t, edgeA, Date.now() + 5_000);
    await expireCache(t, subId);
    const near = await t.fetch('/api/v1/sub/tok_abc', {
      headers: { 'user-agent': 'v2rayNG/1.9.0' },
    });
    expect(near.headers.get('cache-control')).toMatch(/^public, max-age=[45], must-revalidate$/);
    const nearTag = near.headers.get('etag')!;
    const nm = await getIf(t, nearTag);
    expect(nm.status).toBe(304);
    expect(nm.headers.get('cache-control')).toMatch(/^public, max-age=[0-5], must-revalidate$/);
  });

  test('once the proof lapsed, no cached copy answers: not fresh, not revalidated, not stale', async () => {
    const { t, subId, edgeA } = await seedFront();
    const tag = (await get(t)).headers.get('etag')!;
    expect(fetchCalls).toBe(1);
    // The proof lapses (no renewal ran); the cached entry knows its own limit.
    const past = Date.now() - 1;
    await setProofExpiry(t, edgeA, past);
    await patchEntries(t, subId, (e) => {
      e.validUntil = past;
    });
    const res = await getIf(t, tag);
    expect(res.status).toBe(503); // the full path ran: the front is out, the pool is empty
    expect(res.headers.get('x-fcp-delivery')).toBe('empty_pool');
    expect(fetchCalls).toBe(2);
    // With the backend down, the lapsed entry is no fallback either.
    panelDown();
    expect((await get(t)).status).toBe(502);
  });

  test('a front-holding entry cached before the format change is never served', async () => {
    const { t, subId, edgeA } = await seedFront();
    const tag = (await get(t)).headers.get('etag')!;
    await setProofExpiry(t, edgeA, Date.now() - 1);
    // What the deploy finds: an entry with no format and no validity, same token.
    await patchEntries(t, subId, (e) => {
      delete e.v;
      delete e.validUntil;
    });
    panelDown();
    const res = await getIf(t, tag);
    expect(res.status).toBe(502); // neither a 200 nor a 304 came from it
    expect(res.headers.get('etag')).toBeNull();
  });

  test('a proof that lapses between the render and the response: rendered again without that front', async () => {
    const T0 = Date.UTC(2026, 9, 17, 12, 0, 0);
    vi.useFakeTimers({ toFake: ['Date'], now: T0 });
    const { t, subId, relayId, listenerId, edgeA } = await seedFront();
    const b = await t.mutation(internal.relays.adoptEdge, {
      relayId,
      listenerId,
      ipv4: EDGE_B,
      publish: true,
      verified: true,
    });
    const edgeB = b.edgeId as Id<'edges'>;
    await t.run((ctx) => ctx.db.patch(edgeB, { layer: 'l7', addresses: { hostname: FRONT_B } }));
    await proveFront(t, edgeB, FRONT_B);
    await setProofExpiry(t, edgeA, T0 + 60_000);
    await setProofExpiry(t, edgeB, T0 + 2 * 3_600_000);
    // Before: both fronts are in the body (primary and backup), bounded by A's proof.
    const before = await (await get(t)).text();
    expect(before).toContain(`@${FRONT_A}:443?`);
    expect(before).toContain(`@${FRONT_B}:443?`);
    await t.run((ctx) => setCacheBlob(ctx.db, subId, undefined));
    // The route's first look at the clock (right after the next render) finds
    // two minutes gone: A's proof has lapsed meanwhile.
    __setSubscriptionClockForTests(() => {
      vi.setSystemTime(T0 + 120_000);
      return Date.now();
    });
    const res = await get(t);
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain(`@${FRONT_B}:443?`);
    expect(body).not.toContain(FRONT_A);
    const sub = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!;
    expect(JSON.parse(sub.subCache!)[0]).toMatchObject({ validUntil: T0 + 2 * 3_600_000 });
    expect(sub.lastRender).toMatchObject({ primaryEdgeId: edgeB });
  });
});

/**
 * The sealed raw-config view (`GET /api/v1/subscription/content`) decides,
 * renders and relabels through the same helper as the subscription route
 * (lib/subscriptionDelivery.ts): never the origin body, never a gated node's,
 * the same names for the same country, the stored pin when the body names no
 * node. It fetches with no client User-Agent, so it equals what `/sub` serves an
 * empty one.
 */
describe('edgeRender: the raw-config view goes through delivery', () => {
  const SIGN_KEY = 'raw-view-sign';
  async function memberCookie(t: ReturnType<typeof convexTest>, subId: Id<'subscriptions'>) {
    vi.stubEnv('SESSION_SIGNING_KEY', SIGN_KEY);
    const userId = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!
      .userId;
    const sid = `sid-raw-${Math.random().toString(36).slice(2)}`;
    await t.mutation(internal.sessions.create, { sid, kind: 'member', userId, ttlMs: 3_600_000 });
    return `fs_session=${await signValue(sid, SIGN_KEY)}`;
  }
  const raw = (
    t: ReturnType<typeof convexTest>,
    cookie: string,
    headers: Record<string, string> = {},
  ) => t.fetch('/api/v1/subscription/content', { headers: { cookie, ...headers } });
  const subNoUa = (t: ReturnType<typeof convexTest>, headers: Record<string, string> = {}) =>
    t.fetch('/api/v1/sub/tok_abc', { headers });
  const sniOf = (body: string) => [
    ...new Set(
      proxyLines(body).map((l) =>
        new URLSearchParams(l.slice(l.indexOf('?') + 1).split('#')[0]).get('sni'),
      ),
    ),
  ];

  test('an edge-required key: the rendered body /sub serves, never the origin; the view is not a delivery', async () => {
    stubPanel();
    const { t, subId } = await seed();
    const cookie = await memberCookie(t, subId);
    const res = await raw(t, cookie);
    expect(res.status).toBe(200);
    const { content } = (await res.json()) as { content: string };
    expect(content).toContain(`@${EDGE_A}:443?`);
    expect(content).not.toContain(ORIGIN);
    expect(content).not.toContain(`#${TEMPLATE}`);
    // Not stamped as a delivery: the browser is not the member's app.
    expect(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.lastDeliveredAt,
    ).toBeUndefined();
    const viaSub = await subNoUa(t);
    expect(viaSub.status).toBe(200);
    expect(await viaSub.text()).toBe(content);
  });

  test('a body carrying the origin in a direct entry is refused leak_detected, as /sub refuses it', async () => {
    stubPanel(`${panelBody}\nvless://${UUID}@${ORIGIN}:443?${REALITY_QS}#direct-entry`);
    const { t, subId } = await seed();
    const cookie = await memberCookie(t, subId);
    const res = await raw(t, cookie);
    expect(res.status).toBe(503);
    const text = await res.text();
    expect(text).not.toContain(ORIGIN);
    expect(JSON.parse(text)).toEqual({
      error: expect.objectContaining({
        code: 'delivery.unavailable',
        details: { reason: 'leak_detected' },
      }),
    });
    const viaSub = await subNoUa(t);
    expect(viaSub.status).toBe(503);
    expect(viaSub.headers.get('x-fcp-delivery')).toBe('leak_detected');
  });

  test('a gated node answers node_gated, never its body', async () => {
    stubPanel();
    const { t, subId, serverId } = await seed();
    await t.run((ctx) =>
      ctx.db.insert('panelMaintenanceHolds', {
        backendServerId: serverId,
        transitionId: 'hold-1',
        reason: 'maintenance',
        heldNodeNames: [NODE],
        closedIntentIds: [],
        released: false,
        since: Date.now(),
        updatedAt: Date.now(),
      }),
    );
    const cookie = await memberCookie(t, subId);
    const res = await raw(t, cookie);
    expect(res.status).toBe(503);
    expect(
      ((await res.json()) as { error: { details: { reason: string } } }).error.details,
    ).toEqual({ reason: 'node_gated' });
    expect((await subNoUa(t)).headers.get('x-fcp-delivery')).toBe('node_gated');
  });

  test('the same names for the same country: the stored answer, and the inferred one behind the CDN', async () => {
    stubPanel();
    vi.stubEnv('CF_FRONTED', 'true');
    const s = await seed({
      listeners: [
        realityListener({
          tlsNames: ['cn-ok-1.example', 'cn-ok-2.example', 'cn-blocked.example', 'plain.example'],
        }),
      ],
    });
    await s.t.run(async (ctx) => {
      const l = (await ctx.db.get(s.listenerId))!;
      const mark: Record<string, { provenIn?: string[]; blockedIn?: string[] }> = {
        'cn-ok-1.example': { provenIn: ['CN'] },
        'cn-ok-2.example': { provenIn: ['CN'] },
        'cn-blocked.example': { blockedIn: ['CN'] },
      };
      await ctx.db.patch(s.listenerId, {
        sniPick: 'hrw1',
        tlsNames: l.tlsNames!.map((n) => ({ ...n, ...mark[n.name] })),
      });
    });
    const cookie = await memberCookie(s.t, s.subId);
    // Inferred from the request (behind the CDN), on both routes.
    const inferredRaw = (await (await raw(s.t, cookie, { 'cf-ipcountry': 'CN' })).json()) as {
      content: string;
    };
    const inferredSub = await (await subNoUa(s.t, { 'cf-ipcountry': 'CN' })).text();
    // A link list: the first name only, one of CN's proven two.
    expect(sniOf(inferredRaw.content)).toHaveLength(1);
    expect(['cn-ok-1.example', 'cn-ok-2.example']).toContain(sniOf(inferredRaw.content)[0]);
    expect(sniOf(inferredRaw.content)).toEqual(sniOf(inferredSub));
    // The member's own answer wins over the request, on both routes.
    const userId = (await s.t.run((ctx) => ctx.db.get(s.subId)))!.userId;
    await s.t.mutation(internal.memberCountry.setChoice, { userId, region: 'CN' });
    const storedRaw = (await (await raw(s.t, cookie, { 'cf-ipcountry': 'RU' })).json()) as {
      content: string;
    };
    const storedSub = await (await subNoUa(s.t, { 'cf-ipcountry': 'RU' })).text();
    expect(sniOf(storedRaw.content)).toEqual(sniOf(storedSub));
    expect(sniOf(storedRaw.content)).not.toContain('cn-blocked.example');
  });

  test('a body that resolves to another node than the stored pin is located THERE before rendering', async () => {
    // Every name but the two proven in CN is blocked there, so only a render
    // that judged the member's country can return just those two. Before the
    // fix, a key with no pin (or a pin on another node) was located at that
    // stored place, whose curated list is empty, and could be handed a name
    // blocked in CN on its first fetch.
    const allowed = ['cn-ok-1.example', 'cn-ok-2.example'];
    for (const pin of ['none', 'moved'] as const)
      for (const country of ['inferred', 'stored'] as const)
        for (const route of ['raw', 'sub'] as const) {
          stubPanel();
          vi.stubEnv('CF_FRONTED', 'true');
          const s = await seed({
            pinned: false,
            listeners: [
              realityListener({
                tlsNames: [
                  'cn-ok-1.example',
                  'cn-ok-2.example',
                  'cn-blocked.example',
                  'plain.example',
                ],
              }),
            ],
          });
          await s.t.run(async (ctx) => {
            const l = (await ctx.db.get(s.listenerId))!;
            const mark: Record<string, { provenIn?: string[]; blockedIn?: string[] }> = {
              'cn-ok-1.example': { provenIn: ['CN'] },
              'cn-ok-2.example': { provenIn: ['CN'] },
              'cn-blocked.example': { blockedIn: ['CN'] },
              'plain.example': { blockedIn: ['CN'] },
            };
            await ctx.db.patch(s.listenerId, {
              sniPick: 'hrw1',
              tlsNames: l.tlsNames!.map((n) => ({ ...n, ...mark[n.name] })),
            });
            await ctx.db.patch(s.subId, {
              renderKey: '0'.repeat(64),
              ...(pin === 'moved' ? { pinnedNode: 'old-node' } : {}),
            });
          });
          if (country === 'stored') {
            const userId = (await s.t.run((ctx) => ctx.db.get(s.subId)))!.userId;
            await s.t.mutation(internal.memberCountry.setChoice, {
              userId,
              region: 'CN',
            });
          }
          // The stored answer wins over the request; the inferred case asks from CN.
          const headers = { 'cf-ipcountry': country === 'stored' ? 'RU' : 'CN' };
          const body =
            route === 'raw'
              ? (
                  (await (await raw(s.t, await memberCookie(s.t, s.subId), headers)).json()) as {
                    content: string;
                  }
                ).content
              : await (await subNoUa(s.t, headers)).text();
          const names = sniOf(body);
          const label = `${pin} pin, ${country} country, ${route}`;
          expect(names.length, label).toBeGreaterThan(0);
          expect(
            names.every((n) => allowed.includes(n!)),
            `${label}: ${names.join(',')}`,
          ).toBe(true);
          // The pin the body named is recorded either way.
          expect((await s.t.run((ctx) => ctx.db.get(s.subId)))!.pinnedNode, label).toBe(NODE);
          vi.unstubAllEnvs();
        }
  });

  test('a body that names no node is judged against the STORED pin, on both routes', async () => {
    // An address-matched listener and a body entry with no remark: the pinner
    // reports no node, so only the stored pin puts the key behind its origin.
    const bare = `vless://${UUID}@${ORIGIN}:443?${REALITY_QS}`;
    stubPanel(bare);
    const { t, subId } = await seed({
      listeners: [realityListener({ tlsNames: NAMES, matchRule: { kind: 'address' } })],
    });
    expect(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.pinnedNode,
    ).toBe(NODE);
    const cookie = await memberCookie(t, subId);
    const res = await raw(t, cookie);
    expect(res.status).toBe(200);
    const { content } = (await res.json()) as { content: string };
    expect(content).toContain(`@${EDGE_A}:443?`);
    expect(content).not.toContain(ORIGIN);
    expect(await (await subNoUa(t)).text()).toBe(content);
    // The pin is unchanged (the body reported none to record).
    expect(
      (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!.pinnedNode,
    ).toBe(NODE);
  });
});

describe('edgeRender: where a member connects from, at a place an origin covers', () => {
  const SIGN_KEY = 'country-sign';
  const PRIVACY_SQUAD = '11111111-2222-3333-4444-0000000000aa';
  const CN_OK = ['cn-ok-1.example', 'cn-ok-2.example'];
  async function memberCookie(t: ReturnType<typeof convexTest>, subId: Id<'subscriptions'>) {
    vi.stubEnv('SESSION_SIGNING_KEY', SIGN_KEY);
    const userId = (await t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId))))!
      .userId;
    const sid = `sid-c-${Math.random().toString(36).slice(2)}`;
    await t.mutation(internal.sessions.create, { sid, kind: 'member', userId, ttlMs: 3_600_000 });
    return `fs_session=${await signValue(sid, SIGN_KEY)}`;
  }
  const sniOf = (body: string) => [
    ...new Set(
      proxyLines(body).map((l) =>
        new URLSearchParams(l.slice(l.indexOf('?') + 1).split('#')[0]).get('sni'),
      ),
    ),
  ];
  /** The panel's answer; `during` runs once while a request waits for it. */
  let during: (() => Promise<unknown>) | null = null;
  function stubPanelDuring() {
    during = null;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        const hook = during;
        during = null;
        if (hook) await hook();
        return new Response(panelBody, { status: 200, headers: { 'content-type': 'text/plain' } });
      }),
    );
  }
  /** Names proven / blocked in CN on an hrw1 listener; detection on; a privacy pool bound. */
  async function world() {
    stubPanelDuring();
    vi.stubEnv('CF_FRONTED', 'true');
    vi.stubEnv('IP_HASH_SALT', 'test-salt');
    const s = await seed({
      listeners: [
        realityListener({
          tlsNames: ['cn-ok-1.example', 'cn-ok-2.example', 'cn-blocked.example', 'plain.example'],
        }),
      ],
    });
    await s.t.run(async (ctx) => {
      const l = (await ctx.db.get(s.listenerId))!;
      const mark: Record<string, { provenIn?: string[]; blockedIn?: string[] }> = {
        'cn-ok-1.example': { provenIn: ['CN'] },
        'cn-ok-2.example': { provenIn: ['CN'] },
        'cn-blocked.example': { blockedIn: ['CN'] },
        'plain.example': { blockedIn: ['CN'] },
      };
      await ctx.db.patch(s.listenerId, {
        sniPick: 'hrw1',
        tlsNames: l.tlsNames!.map((n) => ({ ...n, ...mark[n.name] })),
      });
      await upsertSettingRow(ctx, 'delivery.country.detect', 'true');
      await ctx.db.insert('modePlacements', {
        modeSlug: 'privacy-reality',
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: [PRIVACY_SQUAD] }),
        updatedAt: Date.now(),
      });
    });
    const userId = (await s.t.run((ctx) => ctx.db.get(s.subId)))!.userId;
    // A freedom key (with the privacy pool bound, the default would be privacy).
    await s.t.run((ctx) => ctx.db.patch(userId, { connectionModeId: 'freedom-ws' }));
    return { ...s, userId };
  }
  const sub = (t: ReturnType<typeof convexTest>, ua: string, country: string) =>
    t.fetch('/api/v1/sub/tok_abc', {
      headers: { 'user-agent': ua, 'cf-ipcountry': country, 'cf-connecting-ip': '192.0.2.60' },
    });
  const row = (t: ReturnType<typeof convexTest>, id: Id<'subscriptions'>) =>
    t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(id))) as Promise<Doc<'subscriptions'>>;
  const regions = (s: Doc<'subscriptions'>) =>
    (s.subCache ? (JSON.parse(s.subCache) as { region?: string | null }[]) : []).map(
      (e) => e.region ?? null,
    );
  const countriesOn = (s: Doc<'subscriptions'>) =>
    [s.sniRegion, s.regionSeenCountry, ...regions(s)].filter(
      (c): c is string => typeof c === 'string' && c !== 'ZZ',
    );

  test('the guess is stored once, keys the cache, and both routes pick the same names with it', async () => {
    const { t, subId } = await world();
    const first = await sub(t, 'v2rayNG/1.9.0', 'CN');
    expect(first.headers.get('cache-control')).toMatch(/^public/);
    // A link list carries the first name only: one of CN's proven two, the same on every route.
    const cnNames = sniOf(await first.text());
    expect(cnNames).toHaveLength(1);
    expect(CN_OK).toContain(cnNames[0]);
    let s = await row(t, subId);
    expect(s.regionSeenCountry).toBe('CN');
    expect(regions(s)).toEqual(['CN']);
    // Later readings from elsewhere keep it (sticky): the next body is still CN's.
    const later = await sub(t, 'Hiddify/2.0', 'DE');
    expect(sniOf(await later.text())).toEqual(cnNames);
    s = await row(t, subId);
    expect(s.regionSeenCountry).toBe('CN');
    // The raw-config view locates the member the same way, from its own request.
    const raw = await t.fetch('/api/v1/subscription/content', {
      headers: { cookie: await memberCookie(t, subId), 'cf-ipcountry': 'DE' },
    });
    expect(sniOf(((await raw.json()) as { content: string }).content)).toEqual(cnNames);
  });

  test('the raw-config view takes a reading too, and a stored answer wins over it', async () => {
    const { t, subId, userId } = await world();
    const cookie = await memberCookie(t, subId);
    await t.fetch('/api/v1/subscription/content', {
      headers: { cookie, 'cf-ipcountry': 'CN', 'cf-connecting-ip': '192.0.2.61' },
    });
    expect((await row(t, subId)).regionSeenCountry).toBe('CN');
    await t.mutation(internal.memberCountry.setChoice, { userId, region: 'ZZ' });
    const raw = await t.fetch('/api/v1/subscription/content', {
      headers: { cookie, 'cf-ipcountry': 'CN' },
    });
    // "Somewhere else": the universal pool, never a name blocked in any listed country.
    const names = sniOf(((await raw.json()) as { content: string }).content);
    expect(names).not.toContain('cn-blocked.example');
    expect(names).not.toContain('plain.example');
    expect((await row(t, subId)).regionSeenCountry).toBeUndefined();
  });

  describe('a transition while the request waits for the panel leaves no country behind', () => {
    async function midFetch(
      transition: (w: Awaited<ReturnType<typeof world>>) => Promise<unknown>,
    ) {
      const w = await world();
      await sub(w.t, 'v2rayNG/1.9.0', 'CN');
      expect(regions(await row(w.t, w.subId))).toEqual(['CN']);
      let ran = false;
      during = async () => {
        ran = true;
        await transition(w);
      };
      const res = await sub(w.t, 'Hiddify/2.0', 'CN');
      expect(res.status).toBe(200);
      expect(ran).toBe(true);
      await w.t.finishInProgressScheduledFunctions();
      return { ...w, s: await row(w.t, w.subId) };
    }

    test('"Somewhere else"', async () => {
      const { s } = await midFetch(({ t, userId }) =>
        t.mutation(internal.memberCountry.setChoice, { userId, region: 'ZZ' }),
      );
      expect(s.sniRegion).toBe('ZZ');
      expect(countriesOn(s)).toEqual([]);
    });

    test('the key is deleted', async () => {
      const { s } = await midFetch(({ t, subId }) =>
        t.mutation(internal.subscriptions.markSubscriptionDeleted, { subscriptionId: subId }),
      );
      expect(countriesOn(s)).toEqual([]);
      expect(s.subCache).toBeUndefined();
    });

    test('an in-place switch into a privacy-family mode', async () => {
      const { s } = await midFetch(({ t, subId }) =>
        t.mutation(internal.subscriptions.setPlacementAndClearCache, {
          subscriptionId: subId,
          placement: PRIVACY_SQUAD,
        }),
      );
      expect(countriesOn(s)).toEqual([]);
    });

    test('the guess moves to RU, then CN leaves the list, then the CN request resumes', async () => {
      const { s } = await midFetch(async ({ t, subId }) => {
        await t.mutation(internal.memberCountry.noteSeenCountry, {
          subscriptionId: subId,
          countryRev: (await row(t, subId)).countryRev ?? 0,
          country: 'RU',
          ownExit: false,
        });
        await t.mutation(internal.censoredCountries.set, {
          countries: ['RU', 'IR'].map((code) => ({ code, checkEdges: true })),
        });
        await t.finishInProgressScheduledFunctions();
      });
      expect(s.regionSeenCountry).toBe('RU');
      expect(countriesOn(s)).not.toContain('CN');
    });
  });
});

describe('edgeRender: delivery by country', () => {
  const PRIVACY_SQUAD = '11111111-2222-3333-4444-0000000000aa';
  /** Seeds 0x00000000: the pool walk starts at index 0, edge A. */
  const RENDER_KEY = '00000000' + 'ab'.repeat(28);
  const addressesOf = (body: string) =>
    proxyLines(body).map((l) => l.slice(l.indexOf('@') + 1).split(':')[0]);

  /** Two published edges of one listener; A is blocked in IR; a freedom-family member. */
  async function world(opts: { steer?: boolean; choice?: string | null } = {}) {
    stubPanel();
    vi.stubEnv('CF_FRONTED', 'true');
    vi.stubEnv('IP_HASH_SALT', 'test-salt');
    const s = await seed();
    const b = await s.t.mutation(internal.relays.adoptEdge, {
      relayId: s.relayId,
      listenerId: s.listenerId,
      ipv4: EDGE_B,
      publish: true,
      verified: true,
    });
    const edgeB = b.edgeId as Id<'edges'>;
    const userId = (await s.t.run((ctx) => ctx.db.get(s.subId)))!.userId;
    await s.t.run(async (ctx) => {
      const now = Date.now();
      await ctx.db.patch(s.edgeA, {
        countryState: {
          byCountry: [{ country: 'IR', state: 'blocked', from: 'mark' }],
          updatedAt: now,
        },
      });
      await ctx.db.patch(s.subId, { renderKey: RENDER_KEY });
      await upsertSettingRow(ctx, 'delivery.country.steer', JSON.stringify(opts.steer ?? true));
      await ctx.db.insert('modePlacements', {
        modeSlug: 'privacy-reality',
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: [PRIVACY_SQUAD] }),
        updatedAt: now,
      });
      await ctx.db.patch(userId, { connectionModeId: 'freedom-ws' });
    });
    if (opts.choice !== null)
      await s.t.mutation(internal.memberCountry.setChoice, {
        userId,
        region: opts.choice ?? 'IR',
      });
    return { ...s, edgeB, userId };
  }
  const fetchAs = (t: ReturnType<typeof convexTest>, ua: string, country?: string) =>
    t.fetch('/api/v1/sub/tok_abc', {
      headers: {
        'user-agent': ua,
        ...(country ? { 'cf-ipcountry': country, 'cf-connecting-ip': '192.0.2.70' } : {}),
      },
    });
  const row = (t: ReturnType<typeof convexTest>, id: Id<'subscriptions'>) =>
    t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(id))) as Promise<Doc<'subscriptions'>>;

  test('steer on: a member in IR gets the edge that is not blocked there, and the snapshot says so', async () => {
    const { t, subId, edgeA, edgeB } = await world();
    const res = await fetchAs(t, 'v2rayNG/1.9.0');
    expect(res.status).toBe(200);
    const addresses = addressesOf(await res.text());
    expect(addresses[0]).toBe(EDGE_B);
    const s = await row(t, subId);
    expect(s.lastRender).toMatchObject({
      primaryEdgeId: edgeB,
      country: 'IR',
      primaryTier: 1,
    });
    // The blocked edge is at most the backup (nothing else is left for it).
    if (s.lastRender?.backupEdgeId) {
      expect(s.lastRender.backupEdgeId).toBe(edgeA);
      expect(s.lastRender.backupTier).toBe(2);
    }
    // The body is cached under the member's stored country.
    const entries = JSON.parse(s.subCache!) as Array<{ region?: string; render?: unknown }>;
    expect(entries[0]).toMatchObject({ region: 'IR', render: { primaryEdgeId: edgeB } });
  });

  test('a body shaped for a stored country never names it (a mirror is this body in a public bucket)', async () => {
    const { t } = await world();
    const res = await fetchAs(t, 'v2rayNG/1.9.0');
    expect(res.status).toBe(200);
    const lines = proxyLines(await res.text());
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) {
      const text = decodeURIComponent(line);
      expect(text).not.toMatch(/\bIR\b/);
      expect(text).not.toMatch(/Iran/i);
    }
  });

  test('steer off: the same member gets the edge their seed points at, as before', async () => {
    const { t, subId, edgeA } = await world({ steer: false });
    const res = await fetchAs(t, 'v2rayNG/1.9.0');
    expect(addressesOf(await res.text())[0]).toBe(EDGE_A);
    const s = await row(t, subId);
    expect(s.lastRender).toMatchObject({ primaryEdgeId: edgeA, country: 'IR' });
    expect(s.lastRender?.primaryTier).toBeUndefined();
  });

  test('a transient reading never steers and is stored nowhere (detection off, Automatic)', async () => {
    const { t, subId, edgeA } = await world({ choice: null });
    const res = await fetchAs(t, 'v2rayNG/1.9.0', 'IR');
    expect(addressesOf(await res.text())[0]).toBe(EDGE_A);
    const s = await row(t, subId);
    expect(s.lastRender?.primaryEdgeId).toBe(edgeA);
    expect(s.lastRender?.country).toBeUndefined();
    expect(s.lastRender?.primaryTier).toBeUndefined();
    expect(s.regionSeenCountry).toBeUndefined();
    expect(JSON.stringify(s)).not.toContain('"IR"');
  });

  test('a cache hit records the snapshot of the body it serves (two apps alternating)', async () => {
    const { t, subId } = await world();
    await fetchAs(t, 'v2rayNG/1.9.0');
    expect((await row(t, subId)).lastRender?.family).toBe('v2rayng');
    await fetchAs(t, 'Hiddify/2.0');
    const hiddify = (await row(t, subId)).lastRender?.family;
    expect(hiddify).not.toBe('v2rayng');
    // A hit for the first app: the snapshot follows the body served, not the last miss.
    await fetchAs(t, 'v2rayNG/1.9.0');
    expect((await row(t, subId)).lastRender?.family).toBe('v2rayng');
  });

  test('"Somewhere else" strips the snapshot country with every other copy', async () => {
    const { t, subId, userId, edgeB } = await world();
    await fetchAs(t, 'v2rayNG/1.9.0');
    expect((await row(t, subId)).lastRender?.country).toBe('IR');
    await t.mutation(internal.memberCountry.setChoice, { userId, region: 'ZZ' });
    const s = await row(t, subId);
    expect(s.lastRender?.primaryEdgeId).toBe(edgeB);
    expect(s.lastRender?.country).toBeUndefined();
    expect(s.lastRender?.primaryTier).toBeUndefined();
    expect(s.lastRender?.backupTier).toBeUndefined();
  });

  test('a snapshot naming a country that is no longer stored keeps only its plain facts', async () => {
    const { t, subId, userId, edgeB } = await world();
    await t.mutation(internal.memberCountry.setChoice, { userId, region: 'ZZ' });
    await t.mutation(internal.subscriptions.markDelivered, {
      subscriptionId: subId,
      contentAt: Date.now(),
      renderedEpoch: 1,
      render: {
        epoch: 1,
        family: 'other',
        listenerKeys: ['a1'],
        primaryEdgeId: edgeB,
        country: 'IR',
        primaryTier: 1,
      },
    });
    const s = await row(t, subId);
    expect(s.lastRender).toMatchObject({ primaryEdgeId: edgeB, family: 'other' });
    expect(s.lastRender?.country).toBeUndefined();
    expect(s.lastRender?.primaryTier).toBeUndefined();
  });

  test('turning it on or off moves every origin\u2019s epoch and starts the settle clock; a re-save does not', async () => {
    vi.useFakeTimers();
    try {
      const { t, relayId } = await world({ steer: false });
      const epoch = async () => (await t.run((ctx) => ctx.db.get(relayId)))!.publicationEpoch;
      const since = () =>
        t.run((ctx) =>
          ctx.db
            .query('appState')
            .withIndex('by_key', (q) => q.eq('key', 'delivery:steerSince'))
            .unique(),
        );
      const save = async (on: boolean) => {
        await t.mutation(internal.appSettings.setMany, {
          entries: [{ key: 'delivery.country.steer', value: JSON.stringify(on) }],
        });
        await t.finishAllScheduledFunctions(vi.runAllTimers);
      };
      const e0 = await epoch();
      await save(true);
      expect(await epoch()).toBe(e0 + 1);
      expect(await since()).not.toBeNull();
      await save(true);
      expect(await epoch()).toBe(e0 + 1);
      await save(false);
      expect(await epoch()).toBe(e0 + 2);
      expect(await since()).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  test('a mirror without a choice puts edges blocked in any listed country last', async () => {
    const { t, subId } = await world({ choice: null });
    const d = await t.query(internal.edgeRender.decideForSubscription, {
      subscriptionId: subId,
      family: 'other',
    });
    expect(d.kind === 'render' && d.context.storedEdgeCountry).toBe(null);
    expect(d.kind === 'render' && d.context.storedAvoidBlockedIn).toContain('IR');
  });

  test("a mirror is steered by the member's own choice only, never by a guess", async () => {
    const { t, subId, userId } = await world();
    const decide = () =>
      t.query(internal.edgeRender.decideForSubscription, {
        subscriptionId: subId,
        family: 'other',
      });
    let d = await decide();
    expect(d.kind === 'render' && d.context.storedEdgeCountry).toBe('IR');
    // Automatic with a stored guess: the mirror is not steered.
    await t.mutation(internal.memberCountry.setChoice, { userId, region: null });
    await t.run(async (ctx) => {
      await upsertSettingRow(ctx, 'delivery.country.detect', 'true');
      await ctx.db.patch(subId, { regionSeenCountry: 'IR', regionSeenAt: Date.now() });
    });
    d = await decide();
    expect(d.kind === 'render' && d.context.storedEdgeCountry).toBe(null);
  });
});
