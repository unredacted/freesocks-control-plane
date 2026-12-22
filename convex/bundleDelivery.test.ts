/// <reference types="vite/client" />
/**
 * A key of a bundle mode ("Automatic", docs/auto-mode-design.md) through the
 * fronted route: the panel body carries every group's Hosts, the pinner cuts it
 * into one slice per mode, each slice is rendered at its own node, and a link
 * list comes back with both modes' edges (and no origin). Also the pure parts:
 * the slicing, the merge, the bundle modes of a key, and the key counts.
 *
 * One backend, two nodes: `node-ws` (WebSocket behind two L7 fronts, mode
 * `freedom-ws`) and `node-r` (REALITY behind one L4 edge, `freedom-reality`).
 * Fixtures use RFC 5737 addresses and `*.example` names only.
 */
import { withBodies } from './lib/subscriptionBodies.testing';
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { upsertSettingRow } from './appSettings';
import { CENSORED_COUNTRIES_KEY } from './lib/censoredCountries';
import { qualificationBinding } from './lib/edges/frontCheck/binding';
import { decodeBase64Loose, encodeBase64 } from './lib/edges/render/base64';
import {
  insertPanelServer,
  realityListener,
  registerRelay,
  wsListener,
} from './lib/edges/testing/fixtures';
import YAML from 'yaml';
import { AUTO_GROUP_NAME } from '../src/shared/entryNames';
import { mergeBundleBodies } from './lib/bundleMerge';
import { entryNamesOf } from './lib/memberEntryNames';
import { __setS3SendForTests, type S3Op } from './storage';
import { pinBundleSlices } from './lib/nodePinning';
import { bundleModesOf, bundleUnavailableOf } from './lib/bundleDelivery';
import { nodeKeyBuckets } from './lib/nodeKeyCounts';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;

const UUID = '11111111-2222-4333-8444-555555555555';
const SQUAD_WS = '33333333-3333-4333-8333-333333333333';
const SQUAD_R = '44444444-4444-4444-8444-444444444444';
const SQUAD_P = '55555555-5555-4555-8555-555555555555';
const WS_ORIGIN = '203.0.113.20';
const R_ORIGIN = '203.0.113.30';
/**
 * A VMess line (its address inside base64 JSON) at another part's node: no
 * listener speaks it, so a part's render keeps it, and only the bundle check
 * reads the address inside it.
 */
const vmessAt = (add: string) =>
  `vmess://${encodeBase64(JSON.stringify({ v: '2', ps: 'note', add, port: '443', id: 'x' }))}`;
const FRONTS = ['front-a.example', 'front-b.example'];
const L4_EDGE = '198.51.100.7';

const wsLink = (tag = 'node-ws-relay-w') =>
  `vless://${UUID}@${WS_ORIGIN}:443?encryption=none&security=tls&sni=ws.example&fp=chrome&type=ws&path=%2Fws&host=ws.example#${encodeURIComponent(tag)}`;
const rLink = (tag = 'node-r-relay-a') =>
  `vless://${UUID}@${L4_EDGE}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=a.example&fp=chrome&pbk=PUBKEY&sid=abcd&type=tcp#${encodeURIComponent(tag)}`;

// --- pure parts --------------------------------------------------------------------------------

describe('pinBundleSlices', () => {
  const body = [wsLink(), rLink(), rLink('node-r2-relay-a')].join('\n');
  const modesOf: Record<string, string[]> = {
    'node-ws': ['freedom-ws'],
    'node-r': ['freedom-reality'],
    'node-r2': ['freedom-reality'],
  };
  const nodeModes = (n: string) => modesOf[n] ?? [];

  test('one node per mode, in the given order, each slice only that node', () => {
    const slices = pinBundleSlices(body, 'key', ['freedom-ws', 'freedom-reality'], nodeModes);
    expect(slices.map((s) => [s.mode, s.node.startsWith('node-r') ? 'node-r*' : s.node])).toEqual([
      ['freedom-ws', 'node-ws'],
      ['freedom-reality', 'node-r*'],
    ]);
    expect(slices[0]!.content).toBe(wsLink());
    expect(slices[1]!.content.split('\n')).toHaveLength(1);
  });

  test('a mode no node in the body serves gets no slice; a node serving two modes, one slice', () => {
    expect(
      pinBundleSlices(wsLink(), 'key', ['freedom-ws', 'freedom-reality'], nodeModes).map(
        (s) => s.mode,
      ),
    ).toEqual(['freedom-ws']);
    const both = (n: string) => (n === 'node-ws' ? ['freedom-ws', 'freedom-reality'] : []);
    expect(
      pinBundleSlices(wsLink(), 'key', ['freedom-ws', 'freedom-reality'], both).map((s) => s.node),
    ).toEqual(['node-ws']);
  });

  test('servable narrows each pick; nothing allowed, no slice', () => {
    const slices = pinBundleSlices(
      body,
      'key',
      ['freedom-ws', 'freedom-reality'],
      nodeModes,
      undefined,
      (n) => n !== 'node-r' && n !== 'node-r2',
    );
    expect(slices.map((s) => s.mode)).toEqual(['freedom-ws']);
  });
});

describe('mergeBundleBodies', () => {
  test('link lists: every slice in order, a repeated name tagged with its mode', () => {
    const a = `${wsLink('🇨🇦 Port via CDN 1')}\n${wsLink('🇨🇦 Port via Town')}`;
    const b = rLink('🇨🇦 Port via Town');
    const out = mergeBundleBodies([
      { mode: 'freedom-ws', content: a },
      { mode: 'freedom-xhttp', content: b },
    ]);
    expect(out.merged).toBe(true);
    const names = out.content.split('\n').map((l) => decodeURIComponent(l.split('#')[1]!));
    expect(names).toEqual(['🇨🇦 Port via CDN 1', '🇨🇦 Port via Town', '🇨🇦 Port via Town · XHTTP']);
  });

  test('base64-wrapped when the first slice was', () => {
    const out = mergeBundleBodies([
      { mode: 'freedom-ws', content: encodeBase64(wsLink('a')) },
      { mode: 'freedom-reality', content: rLink('b') },
    ]);
    expect(decodeBase64Loose(out.content)!.split('\n')).toEqual([wsLink('a'), rLink('b')]);
  });

  test('slices of different formats: the first slice alone, not merged', () => {
    const yaml = 'proxies:\n  - name: a\n';
    expect(
      mergeBundleBodies([
        { mode: 'freedom-ws', content: yaml },
        { mode: 'freedom-reality', content: rLink() },
      ]),
    ).toEqual({ content: yaml, merged: false });
  });
});

describe('nodeKeyBuckets', () => {
  test('a bundle key counts on every node it is pinned to, once each', () => {
    const row = {
      state: 'active' as const,
      backendServerId: 'srv' as Id<'backendServers'>,
      backendPlacement: SQUAD_WS,
      pinnedNode: 'node-ws',
      bundlePins: [
        { mode: 'freedom-reality', placement: SQUAD_R, node: 'node-r' },
        { mode: 'freedom-reality', placement: SQUAD_R, node: 'node-r' },
      ],
    };
    expect(nodeKeyBuckets(row)).toEqual([`srv|${SQUAD_WS}|node-ws`, `srv|${SQUAD_R}|node-r`]);
    // No main pin: on no node at all.
    expect(nodeKeyBuckets({ ...row, pinnedNode: undefined })).toEqual([]);
  });
});

// --- the world ---------------------------------------------------------------------------------

function stubPanel(body: () => string) {
  const panel = { fetches: 0 };
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => {
      panel.fetches += 1;
      return new Response(body(), { status: 200, headers: { 'content-type': 'text/plain' } });
    }),
  );
  return panel;
}

async function proveFront(t: T, edgeId: Id<'edges'>, hostname: string) {
  await t.run(async (ctx) => {
    const edge = (await ctx.db.get(edgeId))!;
    const listener = (await ctx.db.get(edge.listenerId))!;
    const intent = {
      hostname,
      zoneId: 'z'.repeat(32),
      zoneName: 'example',
      originTransport: listener.originTransport!,
      originPort: listener.originPort,
      zoneSslMode: 'full',
      templateHash: 'h1',
      templateParams: {},
    };
    const now = Date.now();
    await ctx.db.patch(edgeId, {
      layer: 'l7',
      addresses: { hostname },
      provisionIntent: JSON.stringify(intent),
      frontQualification: {
        ok: true,
        checkedAt: now,
        expiresAt: now + 3_600_000,
        binding: qualificationBinding({
          listener,
          intent,
          params: listener.transportParams ?? {},
        }) as NonNullable<Doc<'edges'>['frontQualification']>['binding'],
      },
    });
  });
}

async function liveNode(t: T, sid: Id<'backendServers'>, name: string, mode: string) {
  await t.run((ctx) => {
    const now = Date.now();
    return ctx.db.insert('panelNodeIntents', {
      backendServerId: sid,
      name,
      label: name,
      mode,
      contractVersion: 2,
      generation: 1,
      desiredHash: 'h',
      state: 'ready',
      observed: {
        management: { address: '192.0.2.10', port: 2222 },
        publicIps: { v4: name === 'node-ws' ? WS_ORIGIN : R_ORIGIN },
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
      registeredAt: now,
      updatedAt: now,
    });
  });
}

/**
 * A bundle key in the WebSocket group (main) and the REALITY group. `noL4`:
 * the REALITY node's edge is never adopted, so its slice cannot be served.
 * `trusted`: every edge on the trusted lane and every account trusted, so
 * first exposures are recorded (convex/edgeTrust.ts).
 */
async function seed(
  o: { extras?: string[]; noL4?: boolean; trusted?: boolean; mirror?: boolean } = {},
) {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  const ws = await registerRelay(t, {
    slug: 'node-ws',
    nodeName: 'node-ws',
    originAddress: WS_ORIGIN,
    listeners: [wsListener()],
  });
  const r = await registerRelay(t, {
    slug: 'node-r',
    nodeName: 'node-r',
    originAddress: R_ORIGIN,
    listeners: [realityListener({ tlsNames: ['a.example'] })],
  });
  await t.mutation(internal.seed.seedConnectionModes, {});
  await liveNode(t, serverId, 'node-ws', 'freedom-ws');
  await liveNode(t, serverId, 'node-r', 'freedom-reality');
  const subId = await t.run(async (ctx) => {
    for (const [modeSlug, squad] of [
      ['freedom-ws', SQUAD_WS],
      ['freedom-reality', SQUAD_R],
      ['privacy-reality', SQUAD_P],
    ] as const)
      await ctx.db.insert('modePlacements', {
        modeSlug,
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: [squad] }),
        updatedAt: Date.now(),
      });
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
      connectionModeId: 'freedom-auto',
      updatedAt: Date.now(),
    });
    const subId = await ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendUserId: 'uuid-1',
      backendShortId: 'short-1',
      backendServerId: serverId,
      subscriptionUrl: 'https://panel.example/sub/short-1',
      subscriptionMirrors: o.mirror
        ? [
            {
              provider: 'p1',
              publicUrl: 'https://mirror.example/mirrors/m1',
              objectPath: 'mirrors/m1',
              status: 'ok',
            },
          ]
        : [],
      subToken: 'tok_one',
      backendPlacement: SQUAD_WS,
      backendExtraPlacements: o.extras ?? [SQUAD_R],
      state: 'active',
      updatedAt: Date.now(),
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
    if (o.mirror)
      await ctx.db.insert('mirrorProviders', {
        name: 'p1',
        endpoint: 'https://s3.invalid',
        bucket: 'b',
        publicUrl: 'https://mirror.example',
        region: 'auto',
        accessKeyId: 'ak',
        secretAccessKey: 'sk',
        isActive: true,
        priority: 0,
        updatedAt: Date.now(),
      });
    await upsertSettingRow(ctx, 'edge.render.enabled', 'true');
    return subId;
  });
  for (const [i, host] of FRONTS.entries()) {
    const e = await t.mutation(internal.relays.adoptEdge, {
      relayId: ws.relayId,
      listenerId: ws.listenerId,
      ipv4: `198.51.100.${i + 1}`,
      publish: true,
      verified: true,
    });
    await proveFront(t, e.edgeId as Id<'edges'>, host);
  }
  const l4 = o.noL4
    ? null
    : await t.mutation(internal.relays.adoptEdge, {
        relayId: r.relayId,
        listenerId: r.listenerId,
        ipv4: L4_EDGE,
        publish: true,
        verified: true,
      });
  if (o.trusted)
    await t.run(async (ctx) => {
      for (const e of await ctx.db.query('edges').collect())
        await ctx.db.patch(e._id, { lane: 'trusted' });
      await upsertSettingRow(ctx, 'edge.trust.promoteAfterDays', '0');
    });
  return {
    t,
    serverId,
    subId,
    rRelay: r.relayId,
    l4Edge: (l4?.edgeId ?? null) as Id<'edges'> | null,
  };
}

/** The edges whose first exposure was recorded for anyone. */
const exposed = (t: T) =>
  t.run(async (ctx) => (await ctx.db.query('edgeExposures').collect()).map((x) => x.edgeId));

function clashBody(): string {
  return [
    'proxies:',
    `  - {name: node-ws-relay-w, type: vless, server: ${WS_ORIGIN}, port: 443, uuid: ${UUID}, tls: true, servername: ws.example, network: ws, ws-opts: {path: /ws, headers: {Host: ws.example}}}`,
    `  - {name: node-r-relay-a, type: vless, server: ${L4_EDGE}, port: 443, uuid: ${UUID}, tls: true, servername: a.example, network: tcp, flow: xtls-rprx-vision, reality-opts: {public-key: PUBKEY, short-id: abcd}}`,
    'proxy-groups:',
    '  - {name: proxy, type: select, proxies: [node-ws-relay-w, node-r-relay-a]}',
    'rules: [MATCH,proxy]',
  ].join('\n');
}

function singboxBody(): string {
  return JSON.stringify({
    outbounds: [
      { type: 'selector', tag: 'proxy', outbounds: ['node-ws-relay-w', 'node-r-relay-a'] },
      {
        type: 'vless',
        tag: 'node-ws-relay-w',
        server: WS_ORIGIN,
        server_port: 443,
        uuid: UUID,
        tls: { enabled: true, server_name: 'ws.example' },
        transport: { type: 'ws', path: '/ws', headers: { Host: 'ws.example' } },
      },
      {
        type: 'vless',
        tag: 'node-r-relay-a',
        server: L4_EDGE,
        server_port: 443,
        uuid: UUID,
        flow: 'xtls-rprx-vision',
        tls: {
          enabled: true,
          server_name: 'a.example',
          reality: { enabled: true, public_key: 'PUBKEY', short_id: 'abcd' },
        },
      },
      { type: 'direct', tag: 'direct' },
    ],
    route: { final: 'proxy' },
  });
}

/** The panel's body for an app, by User-Agent (as Remnawave formats it). */
function bodyByUa(init?: RequestInit): string {
  const ua = new Headers(init?.headers).get('user-agent') ?? '';
  if (/mihomo|clash/i.test(ua)) return clashBody();
  if (/sing-box|SFA/i.test(ua)) return singboxBody();
  return [wsLink(), rLink()].join('\n');
}

const get = (t: T, ua: string) => t.fetch('/api/v1/sub/tok_one', { headers: { 'user-agent': ua } });
const row = (t: T, subId: Id<'subscriptions'>) =>
  t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(subId)));
const textOf = (body: string) => decodeBase64Loose(body.trim()) ?? body;

beforeEach(() => {
  vi.stubEnv('DEV_MOCK_BACKEND', '');
  vi.stubEnv('ENVIRONMENT', 'production');
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe('bundleModesOf', () => {
  test("a key in groups of two modes: its modes, the main group's first", async () => {
    const { t, subId } = await seed();
    const sub = (await t.run((ctx) => ctx.db.get(subId)))!;
    expect(await t.run((ctx) => bundleModesOf(ctx.db, sub))).toEqual([
      'freedom-ws',
      'freedom-reality',
    ]);
    // One group only, or a group of no mode: not a bundle key.
    expect(
      await t.run((ctx) => bundleModesOf(ctx.db, { ...sub, backendExtraPlacements: [] })),
    ).toBeNull();
    expect(
      await t.run((ctx) =>
        bundleModesOf(ctx.db, { ...sub, backendExtraPlacements: ['not-a-group'] }),
      ),
    ).toBeNull();
  });
});

describe('the fronted route for a bundle key', () => {
  test("a link list with both modes' edges, no origin, every pin recorded, cached", async () => {
    const panel = stubPanel(() => [wsLink(), rLink()].join('\n'));
    const { t, subId } = await seed();
    const res = await get(t, 'v2rayNG/1.9.0');
    expect(res.status).toBe(200);
    const body = textOf(await res.text());
    for (const mark of [...FRONTS, L4_EDGE])
      expect({ mark, has: body.includes(mark) }).toEqual({ mark, has: true });
    for (const origin of [WS_ORIGIN, R_ORIGIN]) expect(body.includes(origin)).toBe(false);
    const after = await row(t, subId);
    expect(after).toMatchObject({
      pinnedNode: 'node-ws',
      bundlePins: [{ mode: 'freedom-reality', placement: SQUAD_R, node: 'node-r' }],
    });
    // A whole body of two nodes is cached, under both nodes' tokens: the
    // next fetch is answered without the panel.
    expect(after?.subCache).toBeDefined();
    const fetches = panel.fetches;
    expect((await get(t, 'v2rayNG/1.9.0')).status).toBe(200);
    expect(panel.fetches).toBe(fetches);
  });

  test('every entry names its method in every format, and the account view names them alike', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async (_input: string | URL, init?: RequestInit) =>
          new Response(bodyByUa(init), { status: 200, headers: { 'content-type': 'text/plain' } }),
      ),
    );
    const { t, subId } = await seed();
    for (const ua of ['v2rayNG/1.9.0', 'clash-verge/v1.7.0', 'SFA/1.14.0 (sing-box 1.14.0)']) {
      const res = await get(t, ua);
      expect(res.status).toBe(200);
      const body = await res.text();
      const { entries } = entryNamesOf(body);
      expect(entries.length).toBeGreaterThan(1);
      const methods = entries.map((e) => /^.+ · (WebSocket|REALITY)$/.exec(e)?.[1]);
      expect({ ua, methods: [...new Set(methods)] }).toEqual({
        ua,
        methods: ['WebSocket', 'REALITY'],
      });
      expect(textOf(body)).not.toMatch(/node-(ws|r)/);
      expect((await row(t, subId))?.lastRender?.method).toBe('WebSocket');
      const view = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
      expect(view.known).toBe(true);
      expect(view.connections.length).toBeGreaterThan(0);
      for (const c of view.connections) expect(entries).toContain(c.label);
    }
    // A body from before the names carried the method is listed as its app shows it.
    await t.run(async (ctx) => {
      const { method, ...rest } = (await ctx.db.get(subId))!.lastRender!;
      void method;
      await ctx.db.patch(subId, { lastRender: rest });
    });
    const old = (await t.query(internal.edgeRender.memberView, { subscriptionId: subId }))!;
    for (const c of old.connections) expect(c.label).not.toContain('WebSocket');
  });

  test("the other mode's place moving misses the cache", async () => {
    const panel = stubPanel(() => [wsLink(), rLink()].join('\n'));
    const { t, rRelay } = await seed();
    expect((await get(t, 'v2rayNG/1.9.0')).status).toBe(200);
    const fetches = panel.fetches;
    // Only the REALITY node's origin moves: the main node's token is the same.
    await t.run(async (ctx) => {
      const relay = (await ctx.db.get(rRelay))!;
      await ctx.db.patch(rRelay, { publicationEpoch: relay.publicationEpoch + 1 });
    });
    expect((await get(t, 'v2rayNG/1.9.0')).status).toBe(200);
    expect(panel.fetches).toBe(fetches + 1);
  });

  test("a merged body records every slice's edges as exposed", async () => {
    vi.stubEnv('EDGE_MARK_PEPPER', 'pepper');
    stubPanel(() => [wsLink(), rLink()].join('\n'));
    const { t, l4Edge } = await seed({ trusted: true });
    const res = await get(t, 'v2rayNG/1.9.0');
    expect(res.status).toBe(200);
    expect(textOf(await res.text()).includes(L4_EDGE)).toBe(true);
    expect(await exposed(t)).toContain(l4Edge);
  });

  test("a Clash body merged: both modes' edges, one fallback over a group per mode, exposed", async () => {
    vi.stubEnv('EDGE_MARK_PEPPER', 'pepper');
    stubPanel(() => clashBody());
    const { t, l4Edge } = await seed({ trusted: true });
    const res = await get(t, 'clash-verge/v1.7.0');
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(FRONTS.some((f) => body.includes(f))).toBe(true);
    expect(body.includes(L4_EDGE)).toBe(true);
    for (const origin of [WS_ORIGIN, R_ORIGIN]) expect(body.includes(origin)).toBe(false);
    const doc = YAML.parse(body) as {
      'proxy-groups': { name: string; type: string; proxies: string[] }[];
    };
    const top = doc['proxy-groups'].find((g) => g.name === AUTO_GROUP_NAME)!;
    expect(top.type).toBe('fallback');
    expect(top.proxies).toHaveLength(2);
    expect(await exposed(t)).toContain(l4Edge);
  });

  test('a body short of a mode is not cached either: the mode can come back', async () => {
    stubPanel(() => [wsLink(), rLink()].join('\n'));
    const { t, subId } = await seed({ noL4: true });
    const res = await get(t, 'v2rayNG/1.9.0');
    expect(res.status).toBe(200);
    const body = textOf(await res.text());
    expect(FRONTS.some((f) => body.includes(f))).toBe(true);
    for (const mark of [L4_EDGE, R_ORIGIN]) expect(body.includes(mark)).toBe(false);
    expect((await row(t, subId))?.subCache).toBeUndefined();
  });

  test('a merged body that names a node of another part is refused', async () => {
    stubPanel(() =>
      [
        wsLink(),
        rLink(),
        vmessAt(R_ORIGIN),
        `vless://${UUID}@${L4_EDGE}:443?security=reality&sni=a.example&pbk=P&sid=ab&type=tcp&spx=${WS_ORIGIN}#node-r-relay-b`,
      ].join('\n'),
    );
    const { t } = await seed();
    // The REALITY part is refused on its own (it names the WS origin); the
    // WS part's VMess line names the REALITY origin: the whole body is refused.
    const res = await get(t, 'v2rayNG/1.9.0');
    expect(res.status).toBe(503);
  });

  test("a mirror carries both modes in every format, and records both modes' pins", async () => {
    const puts: Array<Extract<S3Op, { kind: 'put' }>> = [];
    __setS3SendForTests(async (_p, op) => {
      if (op.kind === 'put') puts.push(op);
    });
    try {
      vi.stubGlobal(
        'fetch',
        vi.fn(
          async (_input: string | URL, init?: RequestInit) =>
            new Response(bodyByUa(init), {
              status: 200,
              headers: { 'content-type': 'text/plain' },
            }),
        ),
      );
      const { t, subId } = await seed({ mirror: true });
      await t.action(internal.storage.refreshMirrorsForSubscription, { subscriptionId: subId });
      const written = new Map(puts.map((p) => [p.key, p.body]));
      expect([...written.keys()].sort()).toEqual([
        'mirrors/m1',
        'mirrors/m1.json',
        'mirrors/m1.yaml',
      ]);
      for (const [key, raw] of written) {
        const body = textOf(raw);
        expect({ key, l4: body.includes(L4_EDGE) }).toEqual({ key, l4: true });
        expect({ key, front: FRONTS.some((f) => body.includes(f)) }).toEqual({ key, front: true });
        for (const origin of [WS_ORIGIN, R_ORIGIN])
          expect({ key, origin, has: body.includes(origin) }).toEqual({ key, origin, has: false });
      }
      const sb = JSON.parse(written.get('mirrors/m1.json')!) as {
        outbounds: { tag: string; type: string }[];
      };
      expect(sb.outbounds.find((o) => o.tag === AUTO_GROUP_NAME)?.type).toBe('urltest');
      expect(await row(t, subId)).toMatchObject({
        pinnedNode: 'node-ws',
        bundlePins: [{ mode: 'freedom-reality', node: 'node-r' }],
      });
    } finally {
      __setS3SendForTests(null);
    }
  });

  test('"Switch server" moves every mode: the other modes\' nodes are kept out next', async () => {
    stubPanel(() => [wsLink(), rLink()].join('\n'));
    const { t, subId, serverId } = await seed();
    expect((await get(t, 'v2rayNG/1.9.0')).status).toBe(200);
    await t.mutation(internal.subscriptions.rotateNodePin, { subscriptionId: subId });
    const after = await row(t, subId);
    expect(after).toMatchObject({ excludeNode: 'node-ws', excludeBundleNodes: ['node-r'] });
    expect(after?.bundlePins).toBeUndefined();
    const rules = await t.query(internal.freedomDelivery.pinRules, {
      backendServerId: serverId,
      backendShortId: 'short-1',
    });
    expect(rules.bundle?.exclude).toEqual(['node-r']);
  });

  test('the modes no node serves right now are named for the account page', async () => {
    stubPanel(() => wsLink());
    const { t, subId } = await seed();
    const unavailable = () =>
      t.run(async (ctx) => bundleUnavailableOf(ctx.db, (await ctx.db.get(subId))!));
    expect(await unavailable()).toEqual([]);
    await t.run(async (ctx) => {
      const r = (await ctx.db.query('panelNodeIntents').collect()).find(
        (i) => i.name === 'node-r',
      )!;
      await ctx.db.patch(r._id, { maintenance: { id: 'm1', reason: 'test', since: Date.now() } });
    });
    expect(await unavailable()).toEqual(['freedom-reality']);
  });

  test("a mirror whose surviving part names a refused part's node is the stub", async () => {
    const puts: Array<Extract<S3Op, { kind: 'put' }>> = [];
    __setS3SendForTests(async (_p, op) => {
      if (op.kind === 'put') puts.push(op);
    });
    try {
      // The REALITY part names its own origin (refused); the WebSocket part
      // keeps the same VMess line and would pass its own check.
      vi.stubGlobal(
        'fetch',
        vi.fn(
          async () =>
            new Response([wsLink(), rLink(), vmessAt(R_ORIGIN)].join('\n'), {
              status: 200,
              headers: { 'content-type': 'text/plain' },
            }),
        ),
      );
      const { t, subId } = await seed({ mirror: true });
      await t.action(internal.storage.refreshMirrorsForSubscription, { subscriptionId: subId });
      const links = puts.find((p) => p.key === 'mirrors/m1');
      expect(links).toBeDefined();
      const body = textOf(links!.body);
      expect(body.includes(R_ORIGIN)).toBe(false);
      expect(FRONTS.some((f) => body.includes(f))).toBe(false);
    } finally {
      __setS3SendForTests(null);
    }
  });

  test('a body with a part shaped by an inferred country is not cached', async () => {
    vi.stubEnv('CF_FRONTED', 'true');
    stubPanel(() => [wsLink(), rLink()].join('\n'));
    const { t, subId } = await seed();
    await t.run(async (ctx) => {
      await upsertSettingRow(
        ctx,
        CENSORED_COUNTRIES_KEY,
        JSON.stringify([{ code: 'IR', checkEdges: true, checkNamesInside: false }]),
      );
      await upsertSettingRow(ctx, 'delivery.country.detect', 'false');
      // Only the REALITY place judges names per country.
      for (const l of await ctx.db.query('relayListeners').collect())
        if (l.security === 'reality')
          await ctx.db.patch(l._id, {
            sniPick: 'hrw1',
            tlsNames: (l.tlsNames ?? []).map((n) => ({ ...n, listedIn: ['IR'] })),
          });
    });
    const res = await t.fetch('/api/v1/sub/tok_one', {
      headers: { 'user-agent': 'v2rayNG/1.9.0', 'cf-ipcountry': 'IR' },
    });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    expect((await row(t, subId))?.subCache).toBeUndefined();
  });

  test('a plain key in one group is untouched: one node, no bundle pins', async () => {
    stubPanel(() => wsLink());
    const { t, subId } = await seed({ extras: [] });
    const res = await get(t, 'v2rayNG/1.9.0');
    expect(res.status).toBe(200);
    const after = await row(t, subId);
    expect(after?.pinnedNode).toBe('node-ws');
    expect(after?.bundlePins).toBeUndefined();
    // …and its body is cached as usual (the bundle key's is not).
    expect(after?.subCache).toBeDefined();
  });
});
