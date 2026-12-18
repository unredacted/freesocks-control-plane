/// <reference types="vite/client" />
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { convexTest } from 'convex-test';
import { writeFileSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import YAML from 'yaml';
import schema from '../../convex/schema';
import { makeFunctionReference } from 'convex/server';
import { mirrorFormatPath } from '../../src/shared/mirrorFormats';
import { defaultRouteFaults } from '../../convex/lib/backend/subscriptionTemplates/defaultRoute';
import { clients } from './manifest';
import { assertSubscription, subscriptionEntries } from './assertions';
import { COMPAT_ENDPOINTS } from './fixture';
import { cacheBlob, setCacheBlob } from '../../convex/lib/subscriptionBodies.testing';
import { COMPAT_NODE, COMPAT_REMARK, docker, seedPanel, useTemplates } from './panel';
import { routing, sandboxed, selectProxy } from './sandbox';
import { mergeBundleBodies } from '../../convex/lib/bundleMerge';
import { AUTO_GROUP_NAME } from '../../src/shared/entryNames';
import { isKaringUserAgent, KARING_KEY_SHARE_OPTION } from '../../convex/lib/realityKeyShares';

const modules = import.meta.glob('../../convex/**/*.*s');
const t = convexTest(schema, modules);
let panel: Awaited<ReturnType<typeof seedPanel>>;
const token = 'compat_subscription_capability';

/**
 * A Karing body as the official sing-box can load it: every REALITY outbound
 * must ask for the key share (the fork's `support_x25519mlkem768`), which is
 * then taken out, since the official sing-box refuses a key it does not know.
 */
function withoutKaringKeyShare(body: string): string {
  const doc = JSON.parse(body) as { outbounds?: Record<string, unknown>[] };
  for (const o of doc.outbounds ?? []) {
    const reality = (o.tls as { reality?: Record<string, unknown> } | undefined)?.reality;
    if (!reality || reality.enabled !== true) continue;
    expect(reality[KARING_KEY_SHARE_OPTION], `${String(o.tag)}: Karing asks`).toBe(true);
    delete reality[KARING_KEY_SHARE_OPTION];
  }
  return JSON.stringify(doc);
}

beforeAll(async () => {
  panel = await seedPanel();
  await t.run(async (ctx) => {
    // Every fetch below is charged to ONE token's `subscription.fetch.token`
    // bucket (default 60/min, enforced before the cache lookup). The suite
    // issues ~50 per run and grows with the manifest, so lift the cap here;
    // a 429 would otherwise surface as a bogus format regression.
    await ctx.db.insert('appSettings', {
      key: 'ratelimit.subscription.fetch.token',
      value: JSON.stringify({ max: 100_000, windowMs: 60_000, enabled: true }),
      updatedAt: Date.now(),
    });
    const server = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'Compatibility',
      slug: 'compat',
      config: { type: 'remnawave', baseUrl: panel.cfg.baseUrl, apiToken: panel.cfg.apiToken },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: Date.now(),
    });
    const tierId = await ctx.db.insert('tiers', {
      slug: 'compat',
      name: 'Compatibility',
      backend: 'remnawave',
      monthlyTrafficGb: 1,
      deviceLimit: 0,
      trafficStrategy: 'MONTH',
      hwidLimit: 0,
      hwidEnabled: false,
      isDefaultFree: true,
      isActive: true,
      priority: 0,
      expirationDaysAfterMembershipLapse: 0,
      updatedAt: Date.now(),
    });
    const userId = await ctx.db.insert('users', {
      tierId,
      status: 'active',
      supportId: 'COMPAT',
      updatedAt: Date.now(),
    });
    const subId = await ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendServerId: server,
      backendUserId: panel.issued.backendUserId,
      backendShortId: panel.issued.backendShortId,
      subscriptionUrl: panel.issued.subscriptionUrl,
      subscriptionMirrors: [],
      subToken: token,
      state: 'active',
      updatedAt: Date.now(),
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
  });
});

/** The body as a member's app reads it (a link list may be base64-wrapped). */
function readable(body: string): string {
  const t = body.trim();
  return /^[a-z0-9]+:\/\//i.test(t) || t.startsWith('{') || /^proxies:/m.test(t)
    ? body
    : Buffer.from(t, 'base64').toString('utf8');
}

/** The panel's remark names the node and its template group the backend product; the member gets neutral names instead. */
function expectMemberNames(body: string, format: string): void {
  expect(readable(body)).not.toContain(COMPAT_NODE);
  // A direct entry (docs/servers.md "A direct node's addresses"); a link list's name is percent-encoded.
  expect(readable(body)).toMatch(/· Direct|%C2%B7%20Direct/);
  expect(readable(body)).not.toMatch(/remnawave/i);
  // The backend's selector group takes the bare site name.
  if (format === 'singbox' || format === 'mihomo') expect(readable(body)).toContain('FreeSocks');
}

async function subscription(ua: string) {
  const response = await t.fetch(`/api/v1/sub/${token}`, { headers: { 'user-agent': ua } });
  expect(response.status).toBe(200);
  expect(response.headers.get('vary')?.toLowerCase()).toBe('user-agent');
  // The panel's page URL is the key's raw panel subscription URL.
  expect(response.headers.get('profile-web-page-url')).toBeNull();
  // Every answer carries the validator an app revalidates with.
  expect(response.headers.get('etag')).toMatch(/^W\/"fs1-[A-Za-z0-9_-]{22}"$/);
  return await response.text();
}

/** Drop every cached body: the next fetch asks the panel again. */
const clearSubCache = () =>
  t.run(async (ctx) => {
    const sub = await ctx.db.query('subscriptions').first();
    await setCacheBlob(ctx.db, sub!._id, undefined);
  });

/** Revalidate with the tag the last answer carried: nothing changed, so a 304 with no body. */
async function revalidated(ua: string): Promise<void> {
  const first = await t.fetch(`/api/v1/sub/${token}`, { headers: { 'user-agent': ua } });
  const tag = first.headers.get('etag')!;
  const again = await t.fetch(`/api/v1/sub/${token}`, {
    headers: { 'user-agent': ua, 'if-none-match': tag },
  });
  expect(again.status).toBe(304);
  expect(await again.text()).toBe('');
  expect(again.headers.get('etag')).toBe(tag);
}

describe('real panel → FCP HTTP handler → client format (Convex test runtime)', () => {
  for (const client of clients.filter((c) => c.format !== 'outline')) {
    for (const ua of client.userAgents) {
      test(`${client.name}: ${ua}`, async () => {
        const body = await subscription(ua);
        assertSubscription(body, client.format, COMPAT_ENDPOINTS);
        expectMemberNames(body, client.format);
        // An immediate repeat is a fresh-cache hit for this UA and must be byte-identical.
        expect(await subscription(ua)).toBe(body);
        await revalidated(ua);
      });
    }
  }
  test('a fresh cache entry is served only to its own User-Agent', async () => {
    // The per-sub cache keeps the newest SUB_CACHE_MAX entries, newest first,
    // and a hit is a lookup by exact UA. Prime one entry per format, then
    // re-request the OLDEST (sing-box) while a links body is the newest entry:
    // a lookup that ignored the UA would hand sing-box the links body.
    const byFormat = (format: string) => clients.find((c) => c.format === format)!.userAgents[0]!;
    const singbox = byFormat('singbox');
    const first = await subscription(singbox);
    assertSubscription(first, 'singbox', COMPAT_ENDPOINTS);
    assertSubscription(await subscription(byFormat('mihomo')), 'mihomo', COMPAT_ENDPOINTS);
    assertSubscription(await subscription(byFormat('links')), 'links', COMPAT_ENDPOINTS);
    const cache = await t.run(async (ctx) =>
      cacheBlob(ctx.db, (await ctx.db.query('subscriptions').first())!._id),
    );
    expect(cache).toBeTruthy();
    expect((JSON.parse(cache!) as Array<{ ua: string }>).map((e) => e.ua)).toEqual(
      expect.arrayContaining([singbox, byFormat('mihomo'), byFormat('links')]),
    );
    const again = await subscription(singbox);
    assertSubscription(again, 'singbox', COMPAT_ENDPOINTS);
    expect(again).toBe(first);
    assertSubscription(await subscription(byFormat('mihomo')), 'mihomo', COMPAT_ENDPOINTS);
  });
  test('unknown subscription is rejected', async () => {
    expect((await t.fetch('/api/v1/sub/unknown')).status).toBe(404);
  });
  test('every catalogued User-Agent refreshes all three endpoints after an upstream Host change', async () => {
    const hosts = await panel.api('hosts');
    const host = (hosts.hosts ?? hosts).find((h: { remark: string }) => h.remark === COMPAT_REMARK);
    if (!host) throw new Error('Missing refresh fixture Host');
    const cases = clients
      .filter((c) => c.format !== 'outline')
      .flatMap((client) => client.userAgents.map((ua) => ({ ua, format: client.format })));
    // Fetch every UA before the change; the bounded cache retains the newest.
    for (const { ua, format } of cases)
      assertSubscription(await subscription(ua), format, COMPAT_ENDPOINTS);
    await panel.api('hosts', 'PATCH', { uuid: host.uuid, address: 'compat-refreshed' });
    try {
      await clearSubCache();
      const refreshed = COMPAT_ENDPOINTS.map((e) => ({
        ...e,
        server: e.port === 443 ? 'compat-refreshed' : e.server,
      }));
      for (const { ua, format } of cases) {
        const body = await subscription(ua);
        assertSubscription(body, format, refreshed);
        expect(await subscription(ua)).toBe(body);
        await revalidated(ua);
      }
    } finally {
      await panel.api('hosts', 'PATCH', { uuid: host.uuid, address: COMPAT_ENDPOINTS[0].server });
      await clearSubCache();
    }
  });
});

function stopEngine() {
  try {
    docker('exec', 'compat-client', 'pkill', '-x', 'sing-box');
  } catch {
    /* not running */
  }
  try {
    docker('exec', 'compat-client', 'pkill', '-x', 'mihomo');
  } catch {
    /* not running */
  }
}
async function startEngine(engine: 'singbox' | 'mihomo', body: string) {
  stopEngine();
  const file = engine === 'singbox' ? 'client.json' : 'client.yaml';
  writeFileSync(`.cache/compat/runtime/${file}`, body);
  const binary = engine === 'singbox' ? 'sing-box' : 'mihomo';
  const check =
    engine === 'singbox' ? ['check', '-c', `/work/${file}`] : ['-t', '-f', `/work/${file}`];
  docker('exec', 'compat-client', binary, ...check);
  docker(
    'exec',
    '-d',
    'compat-client',
    binary,
    ...(engine === 'singbox' ? ['run', '-c', `/work/${file}`] : ['-f', `/work/${file}`]),
  );
  // Poll the SOCKS listener itself, not a public website.
  for (let i = 0; i < 30; i++) {
    try {
      docker(
        'exec',
        'compat-client',
        'python3',
        '-c',
        'import socket; socket.create_connection(("127.0.0.1",1080),1).close()',
      );
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  throw new Error(`${engine}: SOCKS listener never became ready`);
}
// curl exit codes that say the tunnel dropped or never answered THIS attempt
// rather than answering wrongly: 7 could not connect, 28 timed out, 35 TLS
// handshake broke (including "Send failure: Broken pipe"), 56 receive failed.
const TRANSIENT_CURL_EXITS = new Set([7, 28, 35, 56]);
const PROBE_BACKOFF_MS = [250, 500, 1000];
const PROBE_BUDGET_MS = 15_000;

/**
 * HTTPS to a fresh nonce on the isolated origin through the engine's SOCKS
 * listener. Retried a few times on transient curl failures only.
 *
 * The listener accepting TCP (startEngine's poll) is not the engine being
 * ready to proxy. mihomo binds its listeners inside hub/executor ApplyConfig
 * before `tunnel.OnRunning()`; a connection handed to the tunnel in that window
 * completes the SOCKS handshake and is then closed by `tunnel.isHandle`, which
 * curl reports as exit 35 "Send failure: Broken pipe". sing-box starts its
 * inbounds last, so only mihomo showed this. A wrong credential or a broken
 * REALITY handshake fails every attempt, so the budget stays tight and the
 * wrong-credential test below still fails closed.
 */
async function httpsProbe() {
  const started = Date.now();
  for (let attempt = 0; ; attempt++) {
    const nonce = randomUUID();
    try {
      const result = docker(
        'exec',
        'compat-client',
        'curl',
        '--silent',
        '--show-error',
        '--fail',
        '--max-time',
        '8',
        '--noproxy',
        '',
        '--socks5-hostname',
        '127.0.0.1:1080',
        '--cacert',
        '/work/cert.pem',
        `https://compat-origin:8443/${nonce}`,
      );
      expect(JSON.parse(result)).toMatchObject({ nonce, via: 'isolated-origin' });
      return;
    } catch (error) {
      const status = (error as { status?: unknown }).status;
      const backoff = PROBE_BACKOFF_MS[attempt];
      if (
        backoff === undefined ||
        typeof status !== 'number' ||
        !TRANSIENT_CURL_EXITS.has(status) ||
        Date.now() - started > PROBE_BUDGET_MS
      )
        throw error;
      await new Promise((r) => setTimeout(r, backoff));
    }
  }
}

describe('reference engines: real panel-generated REALITY connections', () => {
  test('origin cannot be reached directly from the client network', () => {
    expect(() =>
      docker(
        'exec',
        'compat-client',
        'curl',
        '--fail',
        '--silent',
        '--max-time',
        '3',
        '--noproxy',
        '*',
        '--cacert',
        '/work/cert.pem',
        'https://compat-origin:8443/direct',
      ),
    ).toThrow();
  });
  for (const [engine, ua] of [
    ['singbox', clients[0]!.userAgents[0]!],
    ['mihomo', 'mihomo/1.19.30'],
  ] as const) {
    test(`${engine}: native config validation, REALITY, remote DNS, HTTPS and UDP DNS`, async () => {
      try {
        const body = await subscription(ua);
        expectMemberNames(body, engine);
        await startEngine(engine, body);
        await httpsProbe();
        expect(
          docker(
            'exec',
            'compat-client',
            'python3',
            '/probe.py',
            docker('exec', 'compat-proxy', 'getent', 'ahostsv4', 'compat-origin')
              .trim()
              .split(/\s+/)[0]!,
          ).trim(),
        ).toBe('UDP_DNS_OK');
      } finally {
        stopEngine();
      }
    });
  }
  for (const engine of ['singbox', 'mihomo'] as const) {
    test(`${engine}: wrong VLESS credentials cannot pass through a fallback`, async () => {
      const ua = clients.find((c) => c.format === engine)!.userAgents[0]!;
      const body = await subscription(ua);
      const config = engine === 'singbox' ? JSON.parse(body) : YAML.parse(body);
      for (const outbound of engine === 'singbox' ? config.outbounds : config.proxies)
        if (outbound.type === 'vless') outbound.uuid = randomUUID();
      try {
        await startEngine(
          engine,
          engine === 'singbox' ? JSON.stringify(config) : YAML.stringify(config),
        );
        await expect(httpsProbe()).rejects.toThrow();
      } finally {
        stopEngine();
      }
    });
  }
});

/**
 * "Automatic" (docs/auto-mode-design.md): a bundle key's body merges one slice
 * per mode (convex/lib/bundleMerge.ts). Each slice here is what the panel
 * served, behind an auto group the way FCP's renderer leaves it; the FIRST
 * mode's entries point at a closed port, so only the second mode can carry the
 * page. Left to the body's own default route, each engine must get there:
 * Mihomo through the top `fallback` over the modes' groups, sing-box through
 * the flat top `urltest` over every entry. The groups check a plain URL on the
 * origin, through the proxy (the sandbox has no Internet).
 */
describe('Automatic: the merged body fails over to the next mode in the real engines', () => {
  const CHECK_URL = 'http://compat-origin:8080/generate_204';
  type Obj = Record<string, any>;

  /** One mode's slice: the served entries (renamed and sent to `port` when given) behind an auto group the default selector leads with. */
  function slice(engine: 'singbox' | 'mihomo', body: string, o: { tag?: string; port?: number }) {
    const rename = (n: string) => (o.tag ? `${n} ${o.tag}` : n);
    if (engine === 'singbox') {
      const c = JSON.parse(body) as Obj;
      const entries = (c.outbounds as Obj[]).filter((x) => x.type === 'vless');
      const names = new Map(entries.map((e) => [e.tag as string, rename(e.tag)]));
      for (const e of entries) {
        e.tag = names.get(e.tag)!;
        if (o.port) e.server_port = o.port;
      }
      for (const g of c.outbounds as Obj[])
        if (Array.isArray(g.outbounds)) {
          g.outbounds = g.outbounds.map((m: string) => names.get(m) ?? m);
          if (g.default) g.default = names.get(g.default) ?? g.default;
        }
      c.outbounds.push({
        type: 'urltest',
        tag: AUTO_GROUP_NAME,
        outbounds: entries.map((e) => e.tag),
        url: CHECK_URL,
        interval: '1m',
        tolerance: 50,
      });
      const target = c.route?.final ?? c.outbounds[0].tag;
      const selector = (c.outbounds as Obj[]).find((x) => x.tag === target)!;
      selector.outbounds = [AUTO_GROUP_NAME, ...selector.outbounds];
      selector.default = AUTO_GROUP_NAME;
      return JSON.stringify(c);
    }
    const c = YAML.parse(body) as Obj;
    const entries = (c.proxies as Obj[]).filter((x) => x.type === 'vless');
    const names = new Map(entries.map((e) => [e.name as string, rename(e.name)]));
    for (const e of entries) {
      e.name = names.get(e.name)!;
      if (o.port) e.port = o.port;
    }
    for (const g of c['proxy-groups'] as Obj[])
      g.proxies = (g.proxies as string[]).map((m) => names.get(m) ?? m);
    const target = (c.rules as string[]).at(-1)!.split(',')[1]!.trim();
    const selector = (c['proxy-groups'] as Obj[]).find((g) => g.name === target)!;
    selector.proxies = [AUTO_GROUP_NAME, ...selector.proxies];
    c['proxy-groups'].unshift({
      name: AUTO_GROUP_NAME,
      type: 'url-test',
      proxies: entries.map((e) => e.name),
      url: CHECK_URL,
      interval: 60,
      tolerance: 50,
      lazy: true,
    });
    return YAML.stringify(c);
  }

  /** Through the body's default route, until the groups have found the live mode. */
  async function probeEventually(budgetMs: number) {
    const started = Date.now();
    let last: unknown = null;
    while (Date.now() - started < budgetMs) {
      try {
        await httpsProbe();
        return;
      } catch (error) {
        last = error;
        await new Promise((r) => setTimeout(r, 2_000));
      }
    }
    throw last;
  }

  for (const engine of ['mihomo', 'singbox'] as const) {
    test(`${engine}: the first mode's entries are dead, the page comes through the second`, async () => {
      const ua = clients.find((c) => c.format === engine)!.userAgents[0]!;
      const served = await subscription(ua);
      const merged = mergeBundleBodies([
        { mode: 'freedom-ws', content: slice(engine, served, { tag: 'dead', port: 1 }) },
        { mode: 'freedom-reality', content: slice(engine, served, {}) },
      ]);
      expect(merged.merged).toBe(true);
      // The dead mode is tried first: only failing over reaches the page.
      if (engine === 'mihomo') {
        const top = (YAML.parse(merged.content) as Obj)['proxy-groups'].find(
          (g: Obj) => g.name === AUTO_GROUP_NAME,
        );
        expect(top).toMatchObject({
          type: 'fallback',
          proxies: ['⚡ WebSocket', '⚡ REALITY'],
          url: CHECK_URL,
        });
      } else {
        const top = (JSON.parse(merged.content) as Obj).outbounds.find(
          (o: Obj) => o.tag === AUTO_GROUP_NAME,
        );
        expect(top.type).toBe('urltest');
        expect(top.outbounds.length).toBe(2 * COMPAT_ENDPOINTS.length);
        expect(top.outbounds[0]).toMatch(/ dead$/);
      }
      const config = sandboxed(engine, merged.content);
      expect(routing(engine, config)).toEqual(routing(engine, merged.content));
      try {
        await startEngine(engine, config);
        await probeEventually(60_000);
      } finally {
        stopEngine();
      }
      // The control: with every mode dead, nothing passes.
      const allDead = mergeBundleBodies([
        { mode: 'freedom-ws', content: slice(engine, served, { tag: 'dead', port: 1 }) },
        { mode: 'freedom-reality', content: slice(engine, served, { tag: 'gone', port: 2 }) },
      ]);
      try {
        await startEngine(engine, sandboxed(engine, allDead.content));
        await expect(httpsProbe()).rejects.toThrow();
      } finally {
        stopEngine();
      }
    });
  }
});

/**
 * The checks above run on test-owned templates; these run on the ones FCP
 * installs on every panel, as a member's client receives them, changed only to
 * run in the container (./sandbox.ts). The origin answers only through the
 * proxy, so reaching it proves the body's own default route (Mihomo's mode and
 * final rule, sing-box's default outbound) takes the proxy: a body that sends
 * unmatched traffic direct, as `mode: global` did, fails here.
 */
describe('the templates FCP ships: a member reaches the origin through the proxy by default', () => {
  beforeAll(async () => {
    await useTemplates(panel.api, 'shipped');
    await clearSubCache();
  });
  afterAll(async () => {
    await useTemplates(panel.api, 'fixture');
    await clearSubCache();
  });
  test('a legacy Clash core gets the app notice: Mihomo loads it, and nothing passes', async () => {
    // Any other `clash…` User-Agent gets the panel's CLASH template. Legacy
    // Clash has no VLESS, so the panel leaves this stack's one entry out and
    // FCP answers the app notice instead (convex/lib/appNotice.ts): inert
    // SOCKS5 entries named with the notice, one group every rule ends in.
    const response = await t.fetch(`/api/v1/sub/${token}`, {
      headers: { 'user-agent': 'ClashForWindows/0.20.39' },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('private, no-store');
    const body = await response.text();
    const doc = YAML.parse(body) as {
      mode?: unknown;
      proxies: Array<{ name: string; type: string; server: string }>;
    };
    expect(doc.mode).toBe('rule');
    expect(doc.proxies[0]?.name).toBe('⚠ App too old for FreeSocks');
    expect(doc.proxies.every((p) => p.type === 'socks5' && p.server === '127.0.0.1')).toBe(true);
    expect(defaultRouteFaults(body, 'FreeSocks')).toEqual([]);
    try {
      // `mihomo -t` passes on it (startEngine checks first), and it fails closed.
      await startEngine('mihomo', sandboxed('mihomo', body));
      await expect(httpsProbe()).rejects.toThrow();
    } finally {
      stopEngine();
    }
  });
  /**
   * A subscription mirror (docs/mirrors.md "Formats"): static objects, one per
   * format, rendered as the main link answers an app of that format. Each
   * format's object is imported by its own engine, as the app that reads it
   * would, and carries HTTPS through each of the three proxies. The bucket is
   * a map behind the storage seam; the panel and the engines are real.
   */
  test('a mirror: each format imports in its engine and every proxy carries HTTPS', async () => {
    // By path, not the typed API and module: this suite's typecheck stays out
    // of convex/ (the root config is stricter than convex/tsconfig.json).
    const provisionMirror = makeFunctionReference<'action'>('storage:provisionMirror');
    const clearMirrorsForUser = makeFunctionReference<'action'>('storage:clearMirrorsForUser');
    const storagePath = '../../convex/storage';
    const { __setS3SendForTests } = (await import(/* @vite-ignore */ storagePath)) as {
      __setS3SendForTests: (
        send:
          ((p: unknown, op: { kind: string; key: string; body?: string }) => Promise<void>) | null,
      ) => void;
    };
    const objects = new Map<string, string>();
    __setS3SendForTests(async (_p, op) => {
      if (op.kind === 'put') objects.set(op.key, op.body ?? '');
      else objects.delete(op.key);
    });
    const userId = await t.run(async (ctx) => {
      await ctx.db.insert('mirrorProviders', {
        name: 'compat-bucket',
        endpoint: 'https://s3.compat.invalid',
        bucket: 'compat',
        publicUrl: 'https://mirror.compat.invalid',
        region: 'auto',
        accessKeyId: 'ak',
        secretAccessKey: 'sk',
        isActive: true,
        priority: 0,
        updatedAt: Date.now(),
      });
      return (await ctx.db.query('subscriptions').first())!.userId;
    });
    try {
      const res = await t.action(provisionMirror, { userId, countryCode: null });
      expect(res).toMatchObject({ status: 'ok', formats: ['links', 'clash', 'singbox'] });
      const base = (await t.run(async (ctx) => (await ctx.db.query('subscriptions').first())!))
        .subscriptionMirrors[0]!.objectPath!;
      const links = objects.get(mirrorFormatPath(base, 'links'))!;
      assertSubscription(links, 'links', COMPAT_ENDPOINTS);
      expectMemberNames(links, 'links');
      for (const [format, engine] of [
        ['clash', 'mihomo'],
        ['singbox', 'singbox'],
      ] as const) {
        const body = objects.get(mirrorFormatPath(base, format))!;
        assertSubscription(body, engine, COMPAT_ENDPOINTS);
        expectMemberNames(body, engine);
        expect(defaultRouteFaults(body, 'FreeSocks')).toEqual([]);
        const config = sandboxed(engine, body);
        try {
          await startEngine(engine, config);
          await httpsProbe();
          for (const entry of subscriptionEntries(body, engine)) {
            await startEngine(engine, selectProxy(engine, config, entry.name));
            await httpsProbe();
          }
        } finally {
          stopEngine();
        }
      }
    } finally {
      __setS3SendForTests(null);
      await t.action(clearMirrorsForUser, { userId });
      await t.run(async (ctx) => {
        for (const p of await ctx.db.query('mirrorProviders').collect()) await ctx.db.delete(p._id);
      });
    }
  });
  for (const client of clients.filter((c) => c.format === 'singbox' || c.format === 'mihomo')) {
    for (const ua of client.userAgents) {
      const engine = client.format as 'singbox' | 'mihomo';
      test(`${client.name} (${ua}): default routing and each of three proxies carry HTTPS`, async () => {
        try {
          const body = await subscription(ua);
          assertSubscription(body, engine, COMPAT_ENDPOINTS);
          expectMemberNames(body, engine);
          expect(defaultRouteFaults(body, 'FreeSocks')).toEqual([]);
          // Karing's body asks its own sing-box fork for the REALITY key share
          // (lib/realityKeyShares.ts); the official sing-box that stands in for
          // its engine here refuses that key, so it runs the body without it.
          const runnable = isKaringUserAgent(ua) ? withoutKaringKeyShare(body) : body;
          const config = sandboxed(engine, runnable);
          expect(routing(engine, config)).toEqual(routing(engine, runnable));
          await startEngine(engine, config);
          await httpsProbe();
          for (const entry of subscriptionEntries(body, engine)) {
            // Keep the served endpoints; narrow the selector to one choice so a
            // good default cannot hide a broken secondary endpoint.
            await startEngine(engine, selectProxy(engine, config, entry.name));
            await httpsProbe();
          }
        } finally {
          stopEngine();
        }
      });
    }
  }
});

// Budget: the driver alone allows 30s (DevTools endpoint) + 30s (main window) +
// 30s per Playwright action; the container path adds image start, `bun build`,
// the daemon socket wait and Electron boot. Cold/Rosetta runners need headroom.
const SFL_KILL_AFTER_MS = 240_000;
test(
  'SFL 1.14.9 package: deep link, manual URL entry, native import and refresh',
  async () => {
    const requests: string[] = [];
    const server = createServer(async (req, res) => {
      if (req.url !== `/api/v1/sub/${token}`) {
        res.writeHead(404).end();
        return;
      }
      const ua = req.headers['user-agent'] ?? '';
      requests.push(ua);
      try {
        const response = await t.fetch(req.url, { headers: { 'user-agent': ua } });
        res.writeHead(response.status, Object.fromEntries(response.headers));
        res.end(await response.text());
      } catch {
        res.writeHead(500).end();
      }
    });
    await new Promise<void>((resolve) => server.listen(4179, '0.0.0.0', resolve));
    try {
      const executable = process.env.FCP_COMPAT_SFL_EXECUTABLE;
      // A desktop VM's own session runs the driver (scripts/compat/sfl-remote.sh),
      // with this port forwarded to the VM's loopback.
      const remote = process.env.FCP_COMPAT_SFL_REMOTE;
      const localUrl = `http://${executable || remote ? '127.0.0.1' : 'host.docker.internal'}:4179/api/v1/sub/${token}`;
      const containerName = `fcp-compat-sfl-${randomUUID().slice(0, 8)}`;
      const args = executable
        ? ['--no-env-file', 'tests/compat/sfl.ts']
        : [
            'run',
            '--rm',
            '--name',
            containerName,
            '--platform',
            'linux/amd64',
            // Docker's default profile blocks the namespace syscalls Chromium
            // needs. Keep seccomp's default-deny policy and allow sandbox setup.
            '--security-opt',
            `seccomp=${resolve('docker/compat/seccomp_profile.json')}`,
            '--add-host',
            'host.docker.internal:host-gateway',
            '-v',
            `${resolve('tests/compat')}:/repo/tests/compat:ro`,
            '-v',
            `${resolve('src/client/lib/appLinks.ts')}:/repo/src/client/lib/appLinks.ts:ro`,
            '-v',
            `${resolve('node_modules')}:/repo/node_modules:ro`,
            '-v',
            `${resolve('.cache/compat/resolved-artifacts.json')}:/repo/.cache/compat/resolved-artifacts.json:ro`,
            '-v',
            `${resolve('.cache/compat/runtime')}:/repo/.cache/compat/runtime`,
            '-v',
            `${resolve('test-results')}:/repo/test-results`,
            '-e',
            `FCP_COMPAT_SUB_URL=${localUrl}`,
            'fcp-compat-desktop:local',
            // Starts the app's own daemon (no systemd in the container), then Xvfb + the driver.
            'sfl-entrypoint',
          ];
      // Asynchronous child: the host event loop must serve the app's real HTTP fetches.
      await new Promise<void>((resolve, reject) => {
        const child = spawn(remote ?? (executable ? 'bun' : 'docker'), remote ? [] : args, {
          env: { ...process.env, FCP_COMPAT_SUB_URL: localUrl },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        const timer = setTimeout(() => {
          if (!executable && !remote) {
            try {
              execFileSync('docker', ['rm', '-f', containerName], {
                stdio: 'ignore',
                timeout: 10_000,
              });
            } catch {
              /* already stopped */
            }
          }
          child.kill('SIGKILL');
        }, SFL_KILL_AFTER_MS);
        let output = '';
        child.stdout.on('data', (chunk) => {
          output += String(chunk);
        });
        child.stderr.on('data', (chunk) => {
          output += String(chunk);
        });
        child.on('error', (error) => {
          clearTimeout(timer);
          reject(error);
        });
        child.on('close', (code) => {
          clearTimeout(timer);
          if (code === 0 && output.includes('SFL_IMPORT_REFRESH_OK')) resolve();
          else
            reject(new Error(`Packaged SFL import failed (exit ${code}): ${output.slice(-2500)}`));
        });
      });
      expect(requests.length).toBeGreaterThanOrEqual(2);
      const version = JSON.parse(readFileSync('.cache/compat/resolved-artifacts.json', 'utf8')).sfl
        .version;
      expect(requests.every((ua) => ua.startsWith(`SFL (sing-box ${version}; language `))).toBe(
        true,
      );
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  },
  SFL_KILL_AFTER_MS + 30_000,
);
