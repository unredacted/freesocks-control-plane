/// <reference types="vite/client" />
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { api as _api, internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { upsertSettingRow } from './appSettings';
import { sha256Hex } from './lib/crypto';
import { createFakeBackend, type FakeBackend } from './lib/edges/testing/fakeBackend';
import {
  FIXTURE_NODE,
  FIXTURE_ORIGIN,
  realityListener,
  seedEdgeFixture,
} from './lib/edges/testing/fixtures';
import { jsonRes, mockFetch, routeFetch, type Captured } from './lib/edges/testing/mockFetch';
import schema from './schema';

void _api;
const modules = import.meta.glob('./**/*.*s');
type T = ReturnType<typeof convexTest>;

const EDGE_A = '198.51.100.1';
const EDGE_B = '198.51.100.2';
const DIRECT = '203.0.113.77';
const GROUP = '99999999-0000-4000-8000-000000000001';
const DIRECT_GROUP = '99999999-0000-4000-8000-000000000002';
const TOKEN = 'donor-token-0001';
const CRED = '11111111-2222-4333-8444-555555555555';
const HOUR = 3_600_000;
const QS =
  'encryption=none&flow=xtls-rprx-vision&security=reality&sni=target.example&fp=chrome&pbk=PUBKEY&sid=abcd&type=tcp';
const line = (address: string, remark: string) => `vless://${CRED}@${address}:443?${QS}#${remark}`;

/** The longest wait the job itself makes (a paced call, or a read that hangs). */
const LONGEST_WAIT_MS = 10_000;

/**
 * The clock stands still but for the waits the code makes, and those take no
 * real time: how far a run gets is the same on a slow machine as on a fast one.
 */
beforeEach(() => {
  vi.useFakeTimers({ now: Date.UTC(2026, 0, 5, 12), toFake: ['Date'] });
  const real = globalThis.setTimeout;
  vi.stubGlobal('setTimeout', (fn: () => void, ms = 0) =>
    ms > 0 && ms <= LONGEST_WAIT_MS
      ? real(() => {
          vi.setSystemTime(Date.now() + ms);
          fn();
        }, 0)
      : real(fn, ms),
  );
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

/** MahsaServer's API over a list of configs; `answer` overrides the next calls. */
interface Platform {
  held: { id: number; url: string; ads_url: string; is_active: boolean; tested: boolean }[];
  calls: { method: string; path: string }[];
  answer: ((c: Captured) => Response | 'lost' | null) | null;
}

function fakePlatform() {
  const p: Platform = { held: [], calls: [], answer: null };
  let seq = 0;
  const show = (c: Platform['held'][number]) => ({
    url: c.url,
    ads_url: c.ads_url,
    hash: `hash${c.id}`,
    is_active: c.is_active,
    health_status_percent: '90',
    num_consumed: 12,
    last_xray_run: c.tested ? '2026-01-05T12:00:00Z' : null,
  });
  const handle = (c: Captured): Response | null => {
    if (new URL(c.url).hostname !== 'www.mahsaserver.com') return null;
    p.calls.push({ method: c.method, path: c.path + (c.query ?? '') });
    const forced = p.answer?.(c) ?? null;
    if (forced && forced !== 'lost') return forced;
    const lost = () => {
      throw new Error('socket closed');
    };
    if (c.headers.authorization !== `Token ${TOKEN}`) return jsonRes({ detail: 'Invalid' }, 401);
    const id = Number(/\/config\/(\w+)\/$/.exec(c.path)?.[1] ?? '');
    if (c.method === 'POST') {
      const b = c.body as { url: string; ads_url: string };
      const made = { id: ++seq, url: b.url, ads_url: b.ads_url, is_active: true, tested: true };
      p.held.push(made);
      return forced === 'lost' ? lost() : jsonRes({ id: made.id, hash: `hash${made.id}` }, 201);
    }
    const one = p.held.find((x) => x.id === id);
    if (c.method === 'PATCH') {
      if (!one) return jsonRes({}, 404);
      Object.assign(one, c.body as object);
      return jsonRes({ id, hash: `hash${id}` });
    }
    if (c.method === 'DELETE') {
      p.held = p.held.filter((x) => x.id !== id);
      return new Response(null, { status: one ? 204 : 404 });
    }
    const q = new URLSearchParams(c.query);
    const alias = q.get('alias');
    const found = p.held.filter(
      (x) => !alias || decodeURIComponent(x.url.split('#')[1]!) === alias,
    );
    return jsonRes({ count: found.length, results: found.map(show) });
  };
  return { p, handle };
}

const mode = (slug: string, fronting: 'direct' | 'edge-l4', groupUuid: string) => ({
  slug,
  name: slug,
  shape: { transport: 'reality' as const, fronting },
  acceptProxyProtocol: false,
  tag: slug.toUpperCase().replace(/-/g, '_'),
  groupUuid,
  placement: 'bound' as const,
  family: 'none' as const,
});

function intentRow(sid: Id<'backendServers'>, name: string, modeId: string, v4: string) {
  const now = Date.now();
  return {
    backendServerId: sid,
    name,
    label: name,
    mode: modeId,
    contractVersion: 2,
    generation: 1,
    desiredHash: 'h',
    state: 'ready' as const,
    observed: {
      management: { address: '192.0.2.10', port: 2222 },
      publicIps: { v4 },
      capabilities: { caddy: false, ipv6: false },
      at: now,
    },
    settings: { originHostnameSource: 'none' as const, publishV6: false, nodePort: 2222 },
    machineRevision: 1,
    appliedRevision: 1,
    activation: { stage: 'live' as const, evidence: [] },
    delivery: {
      disposition: 'live' as const,
      acceptingAssignments: true,
      exposure: { everLive: true, hosts: [], mirrors: 0, testCredentials: 0, dns: 0 },
    },
    origin: { dns: 'none' as const },
    registeredAt: now,
    updatedAt: now,
  };
}

/** A fronted Freedom node with one edge, a direct Privacy node, a paid tier, MahsaServer set up. */
async function world(
  o: { target?: number; nodes?: ('fronted' | 'direct')[]; noEdge?: boolean; tierGb?: number } = {},
) {
  const t: T = convexTest(schema, modules);
  const fx = await seedEdgeFixture(t, {
    listeners: [realityListener({ tlsNames: ['a.example'] })],
  });
  const adopt = (ipv4: string) =>
    t.mutation(internal.relays.adoptEdge, {
      relayId: fx.relayId,
      listenerId: fx.listenerId,
      ipv4,
      publish: true,
      verified: true,
    });
  if (!o.noEdge) await adopt(EDGE_A);
  const ids = await t.run(async (ctx) => {
    await upsertSettingRow(ctx, 'edge.render.enabled', 'true');
    const now = Date.now();
    await ctx.db.insert('panelSetups', {
      backendServerId: fx.serverId,
      desired: '{}',
      desiredHash: 'fixture',
      generation: 1,
      state: 'ready',
      profileName: 'P',
      modes: [
        mode('freedom-reality', 'edge-l4', GROUP),
        mode('privacy-reality', 'direct', DIRECT_GROUP),
      ],
      templates: [],
      originDns: null,
      adopted: false,
      gateVersion: 0,
      createdAt: now,
      updatedAt: now,
    });
    return {
      fronted: await ctx.db.insert(
        'panelNodeIntents',
        intentRow(fx.serverId, FIXTURE_NODE, 'freedom-reality', FIXTURE_ORIGIN) as never,
      ),
      direct: await ctx.db.insert(
        'panelNodeIntents',
        intentRow(fx.serverId, 'node-two', 'privacy-reality', DIRECT) as never,
      ),
      tierId: await ctx.db.insert('tiers', {
        slug: 'member',
        name: 'Member',
        backend: 'remnawave',
        monthlyTrafficGb: o.tierGb ?? 0,
        deviceLimit: 5,
        hwidLimit: 5,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: false,
        isActive: true,
        priority: 1,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: now,
      }),
    };
  });
  const panel: FakeBackend = createFakeBackend();
  panel.bodyFor = () =>
    [line(EDGE_A, `${FIXTURE_NODE}-relay-a`), line(DIRECT, 'node-two-reality')].join('\n');
  const { p: platform, handle } = fakePlatform();
  const down = { panel: false, bodies: false };
  const stub = mockFetch(
    routeFetch(handle, async (c) => {
      if (down.panel) throw new Error('panel down');
      // Every subscription read hangs for as long as the provider waits, then fails.
      if (down.bodies && c.path.startsWith('/api/sub/')) {
        await new Promise((r) => setTimeout(r, 8_000));
        throw new Error('timed out');
      }
      const res = panel.handle(c);
      // As the real panel: an update answers with the user.
      return c.method === 'PATCH' && c.path === '/api/users'
        ? jsonRes({ response: panel.users[0] })
        : res;
    }),
  );
  const nodes = (o.nodes ?? ['fronted']).map((k) => ids[k] as string);
  const save = (patch: Record<string, unknown>) =>
    t.mutation(internal.configDonations.saveSettings, { platform: 'mahsaserver', ...patch });
  await save({
    token: TOKEN,
    adsUrl: 'https://t.me/name',
    tierId: ids.tierId,
    nodeIds: nodes,
    target: o.target ?? 1,
    dailyLimit: 50,
    enabled: true,
  });
  // Saving settings asks for a run of its own, and a run cut short for another:
  // wait for those, make one, and wait for what it asked for.
  const run = async () => {
    await runsDone(t);
    await t.action(internal.configDonations.run, { platform: 'mahsaserver' });
    await runsDone(t);
  };
  const rows = () => t.run((ctx) => ctx.db.query('donatedConfigs').collect());
  const view = () => t.query(internal.configDonations.view, {});
  return { t, fx, ...ids, adopt, panel, platform, down, stub, save, run, rows, view };
}

/** No run of the job is waiting or going. */
async function runsDone(t: T) {
  const busy = () =>
    t.run(async (ctx) =>
      (await ctx.db.system.query('_scheduled_functions').collect()).some(
        (j) =>
          j.name.startsWith('configDonations') &&
          (j.state.kind === 'pending' || j.state.kind === 'inProgress'),
      ),
    );
  while (await busy()) await new Promise((r) => setTimeout(r, 0));
}

const hostOf = (link: string) => new URL(link).hostname;

describe('donating', () => {
  test('makes the number asked for, each its own key and name, and settles there', async () => {
    const w = await world({ target: 3 });
    await w.run();
    expect(w.platform.held).toHaveLength(3);
    for (const c of w.platform.held) {
      expect(hostOf(c.url)).toBe(EDGE_A);
      expect(c.ads_url).toBe('t.me/name');
      expect(c.url).not.toContain('\n');
      expect(decodeURIComponent(c.url.split('#')[1]!)).toMatch(/^\S.* [0-9A-F]{8}$/);
    }
    expect(new Set(w.platform.held.map((c) => c.url.split('#')[1])).size).toBe(3);
    expect(new Set(w.panel.users.map((u) => u.username)).size).toBe(3);
    const rows = await w.rows();
    expect(rows.map((r) => r.state)).toEqual(['live', 'live', 'live']);
    expect(new Set(rows.map((r) => r.renderKey)).size).toBe(3);

    const writes = () => w.platform.calls.filter((c) => c.method !== 'GET').length;
    const before = writes();
    await w.run();
    expect(writes()).toBe(before);
    expect(w.panel.users).toHaveLength(3);
  });

  test('no member account, session, mirror or count comes of it', async () => {
    const w = await world({ target: 2 });
    await w.run();
    await w.t.run(async (ctx) => {
      expect(await ctx.db.query('users').collect()).toEqual([]);
      expect(await ctx.db.query('subscriptions').collect()).toEqual([]);
      expect(await ctx.db.query('billingOrders').collect()).toEqual([]);
    });
  });

  test('the key has the tier’s limits, never ends, takes any number of people', async () => {
    const w = await world({ tierGb: 500 });
    await w.run();
    const made = w.panel.writes.find((x) => x.call === 'POST /api/users')!.body;
    expect(made).toMatchObject({
      trafficLimitBytes: 500 * 1024 ** 3,
      trafficLimitStrategy: 'MONTH',
      activeInternalSquads: [GROUP],
      tag: 'FCP_DONATED',
    });
    expect(made.hwidDeviceLimit).toBeUndefined();
    expect(Date.parse(made.expireAt) - Date.now()).toBeGreaterThan(5 * 365 * 24 * HOUR);
  });

  test('the daily limit holds across runs, and lifts the next day', async () => {
    const w = await world({ target: 5 });
    await w.save({ dailyLimit: 2 });
    await w.run();
    await w.run();
    expect(w.platform.held).toHaveLength(2);
    vi.setSystemTime(Date.now() + 24 * HOUR);
    await w.run();
    expect(w.platform.held).toHaveLength(4);
  });

  test('neither the token nor a link is stored on a config, audited, logged or shown', async () => {
    const spies = (['log', 'warn', 'error'] as const).map((k) =>
      vi.spyOn(console, k).mockImplementation(() => undefined),
    );
    const w = await world({ target: 2, nodes: ['fronted', 'direct'] });
    await w.run();
    await w.t.mutation(internal.configDonations.withdraw, { platform: 'mahsaserver' });
    w.down.panel = true;
    await w.run();
    const audit = await w.t.run((ctx) => ctx.db.query('auditLog').collect());
    const seen = JSON.stringify([
      await w.rows(),
      audit,
      await w.view(),
      spies.flatMap((s) => s.mock.calls),
    ]);
    expect(audit.map((a) => a.action)).toContain('config_donation.donated');
    for (const secret of [TOKEN, CRED, 'vless://', EDGE_A, DIRECT])
      expect(seen).not.toContain(secret);
    spies.forEach((s) => s.mockRestore());
  });
});

describe('what a donated config may name', () => {
  test('a paid tier still draws from the open lane only', async () => {
    const w = await world({ target: 6 });
    const b = await w.adopt(EDGE_B);
    await w.t.run(async (ctx) => {
      await ctx.db.patch(w.fx.relayId, {
        lanes: { open: 1, trusted: 1 },
        lanesSince: 1,
        edgePick: 'hrw1',
      });
      await ctx.db.patch(b.edgeId as Id<'edges'>, { lane: 'trusted' });
    });
    await w.run();
    expect(w.platform.held).toHaveLength(6);
    expect(new Set(w.platform.held.map((c) => hostOf(c.url)))).toEqual(new Set([EDGE_A]));
  });

  test('a fronted node with no live edge gives nothing, never its own address', async () => {
    const w = await world({ noEdge: true });
    await w.run();
    expect(w.platform.held).toEqual([]);
    expect(w.panel.users).toEqual([]);
    const v = await w.view();
    expect(v.nodes.find((n) => n.id === w.fronted)?.reason).toBe('needs_edge');
  });

  test('an edge that goes away after the key was made: nothing is sent', async () => {
    const w = await world();
    w.platform.answer = () => jsonRes({}, 503);
    await w.run();
    expect((await w.rows())[0]).toMatchObject({ state: 'submitting' });
    await w.t.run(async (ctx) => {
      for (const e of await ctx.db.query('edges').collect())
        await ctx.db.patch(e._id, { status: 'destroyed' } as never);
    });
    w.platform.answer = null;
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    expect(w.platform.held).toEqual([]);
    expect((await w.rows())[0]).toMatchObject({ state: 'submitting', problem: 'node_closed' });
  });

  test('a direct Privacy node: its own entry only, and the page says its address goes public', async () => {
    const w = await world({ nodes: ['direct'] });
    await w.run();
    expect(w.platform.held.map((c) => hostOf(c.url))).toEqual([DIRECT]);
    const v = await w.view();
    expect(v.nodes.find((n) => n.id === w.direct)).toMatchObject({
      reason: null,
      exposesNode: true,
    });
    expect(v.nodes.find((n) => n.id === w.fronted)).toMatchObject({ exposesNode: false });
  });

  test('a location closed to the tier takes none', async () => {
    const w = await world();
    await w.t.run(async (ctx) => {
      const other = await ctx.db.insert('tiers', {
        ...(({ _id, _creationTime, ...rest }) => rest)((await ctx.db.get(w.tierId))!),
        slug: 'other',
      });
      await ctx.db.patch(w.fx.serverId, { allowedTierIds: [other] });
    });
    await w.run();
    expect(w.panel.users).toEqual([]);
  });
});

describe('keeping links working', () => {
  test('an address that changed is sent once, as an update of the same config', async () => {
    const w = await world();
    await w.run();
    // Replaced: a new address is published and the old one leaves.
    const [old] = await w.t.run((ctx) => ctx.db.query('edges').collect());
    await w.adopt(EDGE_B);
    await w.t.run((ctx) => ctx.db.patch(old!._id, { status: 'destroyed' } as never));
    await w.run();
    await w.run();
    expect(w.platform.held.map((c) => hostOf(c.url))).toEqual([EDGE_B]);
    expect(w.platform.calls.filter((c) => c.method === 'PATCH')).toHaveLength(1);
    expect(w.platform.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
  });

  test('a change the token does not show is found within the hour', async () => {
    const w = await world({ nodes: ['direct'] });
    await w.run();
    w.panel.bodyFor = () => line('203.0.113.78', 'node-two-reality');
    await w.run();
    expect(w.platform.held.map((c) => hostOf(c.url))).toEqual([DIRECT]);
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    expect(w.platform.held.map((c) => hostOf(c.url))).toEqual(['203.0.113.78']);
  });

  test('a new advert link reaches the configs already out there', async () => {
    const w = await world();
    await w.run();
    await w.save({ adsUrl: 'site.example' });
    await w.run();
    expect(w.platform.held.map((c) => c.ads_url)).toEqual(['site.example']);
  });

  test('a render that fails leaves the last good link in place', async () => {
    const w = await world({ nodes: ['direct'] });
    await w.run();
    w.panel.bodyFor = () => line('0.0.0.0', 'Subscription%20expired');
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    expect(w.platform.held.map((c) => hostOf(c.url))).toEqual([DIRECT]);
    expect((await w.view()).configs[0]).toMatchObject({ state: 'live', problem: 'out_of_traffic' });
  });

  test('a changed tier cap reaches the keys', async () => {
    const w = await world({ tierGb: 10 });
    await w.run();
    await w.t.run((ctx) => ctx.db.patch(w.tierId, { monthlyTrafficGb: 20 }));
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    const patches = w.panel.writes.filter((x) => x.call.startsWith('PATCH /api/users'));
    expect(patches.at(-1)!.body).toMatchObject({ trafficLimitBytes: 20 * 1024 ** 3 });
    expect((await w.rows())[0]!.trafficLimitBytes).toBe(20 * 1024 ** 3);
  });
});

describe('a backend that stops answering', () => {
  /** 45 live configs, then every read of a body hangs and fails. */
  async function stuck() {
    const w = await world({ target: 45 });
    await w.run();
    expect((await w.rows()).filter((r) => r.state === 'live')).toHaveLength(45);
    w.down.bodies = true;
    vi.setSystemTime(Date.now() + HOUR);
    return w;
  }

  test('a lowered number still takes effect in the next run', async () => {
    const w = await stuck();
    await w.save({ target: 1 });
    await w.run();
    expect((await w.rows()).filter((r) => r.state === 'live')).toHaveLength(1);
    expect(w.panel.users).toHaveLength(1);
    expect(w.platform.held).toHaveLength(1);
  });

  test('a node taken off the list still loses its configs, and health is still read', async () => {
    const w = await stuck();
    const before = (await w.view()).platforms[0]!.lastHealthAt;
    await w.run();
    expect((await w.view()).platforms[0]!.lastHealthAt).not.toBe(before);
    await w.save({ nodeIds: [w.direct] });
    await w.run();
    const onNode = (await w.rows()).filter((r) => r.nodeIntentId === w.fronted);
    expect(onNode.filter((r) => r.state === 'live')).toEqual([]);
  });

  test('a run ends: it does not ask itself to go again for the same configs', async () => {
    const w = await stuck();
    await w.run();
    const p = await w.t.run((ctx) => ctx.db.query('donationPlatforms').first());
    expect(p!.run).toBeUndefined();
    const due = await w.t.query(internal.configDonations.liveToCheck, { platform: 'mahsaserver' });
    expect(due).toEqual([]);
    // They are looked at again soon, long before an old address goes away.
    vi.setSystemTime(Date.now() + 30 * 60_000);
    const later = await w.t.query(internal.configDonations.liveToCheck, {
      platform: 'mahsaserver',
    });
    expect(later).toHaveLength(45);
  });
});

describe('keys that are gone from the backend', () => {
  test('one deleted by hand holds up only itself', async () => {
    const w = await world({ target: 6 });
    await w.run();
    // The newest and the oldest two: whichever way the rows are walked, they come first.
    const rows = await w.rows();
    const gone = new Set([rows[0], rows[1], rows[4], rows[5]].map((r) => r!.backendShortId!));
    const handle = w.panel.handle;
    w.panel.handle = (c) =>
      [...gone].some((id) => c.path === `/api/sub/${id}`)
        ? jsonRes({ message: 'User not found' }, 404)
        : handle(c);
    w.panel.users = w.panel.users.filter((u) => !gone.has(u.shortUuid));
    vi.setSystemTime(Date.now() + HOUR);
    const since = Date.now();
    await w.run();
    await w.run();
    for (const r of await w.rows()) {
      const lost = gone.has(r.backendShortId!);
      expect(r.problem).toBe(lost ? 'backend_unreachable' : undefined);
      expect(r.renderedAt! >= since).toBe(!lost);
      if (!lost) expect(r.usageAt! >= since).toBe(true);
    }
  });
});

describe('replacing', () => {
  const hourLater = async (w: Awaited<ReturnType<typeof world>>) => {
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
  };

  test('out of the pool on two hourly checks: withdrawn, and another takes its place', async () => {
    const w = await world();
    await w.run();
    w.platform.held[0]!.is_active = false;
    await hourLater(w);
    expect(w.platform.held.map((c) => c.id)).toEqual([1]);
    await hourLater(w);
    expect(w.platform.held.map((c) => c.id)).toEqual([2]);
    expect(w.panel.users).toHaveLength(1);
    const ended = (await w.rows()).find((r) => r.state === 'done')!;
    expect(ended).toMatchObject({ withdrawReason: 'dropped', remoteGone: true, backendGone: true });
  });

  test('out of traffic: keeps its place until the cap refills, so a cap stays a cap', async () => {
    const w = await world({ tierGb: 1 });
    await w.run();
    w.panel.users[0].status = 'LIMITED';
    w.platform.held[0]!.is_active = false;
    for (let i = 0; i < 4; i++) await hourLater(w);
    expect(w.panel.users).toHaveLength(1);
    expect((await w.rows()).map((r) => r.state)).toEqual(['live']);
    // Refilled, and back in the pool.
    w.panel.users[0].status = 'ACTIVE';
    w.platform.held[0]!.is_active = true;
    await hourLater(w);
    expect((await w.rows())[0]).toMatchObject({ outOfTraffic: false, inactiveChecks: 0 });
  });

  test('asking for a check again and again does not hurry a replacement', async () => {
    const w = await world();
    await w.run();
    w.platform.held[0]!.is_active = false;
    vi.setSystemTime(Date.now() + HOUR);
    for (let i = 0; i < 4; i++) {
      await w.t.mutation(internal.configDonations.checkNow, { platform: 'mahsaserver' });
      await w.run();
    }
    expect((await w.rows()).map((r) => [r.state, r.inactiveChecks])).toEqual([['live', 1]]);
    expect((await w.view()).configs[0]).toMatchObject({ active: false });
  });

  test('a list that could not be read counts against nothing', async () => {
    const w = await world();
    await w.run();
    w.platform.answer = (c) => (c.method === 'GET' ? jsonRes({ detail: 'x' }, 500) : null);
    for (let i = 0; i < 3; i++) await hourLater(w);
    expect((await w.rows()).map((r) => [r.state, r.inactiveChecks])).toEqual([['live', 0]]);
  });

  test('configs refused one after another hold their node until an admin asks again', async () => {
    const w = await world({ target: 1 });
    w.platform.answer = (c) =>
      c.method === 'POST' ? jsonRes({ url: ['cannot connect'] }, 400) : null;
    for (let i = 0; i < 6; i++) await w.run();
    expect(w.platform.calls.filter((c) => c.method === 'POST')).toHaveLength(3);
    expect(w.panel.users).toEqual([]);
    expect((await w.view()).platforms[0]!.heldNodeIds).toEqual([w.fronted]);
    w.platform.answer = null;
    await w.t.mutation(internal.configDonations.checkNow, { platform: 'mahsaserver' });
    await w.run();
    expect(w.platform.held).toHaveLength(1);
  });
});

describe('answers that never came', () => {
  test('a create the platform took without answering is found by its name, not sent twice', async () => {
    const w = await world();
    w.platform.answer = (c) => (c.method === 'POST' ? 'lost' : null);
    await w.run();
    expect((await w.rows())[0]).toMatchObject({ state: 'submitting' });
    w.platform.answer = null;
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    expect(w.platform.held).toHaveLength(1);
    expect(w.platform.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    expect((await w.rows())[0]!.state).toBe('live');
  });

  test('a key the backend made without answering is found by its username, not made twice', async () => {
    const w = await world();
    const handle = w.panel.handle;
    let drop = true;
    w.panel.handle = (c) => {
      const res = handle(c);
      if (drop && c.method === 'POST' && c.path === '/api/users') throw new Error('lost');
      // The provider's own clean-up after a lost create cannot get through either.
      if (drop) throw new Error('lost');
      return res;
    };
    await w.run();
    expect((await w.rows())[0]).toMatchObject({ state: 'issuing', problem: 'issue_unknown' });
    drop = false;
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    expect(w.panel.users).toHaveLength(1);
    expect(w.platform.held).toHaveLength(1);
  });
});

describe('pauses', () => {
  test('a refused token stops every call and alerts; a new one starts again', async () => {
    const w = await world({ target: 3 });
    w.platform.answer = () => jsonRes({ detail: 'Invalid token.' }, 401);
    await w.run();
    const calls = w.platform.calls.length;
    await w.run();
    expect(w.platform.calls).toHaveLength(calls);
    expect((await w.view()).platforms[0]!.pause).toEqual({ code: 'auth', until: null });
    const signals = await w.t.query(internal.alerts.systemSignals, {});
    expect(signals.map((s) => s.kind)).toContain('config_donations_paused');
    w.platform.answer = null;
    await w.save({ token: TOKEN });
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    expect(w.platform.held).toHaveLength(3);
  });

  test('the donor limit stops new ones for a day; what is live is still kept up to date', async () => {
    const w = await world({ target: 1 });
    await w.run();
    await w.save({ target: 4 });
    w.platform.answer = (c) =>
      c.method === 'POST'
        ? jsonRes({ detail: 'New donors can submit up to 1 configs' }, 400)
        : null;
    await w.run();
    const posts = () => w.platform.calls.filter((c) => c.method === 'POST').length;
    const before = posts();
    expect(before).toBe(2);
    await w.save({ adsUrl: 'site.example' });
    for (let i = 0; i < 3; i++) {
      vi.setSystemTime(Date.now() + HOUR);
      await w.run();
    }
    expect(w.platform.held.map((c) => c.ads_url)).toEqual(['site.example']);
    expect(posts()).toBe(before);
    w.platform.answer = null;
    vi.setSystemTime(Date.now() + 25 * HOUR);
    await w.run();
    expect(w.platform.held).toHaveLength(4);
  });

  test('a 429 leaves the platform alone for as long as it asked', async () => {
    const w = await world();
    w.platform.answer = () =>
      new Response('{}', { status: 429, headers: { 'retry-after': '600' } });
    await w.run();
    const calls = w.platform.calls.length;
    await w.run();
    expect(w.platform.calls).toHaveLength(calls);
  });
});

describe('withdrawing', () => {
  test('lowering the number, then withdrawing all: both sides are clean', async () => {
    const w = await world({ target: 3 });
    await w.run();
    await w.save({ target: 1 });
    await w.run();
    expect([w.platform.held.length, w.panel.users.length]).toEqual([1, 1]);
    await w.t.mutation(internal.configDonations.withdraw, { platform: 'mahsaserver' });
    await w.run();
    expect([w.platform.held, w.panel.users]).toEqual([[], []]);
    expect((await w.view()).platforms[0]!.target).toBe(0);
  });

  test('the key goes even while the platform is down, and its entry once it answers', async () => {
    const w = await world();
    await w.run();
    w.platform.answer = () => jsonRes({}, 503);
    await w.t.mutation(internal.configDonations.withdraw, { platform: 'mahsaserver' });
    await w.run();
    expect(w.panel.users).toEqual([]);
    expect((await w.rows())[0]).toMatchObject({ state: 'withdrawing', backendGone: true });
    w.platform.answer = null;
    vi.setSystemTime(Date.now() + HOUR);
    await w.run();
    expect(w.platform.held).toEqual([]);
    expect((await w.rows())[0]!.state).toBe('done');
  });

  test('a platform that never answers again does not hold the row forever', async () => {
    const w = await world();
    await w.run();
    w.platform.answer = () => jsonRes({}, 503);
    await w.t.mutation(internal.configDonations.withdraw, { platform: 'mahsaserver' });
    for (let i = 0; i < 8; i++) {
      await w.run();
      vi.setSystemTime(Date.now() + 13 * HOUR);
    }
    expect((await w.rows())[0]).toMatchObject({ state: 'done', problem: 'remote_left' });
  });

  test('switched off: configs stay, and are still withdrawn when asked', async () => {
    const w = await world({ target: 2 });
    await w.run();
    await w.save({ enabled: false });
    await w.run();
    expect(w.platform.held).toHaveLength(2);
    const [row] = await w.rows();
    await w.t.mutation(internal.configDonations.withdraw, {
      platform: 'mahsaserver',
      id: row!._id,
    });
    await w.run();
    expect(w.platform.held).toHaveLength(1);
  });

  test('a node, its backend server and the tier wait for their donated configs', async () => {
    const w = await world();
    await w.run();
    await expect(w.t.mutation(internal.adminApi.deleteTier, { id: w.tierId })).rejects.toThrow(
      /config donations/,
    );
    const { openDonationsOf } = await import('./lib/configDonations/open');
    const open = (by: Parameters<typeof openDonationsOf>[1]) =>
      w.t.run(async (ctx) => (await openDonationsOf(ctx.db, by)) !== null);
    expect(await open({ backendServerId: w.fx.serverId })).toBe(true);
    const asked = () =>
      w.t.mutation(internal.configDonations.withdrawForIntent, { nodeIntentId: w.fronted });
    expect(await asked()).toEqual({ outstanding: 1 });
    await w.run();
    expect(await asked()).toEqual({ outstanding: 0 });
    expect(await open({ nodeIntentId: w.fronted })).toBe(false);
    expect((await w.view()).platforms[0]!.nodeIds).toEqual([]);
  });
});

describe('settings', () => {
  test('cannot be switched on half set up; a blank token keeps the saved one', async () => {
    const t = convexTest(schema, modules);
    const save = (patch: Record<string, unknown>) =>
      t.mutation(internal.configDonations.saveSettings, { platform: 'mahsaserver', ...patch });
    await expect(save({ enabled: true })).rejects.toThrow(/token/);
    await save({ token: TOKEN });
    await expect(save({ enabled: true, token: ' ' })).rejects.toThrow(/link shown/);
    await expect(save({ adsUrl: 'vless://a@b.example' })).rejects.toThrow(/t\.me/);
    await expect(save({ target: 1.5 })).rejects.toThrow(/whole number/);
    await expect(save({ nodeIds: ['nope'] })).rejects.toThrow(/no longer exists/);
    const p = (await t.query(internal.configDonations.view, {})).platforms[0]!;
    expect(p).toMatchObject({ tokenSet: true, enabled: false, target: 0, dailyLimit: 5 });
    expect(JSON.stringify(p)).not.toContain(TOKEN);
  });

  test('a run already going takes another round instead of a second run', async () => {
    const w = await world();
    const claim = (runId: string) =>
      w.t.mutation(internal.configDonations.claimRun, { platform: 'mahsaserver', runId });
    expect(await claim('one')).toBe(true);
    expect(await claim('two')).toBe(false);
    const p = await w.t.run((ctx) => ctx.db.query('donationPlatforms').first());
    expect((p as Doc<'donationPlatforms'>).run).toMatchObject({ id: 'one', again: true });
  });
});

describe('the admin routes', () => {
  const PATH = '/api/v1/admin/config-donations';
  async function bearer(t: T, scopes: string[]) {
    const plain = `fsv1_${scopes.join('.')}`;
    const tokenHash = await sha256Hex(plain);
    await t.run(async (ctx) => {
      const admin = await ctx.db.insert('adminUsers', {
        username: 'a',
        displayName: 'A',
        isActive: true,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('apiTokens', {
        name: 't',
        tokenHash,
        tokenPrefix: plain.slice(0, 12),
        createdByAdminId: admin,
        scopes,
        subjectType: 'service',
        updatedAt: Date.now(),
      });
    });
    return (method: string, path: string, body?: unknown) =>
      t.fetch(PATH + path, {
        method,
        headers: { authorization: `Bearer ${plain}`, 'content-type': 'application/json' },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
  }
  const WRITES: [string, string, unknown][] = [
    ['PATCH', '/mahsaserver', { target: 1 }],
    ['POST', '/test-connection', { platform: 'mahsaserver' }],
    ['POST', '/check-now', { platform: 'mahsaserver' }],
    ['POST', '/withdraw', { platform: 'mahsaserver', all: true }],
  ];

  test('its own scopes only: neither settings, servers nor reading can hand out a config', async () => {
    const t = convexTest(schema, modules);
    const other = await bearer(t, [
      'admin:settings:write',
      'admin:servers:write',
      'admin:servers:manage',
      'admin:donations:read',
    ]);
    expect((await other('GET', '')).status).toBe(200);
    for (const [method, path, body] of WRITES)
      expect((await other(method, path, body)).status, path).toBe(401);
    expect((await t.fetch(PATH, { method: 'GET' })).status).toBe(401);
  });

  test('settings are saved and read back without the token; bad input is refused', async () => {
    const t = convexTest(schema, modules);
    // Saving starts a run, which asks the platform what it holds.
    mockFetch(routeFetch(fakePlatform().handle));
    const as = await bearer(t, ['admin:donations:read', 'admin:donations:write']);
    const saved = await as('PATCH', '/mahsaserver', {
      token: TOKEN,
      adsUrl: 't.me/name',
      target: 3,
    });
    expect([saved.status, await saved.json()]).toEqual([200, { ok: true }]);
    const read = await (await as('GET', '')).text();
    expect(read).not.toContain(TOKEN);
    expect(JSON.parse(read).platforms[0]).toMatchObject({ tokenSet: true, target: 3 });
    expect((await as('PATCH', '/mahsaserver', { target: 9999 })).status).toBe(400);
    expect((await as('PATCH', '/mahsaserver', { enabled: true })).status).toBe(400);
    expect((await as('PATCH', '/elsewhere', { target: 1 })).status).toBe(404);
    expect((await as('POST', '/withdraw', { platform: 'mahsaserver' })).status).toBe(400);
    expect((await as('POST', '/withdraw', { platform: 'mahsaserver', id: 'x' })).status).toBe(404);
    await runsDone(t);
  });

  test('a token can be tried before it is saved', async () => {
    const w = await world({ target: 0 });
    const as = await bearer(w.t, ['admin:donations:write']);
    const attempt = async (token?: string) => {
      const res = await as('POST', '/test-connection', { platform: 'mahsaserver', token });
      return res.json();
    };
    expect(await attempt()).toEqual({ ok: true, total: 0, active: 0 });
    expect(await attempt('another-token')).toEqual({ ok: false, code: 'auth' });
  });
});
