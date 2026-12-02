/// <reference types="vite/client" />
/**
 * An operator's order of names per country, end to end (docs/edges.md "Names
 * for the member's country"):
 *
 *  - `PUT …/sni/preferences` writes the order, copies it onto the listener's
 *    names, and moves the origin's publication epoch;
 *  - through the subscription route, a rank-only edit and a removal each change
 *    the body: from a warm cache, for an inferred country, and for a member's
 *    saved country (`sniRegion`);
 *  - a name blocked there is never handed out, and the view says so;
 *  - "Works in" marks become an order once, and a later run never undoes an edit.
 *
 * Fixtures use example names only.
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { upsertSettingRow } from './appSettings';
import { signValue } from './lib/cookies';
import { realityListener, seedEdgeFixture, FIXTURE_NODE } from './lib/edges/testing/fixtures';
import { withBodies } from './lib/subscriptionBodies.testing';
import { effectivePreferences, SEEDED_KEY } from './sniPreferences';

const modules = import.meta.glob('./**/*.*s');
const ADMIN_SIGN_KEY = 'test-admin-sign';
const DAY = 24 * 60 * 60_000;
const UUID = '11111111-2222-4333-8444-555555555555';
const EDGE_A = '198.51.100.1';
const REALITY_QS =
  'encryption=none&flow=xtls-rprx-vision&security=reality&sni=target.example&fp=chrome&pbk=PUBKEY&sid=abcd&type=tcp';
const NAMES = ['a.example', 'b.example', 'c.example', 'd.example', 'e.example', 'f.example'];

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

function stubPanel() {
  const body = `vless://${UUID}@${EDGE_A}:443?${REALITY_QS}#${FIXTURE_NODE}-relay-a`;
  vi.stubGlobal(
    'fetch',
    vi.fn(
      async () => new Response(body, { status: 200, headers: { 'content-type': 'text/plain' } }),
    ),
  );
}

async function seed() {
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', ADMIN_SIGN_KEY);
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('CF_FRONTED', 'true');
  stubPanel();
  const t = convexTest(schema, modules);
  const fx = await seedEdgeFixture(t, { listeners: [realityListener({ tlsNames: NAMES })] });
  const { subId, userId } = await t.run(async (ctx) => {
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
      pinnedNode: FIXTURE_NODE,
      updatedAt: Date.now(),
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
    await upsertSettingRow(ctx, 'edge.render.enabled', 'true');
    return { subId, userId };
  });
  await t.mutation(internal.relays.adoptEdge, {
    relayId: fx.relayId,
    listenerId: fx.listenerId,
    ipv4: EDGE_A,
    publish: true,
    verified: true,
  });
  // A strict order (bands of one), so a link list's one name is predictable.
  await t.mutation(internal.sniFamilies.patchConfig, { patch: { preferSpread: 1 } });

  const adminUserId = await t.run((ctx) =>
    ctx.db.insert('adminUsers', {
      username: 'op',
      displayName: 'Op',
      isActive: true,
      updatedAt: Date.now(),
    }),
  );
  const sid = `asid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'admin', adminUserId, ttlMs: 400 * DAY });
  const cookie = `fs_admin_session=${await signValue(sid, ADMIN_SIGN_KEY)}`;
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await t.fetch(`/api/v1/admin/edges/${path}`, {
      method,
      headers: { cookie, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  const order = async (country: string, names: string[]) => {
    const res = await call('PUT', 'sni/preferences', { country, names });
    expect(res.status).toBe(200);
    return res.body as {
      country: string;
      spread: number;
      names: { name: string; state: string }[];
    };
  };
  const epoch = async () => (await t.run((ctx) => ctx.db.get(fx.relayId)))!.publicationEpoch ?? 0;
  /** The first name of the one endpoint, as a link list carries it. */
  const sni = async (country?: string) => {
    const res = await t.fetch('/api/v1/sub/tok_abc', {
      headers: {
        'user-agent': 'v2rayNG/1.9.0',
        ...(country ? { 'cf-ipcountry': country, 'cf-connecting-ip': '192.0.2.80' } : {}),
      },
    });
    expect(res.status).toBe(200);
    const line = (await res.text()).split('\n').find((l) => l.startsWith('vless://'))!;
    return {
      name: new URLSearchParams(line.slice(line.indexOf('?') + 1).split('#')[0]).get('sni'),
      cache: res.headers.get('cache-control'),
    };
  };
  return { t, call, order, epoch, sni, subId, userId, listenerId: fx.listenerId };
}

describe('the order through the subscription route', () => {
  test('Everywhere, from a warm cache: a rank-only edit and a removal each change the body', async () => {
    const s = await seed();
    // Warm the cache: the second fetch is answered from it.
    await s.sni();
    await s.sni();
    const e0 = await s.epoch();
    await s.order('*', ['b.example', 'c.example']);
    expect(await s.epoch()).toBeGreaterThan(e0);
    expect((await s.t.run((ctx) => ctx.db.get(s.listenerId)))!.sniPick).toBe('hrw1');
    const first = await s.sni();
    expect(first.name).toBe('b.example');
    expect(first.cache).toMatch(/^public/);
    // Rank only: the same names, the other way round.
    const e1 = await s.epoch();
    await s.order('*', ['c.example', 'b.example']);
    expect(await s.epoch()).toBeGreaterThan(e1);
    expect((await s.sni()).name).toBe('c.example');
    // Removal: the first name leaves the order.
    const e2 = await s.epoch();
    await s.order('*', ['b.example']);
    expect(await s.epoch()).toBeGreaterThan(e2);
    expect((await s.sni()).name).toBe('b.example');
    // A write that moves nothing moves nothing.
    const e3 = await s.epoch();
    await s.order('*', ['b.example']);
    expect(await s.epoch()).toBe(e3);
  });

  test("an inferred country: its own order, never cached; Everywhere's where it has none", async () => {
    const s = await seed();
    await s.sni('CN');
    await s.order('*', ['f.example']);
    await s.order('CN', ['d.example', 'e.example']);
    const cn = await s.sni('CN');
    expect(cn.name).toBe('d.example');
    expect(cn.cache).toBe('private, no-store');
    // Elsewhere (and with no country) Everywhere's order.
    expect((await s.sni('RU')).name).toBe('f.example');
    expect((await s.sni()).name).toBe('f.example');
    // Rank only, then a removal.
    await s.order('CN', ['e.example', 'd.example']);
    expect((await s.sni('CN')).name).toBe('e.example');
    await s.order('CN', ['d.example']);
    expect((await s.sni('CN')).name).toBe('d.example');
    // The country's order cleared: Everywhere fills in.
    await s.order('CN', []);
    expect((await s.sni('CN')).name).toBe('f.example');
  });

  test("a member's saved country: its order, cached under that answer, and every edit reaches it", async () => {
    const s = await seed();
    await s.t.mutation(internal.memberCountry.setChoice, { userId: s.userId, region: 'cn' });
    await s.order('CN', ['a.example', 'c.example']);
    // The request says RU; the member said CN.
    const first = await s.sni('RU');
    expect(first.name).toBe('a.example');
    expect(first.cache).toMatch(/^public/);
    await s.sni('RU');
    const sub = (await s.t.run(async (ctx) => withBodies(ctx.db, await ctx.db.get(s.subId))))!;
    expect(sub.sniRegion).toBe('CN');
    await s.order('CN', ['c.example', 'a.example']);
    expect((await s.sni('RU')).name).toBe('c.example');
    await s.order('CN', ['a.example']);
    expect((await s.sni('RU')).name).toBe('a.example');
  });

  test('a name blocked there is never handed out, and the view says so', async () => {
    const s = await seed();
    await s.t.run((ctx) =>
      ctx.db.insert('sniNameCountry', {
        name: 'a.example',
        country: 'CN',
        state: 'blocked',
        source: 'operator',
        updatedAt: Date.now(),
      }),
    );
    await s.t.mutation(internal.relayListeners.reconcileCountryMarks, {});
    const view = await s.order('CN', ['a.example', 'b.example']);
    expect(view.spread).toBe(1);
    expect(view.names.map((n) => [n.name, n.state])).toEqual([
      ['a.example', 'blocked_there'],
      ['b.example', 'active'],
    ]);
    expect((await s.sni('CN')).name).toBe('b.example');
    const read = await s.call('GET', 'sni/preferences?country=CN');
    expect(read.body).toEqual(view);
  });

  test('refusals: an unknown name, a repeat, a country off the list, a malformed body', async () => {
    const s = await seed();
    const put = (body: unknown) => s.call('PUT', 'sni/preferences', body);
    expect((await put({ country: 'CN', names: ['nowhere.example'] })).status).toBe(404);
    expect((await put({ country: 'CN', names: ['a.example', 'A.example.'] })).status).toBe(400);
    expect((await put({ country: 'DE', names: ['a.example'] })).status).toBeGreaterThanOrEqual(400);
    expect((await put({ country: 'cn' })).status).toBe(400);
    expect((await s.call('GET', 'sni/preferences?country=nope')).status).toBe(400);
  });
});

describe('orders that can no longer reach a member', () => {
  test("a country off the censored list is neither copied nor ranked; a name blocked in its only order isn't ranked", async () => {
    const s = await seed();
    await s.order('*', ['c.example']);
    await s.order('CN', ['a.example', 'b.example']);
    await s.t.run(async (ctx) => {
      // An order left behind for a country no longer on the list.
      await ctx.db.insert('sniPreferences', {
        country: 'DE',
        name: 'd.example',
        rank: 1,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('sniNameCountry', {
        name: 'b.example',
        country: 'CN',
        state: 'blocked',
        source: 'operator',
        updatedAt: Date.now(),
      });
    });
    await s.t.mutation(internal.relayListeners.reconcileCountryMarks, {});
    const l = (await s.t.run((ctx) => ctx.db.get(s.listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'd.example')!.preferredIn).toBeUndefined();
    const ranked = await s.t.run(async (ctx) =>
      (await effectivePreferences(ctx.db)).map((r) => `${r.country}:${r.name}`).sort(),
    );
    expect(ranked).toEqual(['*:c.example', 'CN:a.example']);
  });
});

describe('the seed from "Works in" marks', () => {
  test('runs once; a later run never undoes a reorder or a removal', async () => {
    const s = await seed();
    await s.t.run(async (ctx) => {
      const mark = (name: string, source: 'operator' | 'probe', at: number) =>
        ctx.db.insert('sniNameCountry', {
          name,
          country: 'CN',
          state: 'proven',
          source,
          updatedAt: at,
        });
      await mark('c.example', 'operator', 2);
      await mark('a.example', 'operator', 1);
      // A check's own mark is not the operator's word.
      await mark('e.example', 'probe', 0);
    });
    expect(await s.t.mutation(internal.sniPreferences.seedFromMarks, {})).toEqual({
      seeded: true,
      added: 2,
    });
    const names = async () =>
      (await s.call('GET', 'sni/preferences?country=CN')).body.names as { name: string }[];
    expect((await names()).map((n) => n.name)).toEqual(['a.example', 'c.example']);
    // The copy reached the listener.
    const l = (await s.t.run((ctx) => ctx.db.get(s.listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'a.example')!.preferredIn).toEqual([
      { cc: 'CN', rank: 1, band: 0 },
    ]);
    // The operator removes one and the deploy runs again.
    await s.order('CN', ['c.example']);
    expect(await s.t.mutation(internal.sniPreferences.seedFromMarks, {})).toEqual({
      seeded: false,
      added: 0,
    });
    expect((await names()).map((n) => n.name)).toEqual(['c.example']);
    const flag = await s.t.run((ctx) =>
      ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', SEEDED_KEY))
        .unique(),
    );
    expect(flag).not.toBeNull();
  });
});

describe('the spread', () => {
  test('a new spread moves the bands on the listener, and the origin with them', async () => {
    const s = await seed();
    await s.order('CN', ['a.example', 'b.example', 'c.example']);
    const bands = async () =>
      (await s.t.run((ctx) => ctx.db.get(s.listenerId)))!
        .tlsNames!.filter((n) => n.preferredIn)
        .map((n) => n.preferredIn![0]!.band);
    expect(await bands()).toEqual([0, 1, 2]);
    const e0 = await s.epoch();
    await s.t.mutation(internal.sniFamilies.patchConfig, { patch: { preferSpread: 3 } });
    await s.t.mutation(internal.countryListFacts.applyPreference, {});
    expect(await bands()).toEqual([0, 0, 0]);
    expect(await s.epoch()).toBeGreaterThan(e0);
  });
});

describe('the rollback step', () => {
  test('strips the copies an older schema refuses and moves the origin; the orders stay', async () => {
    const s = await seed();
    await s.order('CN', ['a.example']);
    const e0 = await s.epoch();
    expect(await s.t.mutation(internal.sniPreferences.clearForRollback, {})).toMatchObject({
      listeners: 1,
      origins: 1,
    });
    const l = (await s.t.run((ctx) => ctx.db.get(s.listenerId)))!;
    expect(l.tlsNames!.some((n) => n.preferredIn !== undefined)).toBe(false);
    expect(await s.epoch()).toBeGreaterThan(e0);
    // A second run finds nothing; the order itself is kept for the next deploy.
    expect(await s.t.mutation(internal.sniPreferences.clearForRollback, {})).toMatchObject({
      listeners: 0,
    });
    expect(await s.t.run((ctx) => ctx.db.query('sniPreferences').collect())).toHaveLength(1);
  });
});
