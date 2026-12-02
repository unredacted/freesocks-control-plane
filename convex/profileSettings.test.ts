/// <reference types="vite/client" />
/**
 * A member's own profile settings (the account page's Advanced settings):
 * the member route that sets them, the account view that shows them, and the
 * Mihomo body the fronted subscription route (GET /api/v1/sub/<token>) hands
 * out with them, cached or not.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import YAML from 'yaml';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { MIHOMO_YAML } from './lib/backend/subscriptionTemplates/MIHOMO';
import { signValue } from './lib/cookies';
import { OWN_RESOLVER_DNS_MODE } from './lib/profileSettings';
import { entriesForUa } from './lib/subscriptionBodies';

const modules = import.meta.glob('./**/*.*s');
const SIGNING_KEY = 'test-member-signing-key';

type Obj = Record<string, unknown>;

/** The backend's Mihomo body for one entry (example values only). */
function mihomoBody(): string {
  const doc = YAML.parse(MIHOMO_YAML) as Obj & { 'proxy-groups': Obj[] };
  doc.proxies = [
    {
      name: 'entry',
      type: 'vless',
      server: '192.0.2.10',
      port: 443,
      uuid: '11111111-2222-3333-4444-555555555555',
      tls: true,
      servername: 'www.decoy.example',
      network: 'ws',
      'ws-opts': { path: '/ws' },
    },
  ];
  doc['proxy-groups'][0]!.proxies = ['entry'];
  return YAML.stringify(doc);
}

async function seed(t: ReturnType<typeof convexTest>, mirrors = false) {
  return t.run(async (ctx) => {
    const tierId = await ctx.db.insert('tiers', {
      slug: 'free',
      name: 'Free',
      backend: 'remnawave',
      monthlyTrafficGb: 50,
      deviceLimit: 1,
      hwidLimit: 1,
      hwidEnabled: true,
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
      updatedAt: Date.now(),
    });
    const serverId = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'RW',
      slug: 'rw-1',
      config: { type: 'remnawave', baseUrl: 'https://panel.internal', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: Date.now(),
    });
    const subId = await ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendUserId: 'uuid-1',
      backendShortId: 'short-1',
      backendServerId: serverId,
      subscriptionUrl: 'https://panel.internal/sub/short-1',
      subscriptionMirrors: mirrors
        ? [{ provider: 'm1', publicUrl: 'https://mirror.example/x' }]
        : [],
      subToken: 'tok_abc',
      state: 'active',
      updatedAt: Date.now(),
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
    return { userId, subId };
  });
}

async function memberHeaders(t: ReturnType<typeof convexTest>, userId: Id<'users'>) {
  const sid = `session-${userId}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'member', userId, ttlMs: 3_600_000 });
  return {
    cookie: `fs_session=${await signValue(sid, SIGNING_KEY)}`,
    'content-type': 'application/json',
  };
}

let fetchCalls = 0;
beforeEach(() => {
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('SESSION_SIGNING_KEY', SIGNING_KEY);
  fetchCalls = 0;
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => {
      fetchCalls += 1;
      return new Response(mihomoBody(), { status: 200, headers: { 'content-type': 'text/yaml' } });
    }),
  );
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const dnsOf = (text: string) => (YAML.parse(text) as { dns: Obj }).dns;
const MIHOMO_UA = 'mihomo/1.19.28';

describe('POST /api/v1/account/profile-settings', () => {
  test('a member turns their own resolver on and off; the account view shows it', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seed(t);
    const headers = await memberHeaders(t, userId);
    const post = (body: unknown) =>
      t.fetch('/api/v1/account/profile-settings', {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
      });

    const on = await post({ ownResolver: true });
    expect(on.status).toBe(200);
    expect(await on.json()).toEqual({ profileSettings: { ownResolver: true } });
    const stored = await t.run((ctx) => ctx.db.get(userId));
    expect(stored?.profileSettings).toEqual({ ownResolver: true });
    const view = await t.query(internal.profileSettings.forSubscription, {
      subscriptionId: stored!.currentSubscriptionId!,
    });
    expect(view).toEqual({ ownResolver: true });

    const off = await post({ ownResolver: false });
    expect(await off.json()).toEqual({ profileSettings: { ownResolver: false } });
    // Only what differs from the default is stored.
    expect((await t.run((ctx) => ctx.db.get(userId)))?.profileSettings).toBeUndefined();
  });

  test('refuses a signed-out caller and a setting that is not true or false', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seed(t);
    const anon = await t.fetch('/api/v1/account/profile-settings', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ownResolver: true }),
    });
    expect(anon.status).toBe(401);
    const headers = await memberHeaders(t, userId);
    for (const body of [{}, { ownResolver: 'yes' }, { ownResolver: null }]) {
      const res = await t.fetch('/api/v1/account/profile-settings', {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(400);
    }
    expect((await t.run((ctx) => ctx.db.get(userId)))?.profileSettings).toBeUndefined();
  });

  test('a change rewrites the mirrors of the member’s keys; no change, no rewrite', async () => {
    const t = convexTest(schema, modules);
    const { userId, subId } = await seed(t, true);
    const scheduled = async () =>
      (await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect())).filter((f) =>
        f.name.includes('refreshMirrorsForSubscription'),
      );
    await t.mutation(internal.profileSettings.setForUser, { userId, ownResolver: true });
    const after = await scheduled();
    expect(after).toHaveLength(1);
    expect(after[0]!.args[0]).toMatchObject({ subscriptionId: subId });
    await t.mutation(internal.profileSettings.setForUser, { userId, ownResolver: true });
    expect(await scheduled()).toHaveLength(1);
  });
});

describe('GET /api/v1/sub/<token> with profile settings', () => {
  test('the Mihomo body uses real addresses for a member with their own resolver, cached or not', async () => {
    const t = convexTest(schema, modules);
    const { userId, subId } = await seed(t);
    const get = (extra: Record<string, string> = {}) =>
      t.fetch('/api/v1/sub/tok_abc', { headers: { 'user-agent': MIHOMO_UA, ...extra } });

    // Default: the template's fake-ip DNS, as the backend serves it.
    const before = await get();
    expect(before.status).toBe(200);
    expect(dnsOf(await before.text())['enhanced-mode']).toBe('fake-ip');
    const etagBefore = before.headers.get('etag')!;
    expect(fetchCalls).toBe(1);

    await t.mutation(internal.profileSettings.setForUser, { userId, ownResolver: true });

    // Served from the cache: the setting applies at once, and the app's old
    // validator no longer matches (no 304 for a body that changed).
    const after = await get({ 'if-none-match': etagBefore });
    expect(after.status).toBe(200);
    expect(fetchCalls).toBe(1);
    const text = await after.text();
    const dns = dnsOf(text);
    expect(dns['enhanced-mode']).toBe(OWN_RESOLVER_DNS_MODE);
    expect(dns).not.toHaveProperty('fake-ip-range');
    expect(dns).not.toHaveProperty('fake-ip-filter');
    expect(dns.nameserver).toEqual(['1.1.1.1', '8.8.8.8']);
    // FCP never writes a TUN block: the app sets its own.
    expect(YAML.parse(text)).not.toHaveProperty('tun');
    const etagAfter = after.headers.get('etag')!;
    expect(etagAfter).not.toBe(etagBefore);

    // The cached entry stays without the setting.
    const cached = await t.run(async (ctx) => {
      const row = (await ctx.db.get(subId))!;
      return entriesForUa(ctx.db, subId, MIHOMO_UA, row);
    });
    expect(cached).toHaveLength(1);
    const entry = JSON.parse(cached[0]!) as { content: string };
    expect(dnsOf(entry.content)['enhanced-mode']).toBe('fake-ip');

    // Its own validator now gets a 304.
    expect((await get({ 'if-none-match': etagAfter })).status).toBe(304);

    // Turned off: the next fetch is the template's DNS again.
    await t.mutation(internal.profileSettings.setForUser, { userId, ownResolver: false });
    const back = await get();
    expect(dnsOf(await back.text())['enhanced-mode']).toBe('fake-ip');
    expect(back.headers.get('etag')).toBe(etagBefore);
  });

  test('a body that is not Clash-format is served as it was', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seed(t);
    await t.mutation(internal.profileSettings.setForUser, { userId, ownResolver: true });
    const links = 'vless://11111111-2222-3333-4444-555555555555@192.0.2.10:443?type=ws#entry';
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () => new Response(links, { status: 200, headers: { 'content-type': 'text/plain' } }),
      ),
    );
    const res = await t.fetch('/api/v1/sub/tok_abc', { headers: { 'user-agent': 'v2rayNG/1.9' } });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe(links);
  });
});
