/// <reference types="vite/client" />
/**
 * The DNS resolvers named in app configs, as a setting (convex/templateDns.ts):
 * what is stored is read fail-safe, a write is taken whole or refused, a save
 * that changes something is audited and starts the template re-sync, and the
 * admin route enforces its scopes. The rules themselves are tested next to
 * them (lib/backend/subscriptionTemplates/dns.test.ts); the re-sync installing
 * a changed setting on a backend is in backendBootstrap.test.ts.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { upsertSettingRow } from './appSettings';
import { sha256Hex } from './lib/crypto';
import { TEMPLATE_DNS_DEFAULTS, TEMPLATE_DNS_KEYS } from './lib/backend/subscriptionTemplates/dns';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;

const CUSTOM = { direct: ['9.9.9.9', '149.112.112.112'], tunnel: '9.9.9.9' };
const VIEW_DEFAULTS = { ...TEMPLATE_DNS_DEFAULTS, defaults: TEMPLATE_DNS_DEFAULTS };

beforeEach(() => {
  // The re-sync a save schedules never runs on its own here.
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

const audits = async (t: T) =>
  (await t.run((ctx) => ctx.db.query('auditLog').collect())).filter(
    (a) => a.action === 'admin.template_dns.change',
  );
const resyncsScheduled = async (t: T) =>
  (await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect())).filter((f) =>
    f.name.includes('resyncTemplates'),
  ).length;
const store = (t: T, key: string, value: unknown) =>
  t.run((ctx) => upsertSettingRow(ctx, key, JSON.stringify(value)));

async function insertToken(t: T, scopes: string[]): Promise<string> {
  const plaintext = `fsv1_${scopes.join('.')}-${Math.random().toString(36).slice(2)}`;
  const tokenHash = await sha256Hex(plaintext);
  await t.run(async (ctx) => {
    const admin = await ctx.db.insert('adminUsers', {
      username: `tok-${plaintext.slice(-8)}`,
      displayName: 'T',
      isActive: true,
      updatedAt: Date.now(),
    });
    await ctx.db.insert('apiTokens', {
      name: 'test',
      tokenHash,
      tokenPrefix: plaintext.slice(0, 12),
      createdByAdminId: admin,
      scopes,
      subjectType: 'service',
      updatedAt: Date.now(),
    });
  });
  return plaintext;
}

describe('the stored resolvers', () => {
  test('nothing stored is the defaults', async () => {
    const t = convexTest(schema, modules);
    expect(await t.query(internal.templateDns.get, {})).toEqual(TEMPLATE_DNS_DEFAULTS);
    expect(await t.query(internal.templateDns.adminView, {})).toEqual(VIEW_DEFAULTS);
  });

  test('a row that is not usable reads as the default for that field, never as itself', async () => {
    const t = convexTest(schema, modules);
    await store(t, TEMPLATE_DNS_KEYS.direct, ['10.0.0.1']);
    await store(t, TEMPLATE_DNS_KEYS.tunnel, '9.9.9.9');
    expect(await t.query(internal.templateDns.get, {})).toEqual({
      direct: TEMPLATE_DNS_DEFAULTS.direct,
      tunnel: '9.9.9.9',
    });
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', TEMPLATE_DNS_KEYS.tunnel))
        .unique();
      await ctx.db.patch(row!._id, { value: '{not json' });
    });
    expect(await t.query(internal.templateDns.get, {})).toEqual(TEMPLATE_DNS_DEFAULTS);
  });
});

describe('saving', () => {
  test('a change is stored, audited with what it replaced, and starts the re-sync', async () => {
    const t = convexTest(schema, modules);
    expect(await t.mutation(internal.templateDns.set, CUSTOM)).toEqual({
      ...CUSTOM,
      defaults: TEMPLATE_DNS_DEFAULTS,
    });
    expect(await t.query(internal.templateDns.get, {})).toEqual(CUSTOM);
    const log = await audits(t);
    expect(log).toHaveLength(1);
    expect(log[0]!.payload).toEqual({
      direct: '9.9.9.9,149.112.112.112',
      tunnel: '9.9.9.9',
      previousDirect: '1.1.1.1,8.8.8.8',
      previousTunnel: '1.1.1.1',
    });
    expect(await resyncsScheduled(t)).toBe(1);
  });

  test('a save that changes nothing is not audited and starts nothing', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.templateDns.set, TEMPLATE_DNS_DEFAULTS);
    expect(await audits(t)).toHaveLength(0);
    expect(await resyncsScheduled(t)).toBe(0);
  });

  test('anything an app could not use is refused whole: nothing stored, nothing audited', async () => {
    const t = convexTest(schema, modules);
    for (const bad of [
      { direct: ['9.9.9.9', 'dns.example'], tunnel: '9.9.9.9' },
      { direct: ['9.9.9.9'], tunnel: '192.168.1.1' },
      { direct: [], tunnel: '9.9.9.9' },
      { direct: ['9.9.9.9', '9.9.9.9'], tunnel: '9.9.9.9' },
      { direct: ['9.9.9.9'] },
      { tunnel: '9.9.9.9' },
    ])
      await expect(t.mutation(internal.templateDns.set, bad)).rejects.toThrow(/validation/);
    expect(await t.query(internal.templateDns.get, {})).toEqual(TEMPLATE_DNS_DEFAULTS);
    expect(await t.run((ctx) => ctx.db.query('appSettings').collect())).toHaveLength(0);
    expect(await audits(t)).toHaveLength(0);
    expect(await resyncsScheduled(t)).toBe(0);
  });

  test('reset goes back to the defaults, audited once', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.templateDns.set, CUSTOM);
    expect(await t.mutation(internal.templateDns.set, { reset: true })).toEqual(VIEW_DEFAULTS);
    expect(await t.query(internal.templateDns.get, {})).toEqual(TEMPLATE_DNS_DEFAULTS);
    expect(await audits(t)).toHaveLength(2);
    expect(await resyncsScheduled(t)).toBe(2);
  });
});

describe('GET / PATCH /api/v1/admin/template-dns', () => {
  const patch = (t: T, token: string, body: unknown) =>
    t.fetch('/api/v1/admin/template-dns', {
      method: 'PATCH',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

  test('reading needs settings:read, writing settings:write', async () => {
    const t = convexTest(schema, modules);
    const other = await insertToken(t, ['admin:servers:write']);
    const read = await insertToken(t, ['admin:settings:read']);
    const write = await insertToken(t, ['admin:settings:write']);
    const get = (token?: string) =>
      t.fetch('/api/v1/admin/template-dns', {
        headers: token ? { authorization: `Bearer ${token}` } : {},
      });
    expect((await get()).status).toBe(401);
    expect((await get(other)).status).toBe(401);
    const ok = await get(read);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual(VIEW_DEFAULTS);

    expect((await patch(t, read, CUSTOM)).status).toBe(401);
    expect((await patch(t, other, CUSTOM)).status).toBe(401);
    expect(await t.query(internal.templateDns.get, {})).toEqual(TEMPLATE_DNS_DEFAULTS);
    const saved = await patch(t, write, CUSTOM);
    expect(saved.status).toBe(200);
    expect(await saved.json()).toEqual({ ...CUSTOM, defaults: TEMPLATE_DNS_DEFAULTS });
    expect(await t.query(internal.templateDns.get, {})).toEqual(CUSTOM);
  });

  test('a body that is not usable is a 400 that names the entry, and stores nothing', async () => {
    const t = convexTest(schema, modules);
    const write = await insertToken(t, ['admin:settings:write']);
    for (const bad of [
      {},
      { direct: '9.9.9.9', tunnel: '9.9.9.9' },
      { direct: [9], tunnel: '9.9.9.9' },
      { direct: ['9.9.9.9'] },
      { direct: ['9.9.9.9'], tunnel: 'https://dns.example/dns-query' },
    ]) {
      const res = await patch(t, write, bad);
      expect(res.status, JSON.stringify(bad)).toBe(400);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe('validation');
    }
    const named = await patch(t, write, { direct: ['9.9.9.9', '10.1.2.3'], tunnel: '9.9.9.9' });
    expect(((await named.json()) as { error: { message: string } }).error.message).toBe(
      '"10.1.2.3" is not a public IPv4 address',
    );
    expect(await t.query(internal.templateDns.get, {})).toEqual(TEMPLATE_DNS_DEFAULTS);
  });

  test('reset: true goes back to the defaults whatever else the body says', async () => {
    const t = convexTest(schema, modules);
    const write = await insertToken(t, ['admin:settings:write']);
    await patch(t, write, CUSTOM);
    const res = await patch(t, write, { reset: true, direct: ['nope'] });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(VIEW_DEFAULTS);
  });
});
