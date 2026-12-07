/// <reference types="vite/client" />
/**
 * Names taken out of use for good (docs/edges.md "Retiring names the cover
 * site stopped serving"):
 *
 *  - Retire and Burn take the name out of every country's order (Everywhere's
 *    too), close the gaps, and the listener's copy follows; a Move keeps them;
 *  - `edge.sni.autoRetireAfterDays` is off by default; on, the qualify cron
 *    retires a name suspended that long through the operator's path, audited
 *    as automatic, never a listener's last name, and never a name an operator
 *    vouched for ("Works in" mark or a place in an order).
 *
 * Fixtures use `*.example` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { signValue } from './lib/cookies';
import { upsertSettingRow } from './appSettings';
import { DEFAULT_CENSORED_COUNTRIES } from './lib/censoredCountries';
import { SNI_DEFAULTS } from './lib/sniConfig';
import {
  FIXTURE_CONFIG_PROFILE as PROFILE,
  FIXTURE_INBOUND as INBOUND,
  insertPanelServer,
  realityListener,
  registerRelay,
} from './lib/edges/testing/fixtures';

const modules = import.meta.glob('./**/*.*s');
const ADMIN_SIGN_KEY = 'test-admin-sign';
const DAY = 24 * 60 * 60_000;
type T = TestConvex<typeof schema>;
const CC = DEFAULT_CENSORED_COUNTRIES.codes[0]!;

beforeEach(() => {
  // Only the clock: the convex-test scheduler keeps its real timers.
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(Date.UTC(2026, 11, 1, 12));
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', ADMIN_SIGN_KEY);
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

/**
 * One node whose REALITY port carries `names`, a list `fam-a` holding them,
 * a second list `fam-b`. Every name qualifies except `stale.example`, which
 * the cover site refuses and is suspended at once (`suspendAfterFails` 1).
 */
async function seed(names = ['served.example', 'stale.example', 'spare.example']) {
  const t = convexTest(schema, modules);
  await insertPanelServer(t);
  const adminUserId = await t.run((ctx) =>
    ctx.db.insert('adminUsers', {
      username: 'op',
      displayName: 'Op',
      isActive: true,
      updatedAt: Date.now(),
    }),
  );
  const sid = `asid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, {
    sid,
    kind: 'admin',
    adminUserId,
    ttlMs: 3_600_000 * 24 * 400,
  });
  const cookie = `fs_admin_session=${await signValue(sid, ADMIN_SIGN_KEY)}`;
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await t.fetch(`/api/v1/admin/edges/sni/${path}`, {
      method,
      headers: { cookie, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  const serverId = await t.run(async (ctx) => (await ctx.db.query('backendServers').first())!._id);
  await t.run((ctx) =>
    ctx.db.insert('panelProfiles', {
      backendServerId: serverId,
      profileUuid: PROFILE,
      name: 'Default',
      shapeHash: 'x',
      changeToken: 'y',
      digestKeyId: 'k',
      inbounds: [
        {
          tag: 'REALITY_IN',
          inboundUuid: INBOUND,
          protocol: 'vless',
          port: 443,
          network: 'tcp',
          security: 'reality',
          reality: { target: 'target.example:443', serverNames: names },
        },
      ],
      observedAt: Date.now(),
    }),
  );
  const { listenerIds } = await registerRelay(t, {
    listeners: [realityListener({ tlsNames: names })],
  });
  await call('PATCH', 'config', { enabled: true, suspendAfterFails: 1 });
  await t.run((ctx) => upsertSettingRow(ctx, 'edge.render.enabled', 'true'));
  await call('POST', 'families', {
    slug: 'fam-a',
    label: 'Family A',
    targetAddress: 'target.example',
    targetPort: 443,
  });
  await call('POST', 'families', {
    slug: 'fam-b',
    label: 'Family B',
    targetAddress: 'other-cover.example',
    targetPort: 443,
  });
  expect(
    (
      await call('POST', 'families/fam-a/bind', {
        backendSlug: 'panel-a',
        transportTag: 'REALITY_IN',
        takeNames: true,
      })
    ).status,
  ).toBe(200);
  for (const n of (await t.query(internal.sniFamilies.dueForQualification, {})).names)
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: n.id,
      ok: n.name !== 'stale.example',
      ...(n.name === 'stale.example' ? { code: 'q_unreachable' } : { tlsVersion: 'TLSv1.3' }),
    });
  return { t, call, listenerId: listenerIds.a! };
}

const nameRow = (t: T, name: string) =>
  t.run((ctx) =>
    ctx.db
      .query('sniNames')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique(),
  );

const prefRows = (t: T) =>
  t.run(async (ctx) =>
    (await ctx.db.query('sniPreferences').collect())
      .map((r) => ({ country: r.country, name: r.name, rank: r.rank }))
      .sort((a, b) => (a.country === b.country ? a.rank - b.rank : a.country < b.country ? -1 : 1)),
  );

const audits = (t: T, action: string) =>
  t.run(async (ctx) =>
    (await ctx.db.query('auditLog').collect()).filter((r) => r.action === action),
  );

const suspendedSince = async (t: T) => (await nameRow(t, 'stale.example'))!.suspendedAt!;

/** A failed check of `stale.example` at the current clock. */
const failStale = async (t: T) =>
  t.mutation(internal.sniFamilies.recordQualification, {
    id: (await nameRow(t, 'stale.example'))!._id,
    ok: false,
    code: 'q_unreachable',
  });

describe('retire and burn take the name out of every order', () => {
  test.each(['retire', 'burn'] as const)('%s: every country, Everywhere too', async (action) => {
    const { t, call, listenerId } = await seed();
    expect(
      (
        await call('PUT', 'preferences', {
          country: CC,
          names: ['spare.example', 'served.example'],
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await call('PUT', 'preferences', {
          country: '*',
          names: ['served.example', 'spare.example'],
        })
      ).status,
    ).toBe(200);
    const preferredOnListener = async () =>
      (await t.run((ctx) => ctx.db.get(listenerId)))!.tlsNames!.find(
        (n) => n.name === 'spare.example',
      )?.preferredIn ?? [];
    expect((await preferredOnListener()).length).toBe(2);

    expect(
      (await call('POST', `families/fam-a/names/${action}`, { snis: ['spare.example'] })).status,
    ).toBe(200);

    // Gone from both orders; what is left closes up (ranks stay dense).
    expect(await prefRows(t)).toEqual([
      { country: '*', name: 'served.example', rank: 1 },
      { country: CC, name: 'served.example', rank: 1 },
    ]);
    expect(await preferredOnListener()).toEqual([]);
    const change = (await audits(t, 'admin.sni.preference.change')).at(-1)!;
    expect(change.payload).toMatchObject({ country: action, removed: 2, count: 2, moved: 1 });
    expect((await audits(t, `edge.sni.names.${action}`))[0]!.payload).toMatchObject({
      slug: 'fam-a',
      preferences: 2,
    });
    // Counts only: no hostname in any audit row this wrote.
    for (const a of await t.run((ctx) => ctx.db.query('auditLog').collect()))
      expect(JSON.stringify(a.payload ?? {})).not.toContain('.example');
  });

  test('a name already retired loses its leftover preferences on another retire', async () => {
    const { t, call } = await seed();
    await call('PUT', 'preferences', { country: CC, names: ['spare.example'] });
    // A retire from before this build left the preference behind.
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('sniNames')
        .withIndex('by_name', (q) => q.eq('name', 'spare.example'))
        .unique();
      await ctx.db.patch(row!._id, { status: 'retired' });
    });
    await call('POST', 'families/fam-a/names/retire', { snis: ['spare.example'] });
    expect(await prefRows(t)).toEqual([]);
  });

  test('a move to another list keeps them (they are keyed by name)', async () => {
    const { t, call } = await seed();
    await call('PUT', 'preferences', { country: CC, names: ['stale.example', 'served.example'] });
    await call('PUT', 'preferences', { country: '*', names: ['stale.example'] });
    const res = await call('POST', 'families/fam-a/names/move', {
      snis: ['stale.example'],
      to: 'fam-b',
    });
    expect(res.status).toBe(200);
    expect(await prefRows(t)).toEqual([
      { country: '*', name: 'stale.example', rank: 1 },
      { country: CC, name: 'stale.example', rank: 1 },
      { country: CC, name: 'served.example', rank: 2 },
    ]);
  });

  test('"Works in" seeding never prefers a retired name', async () => {
    const { t, call } = await seed();
    await call('POST', 'families/fam-a/names/country', {
      snis: ['spare.example', 'served.example'],
      country: CC,
      state: 'proven',
    });
    await call('POST', 'families/fam-a/names/retire', { snis: ['spare.example'] });
    await t.run(async (ctx) => {
      for (const r of await ctx.db.query('sniPreferences').collect()) await ctx.db.delete(r._id);
      const flag = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'sni.preferences.seededFromMarks'))
        .unique();
      if (flag) await ctx.db.delete(flag._id);
    });
    await t.mutation(internal.sniPreferences.seedFromMarks, {});
    expect(await prefRows(t)).toEqual([{ country: CC, name: 'served.example', rank: 1 }]);
  });
});

describe('retiring a name suspended for long', () => {
  test('off by default: a name suspended for a year stays suspended', async () => {
    expect(SNI_DEFAULTS.autoRetireAfterDays).toBe(0);
    const { t, call } = await seed();
    expect(
      ((await call('GET', 'config')).body.config as Record<string, unknown>).autoRetireAfterDays,
    ).toBe(0);
    const at = (await nameRow(t, 'stale.example'))!;
    expect(at.status).toBe('suspended');
    expect(at.suspendedAt).toBeGreaterThan(0);
    vi.setSystemTime(at.suspendedAt! + 365 * DAY);
    await failStale(t);
    expect(await nameRow(t, 'stale.example')).toMatchObject({
      status: 'suspended',
      suspendedAt: at.suspendedAt,
    });
    expect(await audits(t, 'edge.sni.names.auto_retire')).toEqual([]);
  });

  test('on: retired after N days in a row, through the retire path, audited as automatic', async () => {
    const { t, call, listenerId } = await seed();
    expect((await call('PATCH', 'config', { autoRetireAfterDays: 3 })).status).toBe(200);
    const since = await suspendedSince(t);
    vi.setSystemTime(since + 3 * DAY - 60_000);
    await failStale(t);
    expect((await nameRow(t, 'stale.example'))!.status).toBe('suspended');
    vi.setSystemTime(since + 3 * DAY);
    await failStale(t);
    const row = (await nameRow(t, 'stale.example'))!;
    expect(row.status).toBe('retired');
    expect(row.suspendedAt).toBeUndefined();
    // It had left the port at suspension; it is not handed out now.
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'stale.example')?.status).not.toBe('active');
    const [a] = await audits(t, 'edge.sni.names.auto_retire');
    expect(a).toMatchObject({ actorType: 'system', targetType: 'sni_family' });
    expect(a!.payload).toMatchObject({ slug: 'fam-a', count: 1, afterDays: 3 });
    expect(JSON.stringify(a!.payload)).not.toContain('.example');
    // A retired name is never checked again, so it is retired once.
    vi.setSystemTime(Date.now() + 10 * DAY);
    const due = (await t.query(internal.sniFamilies.dueForQualification, {})).names;
    expect(due.map((n) => n.name)).not.toContain('stale.example');
  });

  test('passing a check stops the clock; a later suspension starts it again', async () => {
    const { t, call } = await seed();
    await call('PATCH', 'config', { autoRetireAfterDays: 3 });
    vi.setSystemTime(Date.now() + 2 * DAY);
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: (await nameRow(t, 'stale.example'))!._id,
      ok: true,
      tlsVersion: 'TLSv1.3',
    });
    expect(await nameRow(t, 'stale.example')).toMatchObject({ status: 'active' });
    expect((await nameRow(t, 'stale.example'))!.suspendedAt).toBeUndefined();
    await failStale(t);
    const since = await suspendedSince(t);
    vi.setSystemTime(since + 2 * DAY);
    await failStale(t);
    expect(await nameRow(t, 'stale.example')).toMatchObject({
      status: 'suspended',
      suspendedAt: since,
    });
  });

  test('a name suspended before the setting existed counts from its next failed check', async () => {
    const { t, call } = await seed();
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('sniNames')
        .withIndex('by_name', (q) => q.eq('name', 'stale.example'))
        .unique();
      await ctx.db.patch(row!._id, { suspendedAt: undefined });
    });
    await call('PATCH', 'config', { autoRetireAfterDays: 3 });
    vi.setSystemTime(Date.now() + 30 * DAY);
    await failStale(t);
    const first = await suspendedSince(t);
    expect(first).toBeGreaterThanOrEqual(Date.now() - 1000);
    expect((await nameRow(t, 'stale.example'))!.status).toBe('suspended');
    vi.setSystemTime(first + 3 * DAY);
    await failStale(t);
    expect((await nameRow(t, 'stale.example'))!.status).toBe('retired');
  });

  test.each(['mark', 'preference'] as const)(
    'a name an operator vouched for (%s) is left for the operator',
    async (kind) => {
      const { t, call } = await seed();
      await call('PATCH', 'config', { autoRetireAfterDays: 3 });
      if (kind === 'mark')
        await call('POST', 'families/fam-a/names/country', {
          snis: ['stale.example'],
          country: CC,
          state: 'proven',
        });
      else await call('PUT', 'preferences', { country: '*', names: ['stale.example'] });
      vi.setSystemTime(Date.now() + 30 * DAY);
      await failStale(t);
      expect((await nameRow(t, 'stale.example'))!.status).toBe('suspended');
      expect(await audits(t, 'edge.sni.names.auto_retire')).toEqual([]);
      if (kind === 'preference') expect((await prefRows(t)).length).toBe(1);
    },
  );

  test("a listener's last name stays on it (keepLast)", async () => {
    const { t, call, listenerId } = await seed(['stale.example']);
    await call('PATCH', 'config', { autoRetireAfterDays: 3 });
    const handedOut = async () =>
      (await t.run((ctx) => ctx.db.get(listenerId)))!.tlsNames!.find(
        (n) => n.name === 'stale.example',
      )?.status;
    // Suspended, but the port's only name: still handed out.
    expect(await handedOut()).toBe('active');
    vi.setSystemTime((await suspendedSince(t)) + 3 * DAY);
    await failStale(t);
    expect((await nameRow(t, 'stale.example'))!.status).toBe('retired');
    expect(await handedOut()).toBe('active');
    const [a] = await audits(t, 'edge.sni.names.auto_retire');
    expect(a!.payload).toMatchObject({ kept: 1, listeners: 0 });
  });

  test('the rollback step clears every suspendedAt', async () => {
    const { t } = await seed();
    expect((await nameRow(t, 'stale.example'))!.suspendedAt).toBeDefined();
    expect(await t.mutation(internal.sniFamilies.clearSuspendedAtForRollback, {})).toEqual({
      cleared: 1,
    });
    expect((await nameRow(t, 'stale.example'))!.suspendedAt).toBeUndefined();
  });
});
