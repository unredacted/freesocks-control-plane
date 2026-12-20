/// <reference types="vite/client" />
/**
 * Which app fetched a key (lib/subscriptionApps.ts) and the record of it
 * (convex/appsSeen.ts): every User-Agent in the inventory names its catalog
 * app, the record keeps a coarse id and a time only, and the account page's
 * line follows the catalog's `autoRefresh` (`off`, `never`), never an unknown app.
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import { appUserAgents } from '../tests/compat/userAgents';
import schema from './schema';
import { internal } from './_generated/api';
import { DEFAULT_CLIENTS } from './lib/clientCatalog';
import {
  APP_SEEN_MAX,
  APP_SEEN_RESTAMP_MS,
  APP_SEEN_WINDOW_MS,
  SUBSCRIPTION_APPS,
  appSeenDue,
  manualRefreshAppOf,
  noteAppSeen,
  subscriptionAppOf,
} from './lib/subscriptionApps';
import { APP_SEEN_RECORD_DELAY_MS, noteSubscriptionApp } from './appsSeen';

const modules = import.meta.glob('./**/*.*s');

/**
 * Inventory apps whose default User-Agent another app sends too: read as that
 * app (Prizrak-Box with its device id off sends Clash Verge Rev's).
 */
const SHARED_UA: Record<string, string> = { 'clash-verge/v2.3.0': 'Clash Verge Rev' };
const defaultNames = new Set(DEFAULT_CLIENTS.map((c) => c.name));

describe('the app a User-Agent names', () => {
  const rows = appUserAgents.flatMap((a) => a.userAgents.map((ua) => [a.app, ua, a] as const));

  test.each(rows)('%s: %s', (_app, ua, entry) => {
    const app = subscriptionAppOf(ua);
    if (SHARED_UA[ua]) return expect(app?.name).toBe(SHARED_UA[ua]);
    // Outline fetches with Go's default User-Agent, which any Go program sends.
    if (entry.catalog === 'Outline') return expect(app).toBeUndefined();
    if (entry.catalog) return expect(app?.name).toBe(entry.catalog);
    // An app the catalog leaves out is never read as a catalog app.
    if (app) expect(defaultNames.has(app.name), `${ua} → ${app.name}`).toBe(false);
  });

  test('every enabled catalog app is told apart, Outline aside (Go default User-Agent)', () => {
    for (const c of DEFAULT_CLIENTS.filter((x) => x.enabled && x.name !== 'Outline'))
      expect(
        SUBSCRIPTION_APPS.some((a) => a.name === c.name),
        c.name,
      ).toBe(true);
  });

  test('a User-Agent any program sends is no app', () => {
    for (const ua of [
      undefined,
      null,
      '',
      '   ',
      'Go-http-client/1.1',
      'ktor-client',
      'clash.meta/v1.19.34',
      'curl/8.7.1',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    ])
      expect(subscriptionAppOf(ua), String(ua)).toBeUndefined();
  });

  test('v2rayNG and v2rayN stay apart, and ids are unique', () => {
    expect(subscriptionAppOf('v2rayNG/2.3.15')?.id).toBe('v2rayng');
    expect(subscriptionAppOf('v2rayN/7.25.6')?.id).toBe('v2rayn');
    expect(new Set(SUBSCRIPTION_APPS.map((a) => a.id)).size).toBe(SUBSCRIPTION_APPS.length);
  });
});

describe('the record', () => {
  const now = 1_800_000_000_000;

  test('due when the app is new or its stamp is older than the restamp', () => {
    expect(appSeenDue(undefined, 'v2rayng', now)).toBe(true);
    const stored = [{ app: 'v2rayng', at: now - 60_000 }];
    expect(appSeenDue(stored, 'v2rayng', now)).toBe(false);
    expect(appSeenDue(stored, 'hiddify', now)).toBe(true);
    expect(appSeenDue(stored, 'v2rayng', now + APP_SEEN_RESTAMP_MS)).toBe(true);
  });

  test('newest first, old and unknown ids dropped, capped', () => {
    const stored = [
      { app: 'hiddify', at: now - 1000 },
      { app: 'karing', at: now - APP_SEEN_WINDOW_MS },
      { app: 'gone-app', at: now - 10 },
      { app: 'v2rayng', at: now - 5000 },
    ];
    expect(noteAppSeen(stored, 'v2rayng', now)).toEqual([
      { app: 'v2rayng', at: now },
      { app: 'hiddify', at: now - 1000 },
    ]);
    const many = SUBSCRIPTION_APPS.slice(0, 8).map((a, i) => ({ app: a.id, at: now - i - 1 }));
    expect(noteAppSeen(many, 'happ', now)).toHaveLength(APP_SEEN_MAX);
  });

  test('the line names an app the catalog marks as not refreshing, else none', () => {
    const catalog = [
      { name: 'v2rayNG', autoRefresh: 'off' },
      { name: 'Anywhere', autoRefresh: 'never' },
      { name: 'Hiddify', autoRefresh: 'on' },
      { name: 'Karing' },
    ];
    const seen = (app: string, ago = 1000) => [{ app, at: now - ago }];
    expect(manualRefreshAppOf(seen('v2rayng'), catalog, now)).toEqual({
      name: 'v2rayNG',
      refresh: 'off',
    });
    expect(manualRefreshAppOf(seen('anywhere'), catalog, now)).toEqual({
      name: 'Anywhere',
      refresh: 'never',
    });
    expect(manualRefreshAppOf(seen('hiddify'), catalog, now)).toBeNull();
    // Not judged, or no row names it: no line.
    expect(manualRefreshAppOf(seen('karing'), catalog, now)).toBeNull();
    expect(manualRefreshAppOf(seen('happ'), catalog, now)).toBeNull();
    expect(manualRefreshAppOf(seen('not-an-app'), catalog, now)).toBeNull();
    expect(manualRefreshAppOf(undefined, catalog, now)).toBeNull();
    // Out of the window: no line.
    expect(manualRefreshAppOf(seen('v2rayng', APP_SEEN_WINDOW_MS), catalog, now)).toBeNull();
    // A refreshing app on another device does not hide it; names match case-insensitively.
    expect(
      manualRefreshAppOf(
        [
          { app: 'hiddify', at: now - 10 },
          { app: 'v2rayng', at: now - 1000 },
        ],
        [{ name: 'V2RAYNG', autoRefresh: 'never' }],
        now,
      ),
    ).toEqual({ name: 'V2RAYNG', refresh: 'never' });
  });
});

describe('appsSeen.record', () => {
  async function seed(state: 'active' | 'disabled' = 'active') {
    const t = convexTest(schema, modules);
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
      return ctx.db.insert('subscriptions', {
        userId,
        backend: 'remnawave',
        backendUserId: 'u',
        backendShortId: 's',
        subscriptionUrl: 'https://panel.example/sub/s',
        subscriptionMirrors: [],
        state,
        updatedAt: Date.now(),
      });
    });
    return { t, subId };
  }

  test('keeps the coarse id and a time only, once per restamp', async () => {
    const { t, subId } = await seed();
    await t.mutation(internal.appsSeen.record, { subscriptionId: subId, app: 'v2rayng' });
    const first = await t.run((ctx) => ctx.db.get(subId));
    expect(first?.appsSeen).toEqual([{ app: 'v2rayng', at: expect.any(Number) }]);
    await t.mutation(internal.appsSeen.record, { subscriptionId: subId, app: 'v2rayng' });
    expect((await t.run((ctx) => ctx.db.get(subId)))?.appsSeen).toEqual(first?.appsSeen);
  });

  test('never an id outside the list, never a key that is not live', async () => {
    const { t, subId } = await seed();
    await t.mutation(internal.appsSeen.record, {
      subscriptionId: subId,
      app: 'v2rayNG/2.3.15',
    });
    expect((await t.run((ctx) => ctx.db.get(subId)))?.appsSeen).toBeUndefined();
    const other = await seed('disabled');
    await other.t.mutation(internal.appsSeen.record, {
      subscriptionId: other.subId,
      app: 'v2rayng',
    });
    expect((await other.t.run((ctx) => ctx.db.get(other.subId)))?.appsSeen).toBeUndefined();
  });

  test('the rollback step clears every record and stops new ones until resumed', async () => {
    const { t, subId } = await seed();
    await t.mutation(internal.appsSeen.record, { subscriptionId: subId, app: 'hiddify' });
    expect(await t.mutation(internal.appsSeen.clearForRollback, {})).toEqual({
      cleared: 1,
      done: true,
    });
    await t.mutation(internal.appsSeen.record, { subscriptionId: subId, app: 'hiddify' });
    expect((await t.run((ctx) => ctx.db.get(subId)))?.appsSeen).toBeUndefined();
    expect(await t.mutation(internal.appsSeen.resumeRecords, {})).toEqual({ resumed: true });
    await t.mutation(internal.appsSeen.record, { subscriptionId: subId, app: 'hiddify' });
    expect((await t.run((ctx) => ctx.db.get(subId)))?.appsSeen).toHaveLength(1);
  });
});

describe('the route part', () => {
  const now = 1_800_000_000_000;
  const scheduler = () => {
    const calls: unknown[] = [];
    const delays: number[] = [];
    return {
      calls,
      delays,
      ctx: {
        scheduler: {
          runAfter: async (ms: number, _fn: unknown, args: unknown) => {
            delays.push(ms);
            calls.push(args);
            return 'job' as never;
          },
        },
      } as never,
    };
  };
  const sub = (appsSeen?: { app: string; at: number }[], state = 'active') =>
    ({ _id: 'sub1', state, appsSeen }) as never;

  test('schedules the id, never the User-Agent, and only when due', async () => {
    const s = scheduler();
    await noteSubscriptionApp(s.ctx, sub(), 'v2rayNG/2.3.15', now);
    expect(s.calls).toEqual([{ subscriptionId: 'sub1', app: 'v2rayng' }]);
    // Never at once: the route writes the same row itself (the guess, the stamp).
    expect(s.delays).toEqual([APP_SEEN_RECORD_DELAY_MS]);
    expect(APP_SEEN_RECORD_DELAY_MS).toBeGreaterThan(0);
    await noteSubscriptionApp(
      s.ctx,
      sub([{ app: 'v2rayng', at: now - 1000 }]),
      'v2rayNG/2.3.15',
      now,
    );
    await noteSubscriptionApp(s.ctx, sub(), 'Go-http-client/1.1', now);
    await noteSubscriptionApp(s.ctx, sub(undefined, 'disabled'), 'v2rayNG/2.3.15', now);
    expect(s.calls).toHaveLength(1);
  });
});
