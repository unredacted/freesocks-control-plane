/// <reference types="vite/client" />
/**
 * The two session-security readiness signals (convex/sessionPosture.ts) and
 * how statusSummary reports them: the per-reason tally of cookie-only sign-ins
 * (POP_REQUIRED) and the admin cookie sealing stamps (FS_HPKE_ADMIN_REQUIRED).
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { AdminStatusSummary } from '../src/shared/contracts/admin';
import {
  ADMIN_UNSEALED_WINDOW_MS,
  STAMP_EVERY_MS,
  readAdminSealing,
  readUnboundLogins,
} from './sessionPosture';

const modules = import.meta.glob('./**/*.*s');
const DAY = 86_400_000;
const T0 = Date.UTC(2031, 5, 10, 12);

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

function at(ms: number) {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(ms);
}

describe('unbound sign-in tally', () => {
  test('counts per reason per UTC day; the read window and the 30-day keep both trim', async () => {
    const t = convexTest(schema, modules);
    at(T0 - 40 * DAY);
    await t.mutation(internal.sessionPosture.recordUnboundLogin, { reason: 'timeout' });
    at(T0 - 10 * DAY);
    await t.mutation(internal.sessionPosture.recordUnboundLogin, { reason: 'storage' });
    at(T0 - DAY);
    await t.mutation(internal.sessionPosture.recordUnboundLogin, { reason: 'storage' });
    at(T0);
    await t.mutation(internal.sessionPosture.recordUnboundLogin, { reason: 'no-worker' });
    await t.mutation(internal.sessionPosture.recordUnboundLogin, { reason: 'not-a-reason' });

    const week = await t.run((ctx) => readUnboundLogins(ctx.db, T0, 7));
    expect(week.total).toBe(3);
    expect(week.byReason).toMatchObject({ storage: 1, 'no-worker': 1, unreported: 1, timeout: 0 });
    const month = await t.run((ctx) => readUnboundLogins(ctx.db, T0, 30));
    expect(month.byReason.storage).toBe(2);
    // The 40-day-old day was dropped from the row on a later write.
    const raw = await t.run((ctx) =>
      ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'stats:popUnboundLogins'))
        .unique(),
    );
    expect(Object.keys(JSON.parse(raw!.value).days)).toHaveLength(3);
  });
});

describe('admin sealing stamps', () => {
  test('a stamp is coarse: a second call inside STAMP_EVERY_MS writes nothing', async () => {
    const t = convexTest(schema, modules);
    at(T0);
    await t.mutation(internal.sessionPosture.recordAdminSealing, { sealed: false });
    at(T0 + STAMP_EVERY_MS - 1);
    await t.mutation(internal.sessionPosture.recordAdminSealing, { sealed: false });
    expect((await t.run((ctx) => readAdminSealing(ctx.db, T0))).lastUnsealedAt).toBe(T0);
    at(T0 + STAMP_EVERY_MS + 1);
    await t.mutation(internal.sessionPosture.recordAdminSealing, { sealed: false });
    expect((await t.run((ctx) => readAdminSealing(ctx.db, T0))).lastUnsealedAt).toBe(
      T0 + STAMP_EVERY_MS + 1,
    );
  });

  test('ready = sealed evidence and no unsealed call inside the window', async () => {
    const t = convexTest(schema, modules);
    const read = (now: number) => t.run((ctx) => readAdminSealing(ctx.db, now));
    expect((await read(T0)).readyToEnable).toBe(false); // no evidence at all
    at(T0);
    await t.mutation(internal.sessionPosture.recordAdminSealing, { sealed: false });
    expect((await read(T0)).readyToEnable).toBe(false); // only unsealed seen
    at(T0 + DAY);
    await t.mutation(internal.sessionPosture.recordAdminSealing, { sealed: true });
    expect((await read(T0 + DAY)).readyToEnable).toBe(false); // unsealed still recent
    expect((await read(T0 + ADMIN_UNSEALED_WINDOW_MS + 1)).readyToEnable).toBe(true);
  });
});

describe('statusSummary', () => {
  test('reports the admin knob, its readiness, the tally and the environment', async () => {
    const t = convexTest(schema, modules);
    vi.stubEnv('FS_HPKE_ADMIN_REQUIRED', 'true');
    vi.stubEnv('ENVIRONMENT', 'development');
    await t.mutation(internal.sessionPosture.recordAdminSealing, { sealed: true });
    await t.mutation(internal.sessionPosture.recordUnboundLogin, { reason: 'crypto' });
    const s = AdminStatusSummary.parse(await t.query(internal.adminApi.statusSummary, {}));
    expect(s.environment).toBe('development');
    expect(s.hpke.required).toBe(false);
    expect(s.hpke.admin).toMatchObject({
      required: true,
      readyToEnable: true,
      lastUnsealedAt: null,
    });
    expect(s.hpke.admin?.lastSealedAt).toMatch(/^\d{4}-/);
    expect(s.pop.unboundLogins).toMatchObject({ days: 7, total: 1 });
    expect(s.pop.unboundLogins?.byReason.crypto).toBe(1);
  });

  test('the legacy FS_E2EE_ADMIN_REQUIRED spelling reads as on; ENVIRONMENT defaults to production', async () => {
    const t = convexTest(schema, modules);
    vi.stubEnv('FS_E2EE_ADMIN_REQUIRED', 'true');
    vi.stubEnv('ENVIRONMENT', undefined as unknown as string);
    const s = AdminStatusSummary.parse(await t.query(internal.adminApi.statusSummary, {}));
    expect(s.hpke.admin?.required).toBe(true);
    expect(s.environment).toBe('production');
  });

  test('a pre-change backend payload still parses (additive defaults)', () => {
    const s = AdminStatusSummary.parse({
      users: { active: 0, grace: 0, disabled: 0, deleted: 0, inactive: 0 },
      totals: { backends: 0, activeBackends: 0, healthyBackends: 0, keys: 0 },
      backends: [],
      healthcheck: { ok: false, lastOkAt: null, staleSeconds: null },
      hpke: { required: true },
      generatedAt: new Date(T0).toISOString(),
    });
    expect(s.hpke.admin).toBeNull();
    expect(s.pop.unboundLogins).toBeNull();
    expect(s.environment).toBe('production');
  });
});
