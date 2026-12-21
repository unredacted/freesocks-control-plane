/// <reference types="vite/client" />
/**
 * Member-scaled tables under the read limit: the referral card counts each
 * state by a bounded range ("N+" past the cap), and the retention sweeps for
 * `referrals` (folding into the referrer's archived totals, so the card never
 * shrinks) and `redemptionCodes` (spent + revoked only).
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { REFERRAL_STATS_CAP } from './referrals';

const modules = import.meta.glob('./**/*.*s');
const DAY = 86_400_000;

afterEach(() => {
  vi.unstubAllEnvs();
});

async function seed(t: TestConvex<typeof schema>) {
  return t.run(async (ctx) => {
    const tierId = await ctx.db.insert('tiers', {
      slug: 'free',
      name: 'Free',
      backend: 'remnawave',
      monthlyTrafficGb: 5,
      deviceLimit: 1,
      hwidLimit: 0,
      hwidEnabled: false,
      trafficStrategy: 'MONTH',
      isDefaultFree: true,
      isActive: true,
      priority: 0,
      expirationDaysAfterMembershipLapse: 7,
      updatedAt: Date.now(),
    });
    const referrer = await ctx.db.insert('users', {
      tierId,
      status: 'active',
      referralCode: 'FSR-AAAA-BBBB',
      updatedAt: Date.now(),
    });
    return { tierId, referrer };
  });
}

type RefRow = {
  status: Doc<'referrals'>['status'];
  updatedAt: number;
  days?: number;
};

async function addReferrals(
  t: TestConvex<typeof schema>,
  tierId: Id<'tiers'>,
  referrer: Id<'users'>,
  rows: RefRow[],
): Promise<Id<'referrals'>[]> {
  return t.run(async (ctx) => {
    const ids: Id<'referrals'>[] = [];
    for (const r of rows) {
      const referee = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        updatedAt: Date.now(),
      });
      ids.push(
        await ctx.db.insert('referrals', {
          referrerUserId: referrer,
          refereeUserId: referee,
          status: r.status,
          ...(r.days !== undefined ? { referrerBonusDaysGranted: r.days } : {}),
          updatedAt: r.updatedAt,
        }),
      );
    }
    return ids;
  });
}

describe('referrals.getStats', () => {
  test('counts per state and adds the archived totals', async () => {
    const t = convexTest(schema, modules);
    const { tierId, referrer } = await seed(t);
    const now = Date.now();
    await addReferrals(t, tierId, referrer, [
      { status: 'pending', updatedAt: now },
      { status: 'pending', updatedAt: now },
      { status: 'converted', updatedAt: now },
      { status: 'rewarded', updatedAt: now, days: 7 },
      { status: 'void', updatedAt: now },
    ]);
    await t.run((ctx) =>
      ctx.db.patch(referrer, {
        referralTotalsArchived: { invited: 10, converted: 3, bonusDaysEarned: 21 },
      }),
    );
    const res = await t.query(internal.referrals.getStats, { userId: referrer });
    expect(res).toEqual({
      code: 'FSR-AAAA-BBBB',
      stats: { invited: 15, converted: 5, pending: 2, bonusDaysEarned: 28 },
    });
  });

  test('a state past the cap is counted to the cap and marked as a lower bound', async () => {
    const t = convexTest(schema, modules);
    const { tierId, referrer } = await seed(t);
    const now = Date.now();
    // A farmed code: more pending sign-ups than the card ever reads.
    await t.run(async (ctx) => {
      for (let i = 0; i < REFERRAL_STATS_CAP + 5; i++)
        await ctx.db.insert('referrals', {
          referrerUserId: referrer,
          // The referee id only needs to be a users id; the card never reads it.
          refereeUserId: referrer,
          status: 'pending',
          updatedAt: now,
        });
    });
    await addReferrals(t, tierId, referrer, [{ status: 'rewarded', updatedAt: now, days: 7 }]);
    const res = await t.query(internal.referrals.getStats, { userId: referrer });
    expect(res!.stats).toEqual({
      invited: REFERRAL_STATS_CAP + 1,
      converted: 1,
      pending: REFERRAL_STATS_CAP,
      bonusDaysEarned: 7,
      capped: { invited: true, converted: false, pending: true, bonusDaysEarned: false },
    });
  });
});

describe('retention.sweepReferrals', () => {
  test('deletes settled rows past 90 days and pending past 365; folds them into the totals', async () => {
    const t = convexTest(schema, modules);
    const { tierId, referrer } = await seed(t);
    const now = Date.now();
    const [oldRewarded, newRewarded, oldVoid, oldConverted, oldPending, newPending] =
      await addReferrals(t, tierId, referrer, [
        { status: 'rewarded', updatedAt: now - 100 * DAY, days: 7 },
        { status: 'rewarded', updatedAt: now - 10 * DAY, days: 5 },
        { status: 'void', updatedAt: now - 100 * DAY },
        // A reward still vesting is never swept, whatever its age.
        { status: 'converted', updatedAt: now - 400 * DAY },
        { status: 'pending', updatedAt: now - 400 * DAY },
        { status: 'pending', updatedAt: now - 100 * DAY },
      ]);
    const before = await t.query(internal.referrals.getStats, { userId: referrer });

    const res = await t.mutation(internal.retention.sweepReferrals, {});
    expect(res.removed).toBe(3);
    const left = await t.run(async (ctx) =>
      (await ctx.db.query('referrals').collect()).map((r) => r._id),
    );
    expect(left.sort()).toEqual([newRewarded, oldConverted, newPending].sort());
    expect(left).not.toContain(oldRewarded);
    expect(left).not.toContain(oldVoid);
    expect(left).not.toContain(oldPending);

    // The card keeps its totals; the expired sign-up is no longer pending (a
    // purchase now credits no one) but still counts as invited.
    const after = await t.query(internal.referrals.getStats, { userId: referrer });
    expect(after!.stats).toEqual({ ...before!.stats, pending: before!.stats.pending - 1 });
    expect((await t.run((ctx) => ctx.db.get(referrer)))!.referralTotalsArchived).toEqual({
      invited: 3,
      converted: 1,
      bonusDaysEarned: 7,
    });
    // Its heartbeat is recorded.
    const beat = await t.run((ctx) =>
      ctx.db
        .query('cronHeartbeats')
        .withIndex('by_name', (q) => q.eq('name', 'retention-referrals'))
        .unique(),
    );
    expect(beat).not.toBeNull();
  });

  test('settled rows outlive the month they vested in, however short the window is set', async () => {
    vi.stubEnv('REFERRAL_SETTLED_RETENTION_DAYS', '1');
    const t = convexTest(schema, modules);
    const { tierId, referrer } = await seed(t);
    const now = Date.now();
    await addReferrals(t, tierId, referrer, [
      // The monthly reward cap still counts this one.
      { status: 'rewarded', updatedAt: now - 20 * DAY, days: 7 },
      { status: 'rewarded', updatedAt: now - 40 * DAY, days: 7 },
    ]);
    expect((await t.mutation(internal.retention.sweepReferrals, {})).removed).toBe(1);
  });

  test('a full page re-queues the sweep; a short page stops', async () => {
    const t = convexTest(schema, modules);
    const { tierId, referrer } = await seed(t);
    const now = Date.now();
    await addReferrals(t, tierId, referrer, [
      { status: 'void', updatedAt: now - 100 * DAY },
      { status: 'void', updatedAt: now - 100 * DAY },
      { status: 'void', updatedAt: now - 100 * DAY },
    ]);
    const scheduled = () =>
      t.run(async (ctx) =>
        (await ctx.db.system.query('_scheduled_functions').collect()).filter((f) =>
          f.name.includes('sweepReferrals'),
        ),
      );
    expect((await t.mutation(internal.retention.sweepReferrals, { limit: 2 })).removed).toBe(2);
    expect(await scheduled()).toHaveLength(1);
    expect(
      (await t.mutation(internal.retention.sweepReferrals, { limit: 2, rounds: 1 })).removed,
    ).toBe(1);
    expect(await scheduled()).toHaveLength(1);
    expect((await t.run((ctx) => ctx.db.get(referrer)))!.referralTotalsArchived?.invited).toBe(3);
  });
});

describe('retention.sweepRedemptionCodes', () => {
  test('deletes spent and revoked codes past 365 days; active codes stay at any age', async () => {
    const t = convexTest(schema, modules);
    const { tierId } = await seed(t);
    const now = Date.now();
    const mk = (prefix: string, status: Doc<'redemptionCodes'>['status'], age: number) =>
      t.run((ctx) =>
        ctx.db.insert('redemptionCodes', {
          codeHash: `hash-${prefix}`,
          codePrefix: prefix,
          tierId,
          durationDays: 30,
          status,
          updatedAt: now - age * DAY,
        }),
      );
    const oldRedeemed = await mk('A', 'redeemed', 400);
    const newRedeemed = await mk('B', 'redeemed', 100);
    const oldRevoked = await mk('C', 'revoked', 400);
    const oldActive = await mk('D', 'active', 800);

    const res = await t.mutation(internal.retention.sweepRedemptionCodes, {});
    expect(res.removed).toBe(2);
    const left = await t.run(async (ctx) =>
      (await ctx.db.query('redemptionCodes').collect()).map((c) => c._id),
    );
    expect(left.sort()).toEqual([newRedeemed, oldActive].sort());
    expect(left).not.toContain(oldRedeemed);
    expect(left).not.toContain(oldRevoked);
  });
});
