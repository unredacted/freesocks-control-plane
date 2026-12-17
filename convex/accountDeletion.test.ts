/// <reference types="vite/client" />
/**
 * Member account deletion (convex/accountDeletion.ts): the whole cascade
 * through the HTTP route, a backend failure that leaves everything in place
 * and is retried, the abandon path, the paid-membership guard, and the
 * maintained counters against a fresh recount.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { signValue } from './lib/cookies';
import { relayReportMarkKey } from './lib/relayReportMark';
import { __setS3SendForTests, type S3Op } from './storage';
import { DELETE_MAX_ATTEMPTS, DELETE_RETRY_BASE_MS } from './accountDeletion';
import { ACCOUNT_DELETE_CONFIRM } from '../src/shared/contracts/accountDelete';

const modules = import.meta.glob('./**/*.*s');
const SIGN_KEY = 'test-sign';
const DAY = 86_400_000;
const PANEL = 'https://panel.test.example';

type T = TestConvex<typeof schema>;

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubEnv('SESSION_SIGNING_KEY', SIGN_KEY);
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('EDGE_MARK_PEPPER', 'test-mark-pepper');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  vi.stubEnv('TRUSTED_PROXY', 'true');
});
afterEach(() => {
  __setS3SendForTests(null);
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

/** The panel answers every call with `status` (204 = the user is deleted). */
function panelAnswers(status: number) {
  const calls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${String(input)}`);
      return status === 204 ? new Response(null, { status }) : new Response('boom', { status });
    }),
  );
  return calls;
}

function s3Recorder() {
  const deleted: string[] = [];
  __setS3SendForTests(async (_p, op: S3Op) => {
    if (op.kind === 'delete') deleted.push(op.key);
  });
  return deleted;
}

interface Seed {
  userId: Id<'users'>;
  otherId: Id<'users'>;
  activeSub: Id<'subscriptions'>;
  graceSub: Id<'subscriptions'>;
  deadSub: Id<'subscriptions'>;
  paidOrder: Id<'billingOrders'>;
  giftOrder: Id<'billingOrders'>;
  boughtCode: Id<'redemptionCodes'>;
  redeemedCode: Id<'redemptionCodes'>;
  othersAudit: Id<'auditLog'>;
}

/** A paid member with every kind of row an account can have, plus a bystander. */
async function seedAccount(t: T, opts: { paid?: boolean } = {}): Promise<Seed> {
  const now = Date.now();
  return t.run(async (ctx) => {
    const tier = (slug: string, isDefaultFree: boolean) =>
      ctx.db.insert('tiers', {
        slug,
        name: slug,
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree,
        isActive: true,
        priority: isDefaultFree ? 0 : 10,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: now,
      });
    const freeTier = await tier('free', true);
    const memberTier = await tier('member', false);
    const userId = await ctx.db.insert('users', {
      tierId: opts.paid === false ? freeTier : memberTier,
      status: 'active',
      ...(opts.paid === false ? {} : { membershipExpiresAt: now + 30 * DAY }),
      supportId: 'FS-AAAA-BBBB',
      referralCode: 'FSR-AAAA-BBBB',
      accountIdHash: 'hash-of-the-number',
      accountIdPrefix: '1234',
      updatedAt: now,
    });
    const otherId = await ctx.db.insert('users', {
      tierId: freeTier,
      status: 'active',
      updatedAt: now,
    });
    const serverId = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'RW',
      slug: 'rw',
      config: { type: 'remnawave', baseUrl: PANEL, apiToken: 'tkn' },
      isActive: true,
      priority: 0,
      keyCount: 3,
      updatedAt: now,
    });
    const sub = (buid: string, state: 'active' | 'disabled' | 'deleted', extra = {}) =>
      ctx.db.insert('subscriptions', {
        userId,
        backend: 'remnawave',
        backendUserId: buid,
        backendShortId: `${buid}-s`,
        backendServerId: serverId,
        subscriptionUrl: `${PANEL}/sub/${buid}`,
        subscriptionMirrors: [],
        state,
        updatedAt: now,
        ...extra,
      });
    const activeSub = await sub('bu-active', 'active', {
      subToken: 'tok-active',
      subscriptionMirrors: [
        { provider: 'p1', publicUrl: 'https://cdn.test/obj-a', objectPath: 'obj-a' },
      ],
    });
    // A regenerated key still in its 24 h grace, mirrors and all.
    const graceSub = await sub('bu-grace', 'disabled', {
      subToken: 'tok-grace',
      deletedAt: now + DAY,
      subscriptionMirrors: [
        { provider: 'p1', publicUrl: 'https://cdn.test/obj-g', objectPath: 'obj-g' },
      ],
    });
    // A key torn down earlier, its row kept until the retention sweep.
    const deadSub = await sub('bu-dead', 'deleted', { deletedAt: now - DAY });
    await ctx.db.insert('mirrorProviders', {
      name: 'p1',
      endpoint: 'https://s3.invalid',
      bucket: 'b',
      publicUrl: 'https://cdn.test',
      region: 'auto',
      accessKeyId: 'ak',
      secretAccessKey: 'sk',
      isActive: true,
      priority: 0,
      updatedAt: now,
    });
    await ctx.db.insert('subscriptionBodies', {
      subscriptionId: activeSub,
      ua: 'clash',
      at: now,
      entry: 'body',
    });
    await ctx.db.insert('tierHistory', {
      userId,
      toTierId: memberTier,
      reason: 'billing',
      triggeredBy: 'webhook',
    } as never);
    await ctx.db.insert('referrals', {
      referrerUserId: userId,
      refereeUserId: otherId,
      status: 'pending',
      updatedAt: now,
    });
    await ctx.db.insert('referrals', {
      referrerUserId: otherId,
      refereeUserId: userId,
      status: 'rewarded',
      updatedAt: now,
    });
    await ctx.db.insert('memberPasskeyCredentials', {
      userId,
      credentialId: 'cred-1',
      publicKey: 'pk',
      counter: 0,
    });
    await ctx.db.insert('memberWebauthnRegistrationChallenges', {
      userId,
      challenge: 'c',
      expiresAt: now + 60_000,
    });
    const adminId = await ctx.db.insert('adminUsers', {
      username: 'op',
      displayName: 'Op',
      isActive: true,
      updatedAt: now,
    });
    await ctx.db.insert('apiTokens', {
      name: 'member token',
      tokenHash: 'th',
      tokenPrefix: 'fsv1_x',
      createdByAdminId: adminId,
      scopes: ['account:read'],
      subjectType: 'user',
      subjectUserId: userId,
      updatedAt: now,
    });
    const order = (status: 'paid' | 'pending', extra = {}) =>
      ctx.db.insert('billingOrders', {
        processor: 'stripe',
        opaqueRef: `ref-${status}`,
        userId,
        tierId: memberTier,
        durationDays: 30,
        amountCents: 500,
        currency: 'usd',
        status,
        kind: 'self',
        updatedAt: now,
        ...extra,
      } as never);
    const paidOrder = await order('paid', { paidAt: now - DAY });
    const giftOrder = await order('pending', {
      kind: 'gift',
      giftReveal: ['GIFT-PLAINTEXT'],
      giftRevealPending: true,
    });
    const code = (extra: object) =>
      ctx.db.insert('redemptionCodes', {
        codeHash: `h-${Math.random()}`,
        codePrefix: 'FSC',
        tierId: memberTier,
        durationDays: 30,
        status: 'active',
        updatedAt: now,
        ...extra,
      });
    const boughtCode = await code({ purchasedByUserId: userId });
    const redeemedCode = await code({
      status: 'redeemed',
      redeemedByUserId: userId,
      redeemedAt: now,
    });
    await ctx.db.insert('auditLog', {
      actorType: 'member',
      actorId: userId,
      action: 'subscription.switch_mode',
    });
    await ctx.db.insert('auditLog', {
      actorType: 'admin',
      actorId: adminId,
      action: 'admin.user.update',
      targetType: 'user',
      targetId: userId,
    });
    const othersAudit = await ctx.db.insert('auditLog', {
      actorType: 'member',
      actorId: otherId,
      action: 'subscription.switch_mode',
    });
    const mark = await relayReportMarkKey(userId);
    await ctx.db.insert('relayReportMarks', { key: mark!, firstAt: now, expiresAt: now + DAY });
    return {
      userId,
      otherId,
      activeSub,
      graceSub,
      deadSub,
      paidOrder,
      giftOrder,
      boughtCode,
      redeemedCode,
      othersAudit,
    };
  });
}

async function memberCookie(t: T, userId: Id<'users'>) {
  const sid = `sid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'member', userId, ttlMs: 3_600_000 });
  return `fs_session=${await signValue(sid, SIGN_KEY)}`;
}

/** Every row still tied to the account, by table. */
async function residue(t: T, userId: Id<'users'>) {
  return t.run(async (ctx) => {
    const byUser = async (
      table:
        'subscriptions' | 'tierHistory' | 'billingOrders' | 'memberPasskeyCredentials' | 'sessions',
    ) =>
      (
        await ctx.db
          .query(table)
          .withIndex('by_user', (q) => q.eq('userId', userId))
          .collect()
      ).length;
    const asReferee = await ctx.db
      .query('referrals')
      .withIndex('by_referee', (q) => q.eq('refereeUserId', userId))
      .collect();
    const asReferrer = await ctx.db
      .query('referrals')
      .withIndex('by_referrer', (q) => q.eq('referrerUserId', userId))
      .collect();
    return {
      user: (await ctx.db.get(userId)) !== null,
      subscriptions: await byUser('subscriptions'),
      tierHistory: await byUser('tierHistory'),
      billingOrders: await byUser('billingOrders'),
      passkeys: await byUser('memberPasskeyCredentials'),
      sessions: await byUser('sessions'),
      challenges: (
        await ctx.db
          .query('memberWebauthnRegistrationChallenges')
          .withIndex('by_user_expires', (q) => q.eq('userId', userId))
          .collect()
      ).length,
      tokens: (
        await ctx.db
          .query('apiTokens')
          .withIndex('by_subject_user', (q) => q.eq('subjectUserId', userId))
          .collect()
      ).length,
      referrals: asReferee.length + asReferrer.length,
      codes: (await ctx.db.query('redemptionCodes').collect()).filter(
        (c) => c.purchasedByUserId === userId || c.redeemedByUserId === userId,
      ).length,
      audit: (await ctx.db.query('auditLog').collect()).filter(
        (a) => a.actorId === userId || a.targetId === userId,
      ).length,
      bodies: (await ctx.db.query('subscriptionBodies').collect()).length,
      relayMarks: (await ctx.db.query('relayReportMarks').collect()).length,
    };
  });
}

const GONE = {
  user: false,
  subscriptions: 0,
  tierHistory: 0,
  billingOrders: 0,
  passkeys: 0,
  sessions: 0,
  challenges: 0,
  tokens: 0,
  referrals: 0,
  codes: 0,
  audit: 0,
  bodies: 0,
  relayMarks: 0,
};

/** The maintained counters equal a fresh recount (the deletion kept them right). */
async function expectCountersExact(t: T) {
  const users = await t.query(internal.userStats.getUserCounts, {});
  const sessions = await t.query(internal.userStats.getSessionCounts, {});
  await t.action(internal.userStats.reconcileUserCounts, {});
  await t.action(internal.userStats.reconcileSessionCounts, {});
  expect(await t.query(internal.userStats.getUserCounts, {})).toEqual(users);
  expect(await t.query(internal.userStats.getSessionCounts, {})).toEqual(sessions);
}

async function deleteRequest(t: T, cookie: string, body: Record<string, unknown>) {
  return t.fetch('/api/v1/account/delete', {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

describe('account deletion: the whole cascade', () => {
  test('one confirmed request removes the backend users, mirrors and every row', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t);
    const cookie = await memberCookie(t, s.userId);
    const otherCookie = await memberCookie(t, s.otherId);
    // Counters start from a recount, so "still exact afterwards" means the
    // deletion moved them by exactly what it removed.
    await t.action(internal.userStats.reconcileUserCounts, {});
    await t.action(internal.userStats.reconcileSessionCounts, {});
    const panel = panelAnswers(204);
    const s3 = s3Recorder();

    const res = await deleteRequest(t, cookie, {
      confirm: ACCOUNT_DELETE_CONFIRM,
      acknowledgePaidMembership: true,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(res.headers.get('set-cookie')).toMatch(/fs_session=;.*Max-Age=0/i);

    // Locked at once: signed out everywhere, no FCP link served, no sign-in.
    await t.run(async (ctx) => {
      const u = (await ctx.db.get(s.userId))!;
      expect(u.status).toBe('deleted');
      expect(u.deletionRequestedAt).toBeDefined();
      expect((await ctx.db.get(s.activeSub))!.subToken).toBeUndefined();
      expect((await ctx.db.get(s.graceSub))!.subToken).toBeUndefined();
    });
    expect((await t.fetch('/api/v1/account', { headers: { cookie } })).status).toBe(401);

    await t.finishAllScheduledFunctions(vi.runAllTimers);

    // Backend users of BOTH open keys were deleted (the already-deleted one is not re-sent).
    expect(panel.filter((c) => c.startsWith('DELETE')).length).toBe(2);
    expect(panel.some((c) => c.includes('bu-dead'))).toBe(false);
    // Their S3 objects too (every format beside the path).
    expect(s3.some((k) => k.startsWith('obj-a'))).toBe(true);
    expect(s3.some((k) => k.startsWith('obj-g'))).toBe(true);

    expect(await residue(t, s.userId)).toEqual(GONE);
    await t.run(async (ctx) => {
      // Kept for refunds and accounting, unlinked, no gift plaintext left.
      const paid = (await ctx.db.get(s.paidOrder))!;
      expect(paid.userId).toBeUndefined();
      expect(paid.status).toBe('paid');
      const gift = (await ctx.db.get(s.giftOrder))!;
      expect(gift.giftReveal).toBeUndefined();
      expect(gift.giftRevealPending).toBeUndefined();
      // A bought code stays valid for whoever holds it; a redeemed one stays spent.
      expect((await ctx.db.get(s.boughtCode))!.status).toBe('active');
      expect((await ctx.db.get(s.redeemedCode))!.status).toBe('redeemed');
      // Other people's rows are untouched.
      expect(await ctx.db.get(s.otherId)).not.toBeNull();
      expect((await ctx.db.get(s.othersAudit))!.actorId).toBe(s.otherId);
      // The deletion is audited without naming the account.
      const audits = await ctx.db.query('auditLog').collect();
      const req = audits.find((a) => a.action === 'account.delete.request')!;
      const done = audits.find((a) => a.action === 'account.delete.completed')!;
      expect(req.payload).toEqual({ paidMember: true });
      for (const a of [req, done]) {
        expect(a.actorId).toBeUndefined();
        expect(a.targetId).toBeUndefined();
      }
      expect(JSON.stringify(audits)).not.toContain('hash-of-the-number');
    });
    // The bystander's session still works.
    expect((await t.fetch('/api/v1/account', { headers: { cookie: otherCookie } })).status).toBe(
      200,
    );
    await expectCountersExact(t);
  });

  test('a key issued after the confirmation is torn down before the rows go', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t);
    const panel = panelAnswers(204);
    s3Recorder();
    await t.mutation(internal.accountDeletion.request, {
      userId: s.userId,
      acknowledgePaidMembership: true,
    });
    // A regenerate already in flight lands its new key after the lock.
    const late = await t.run(async (ctx) =>
      ctx.db.insert('subscriptions', {
        userId: s.userId,
        backend: 'remnawave',
        backendUserId: 'bu-late',
        backendShortId: 'bu-late-s',
        backendServerId: (await ctx.db.get(s.activeSub))!.backendServerId,
        subscriptionUrl: `${PANEL}/sub/late`,
        subscriptionMirrors: [],
        state: 'active',
        updatedAt: Date.now(),
      }),
    );
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    expect(panel.some((c) => c.startsWith('DELETE') && c.includes('bu-late'))).toBe(true);
    expect(await t.run((ctx) => ctx.db.get(late))).toBeNull();
    expect(await residue(t, s.userId)).toEqual(GONE);
  });
});

describe('account deletion: an issuance in flight', () => {
  // A regenerate that was already waiting on the backend when the member
  // confirmed reaches insertSubscription late: refused, so its saga compensates
  // (deletes the backend user it just made) and no row outlives the account.
  const lateInsert = (t: T, userId: Id<'users'>) =>
    t.mutation(internal.subscriptions.insertSubscription, {
      userId,
      backend: 'remnawave',
      backendUserId: `bu-late-${Math.random()}`,
      backendShortId: 'late-s',
      subscriptionUrl: `${PANEL}/sub/late`,
      subscriptionMirrors: [],
    });

  test('a key cannot be stored once the deletion is requested', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t, { paid: false });
    panelAnswers(500);
    await t.mutation(internal.accountDeletion.request, {
      userId: s.userId,
      acknowledgePaidMembership: false,
    });
    await expect(lateInsert(t, s.userId)).rejects.toThrow();
    const open = await t.run((ctx) =>
      ctx.db
        .query('subscriptions')
        .withIndex('by_user_state', (q) => q.eq('userId', s.userId).eq('state', 'active'))
        .collect(),
    );
    expect(open.map((r) => r.backendUserId)).toEqual(['bu-active']);
  });

  test('nor after the account row is gone', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t, { paid: false });
    panelAnswers(204);
    s3Recorder();
    await t.mutation(internal.accountDeletion.request, {
      userId: s.userId,
      acknowledgePaidMembership: false,
    });
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await residue(t, s.userId)).toEqual(GONE);
    await expect(lateInsert(t, s.userId)).rejects.toThrow();
    expect(await residue(t, s.userId)).toEqual(GONE);
  });
});

describe('account deletion: retry-safe', () => {
  test('a failed backend delete leaves every row in place and is retried to the end', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t);
    const s3 = s3Recorder();
    panelAnswers(500);

    await t.mutation(internal.accountDeletion.request, {
      userId: s.userId,
      acknowledgePaidMembership: true,
    });
    // Run the scheduled first attempt only (not its retry).
    vi.advanceTimersByTime(1);
    await t.finishInProgressScheduledFunctions();

    // Nothing local went before its backend user: the keys are still open and
    // nothing was taken from the account but the sign-in (sessions, tokens).
    await t.run(async (ctx) => {
      const u = (await ctx.db.get(s.userId))!;
      expect(u.status).toBe('deleted');
      expect(u.deletionAttempts).toBe(1);
      expect(u.deletionRetryAfter).toBeGreaterThan(Date.now());
      expect((await ctx.db.get(s.activeSub))!.state).toBe('active');
      expect((await ctx.db.get(s.graceSub))!.state).toBe('disabled');
    });
    expect(s3).toEqual([]);
    const held = await residue(t, s.userId);
    expect(held).toMatchObject({ user: true, subscriptions: 3, tierHistory: 1, billingOrders: 2 });
    expect(held.sessions).toBe(0);
    expect(held.tokens).toBe(0);
    // Not due yet: the backstop leaves it alone.
    expect(await t.action(internal.accountDeletion.resumeDue, {})).toEqual({
      deleted: 0,
      pending: 0,
    });

    // The panel is back; after the backoff the deletion finishes.
    panelAnswers(204);
    vi.advanceTimersByTime(DELETE_RETRY_BASE_MS + 1_000);
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await residue(t, s.userId)).toEqual(GONE);
    expect(s3.some((k) => k.startsWith('obj-a'))).toBe(true);
  });

  test('a run that died holding its lease is resumed by the cron backstop', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t, { paid: false });
    panelAnswers(204);
    s3Recorder();
    await t.mutation(internal.accountDeletion.request, {
      userId: s.userId,
      acknowledgePaidMembership: false,
    });
    // A run took the lease and then vanished (a crash, a timeout): the
    // scheduled run that follows finds it held and leaves it.
    expect(await t.mutation(internal.accountDeletion.claim, { userId: s.userId })).toBe(true);
    vi.advanceTimersByTime(1);
    await t.finishInProgressScheduledFunctions();
    expect(await t.run((ctx) => ctx.db.get(s.userId))).not.toBeNull();
    // Once the lease runs out, the cron picks it up.
    vi.advanceTimersByTime(6 * 60_000);
    expect(await t.action(internal.accountDeletion.resumeDue, {})).toEqual({
      deleted: 1,
      pending: 0,
    });
    expect(await residue(t, s.userId)).toEqual(GONE);
  });

  test('backend users that never delete are abandoned and audited, and the account still goes', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t);
    const s3 = s3Recorder();
    panelAnswers(500);
    await t.mutation(internal.accountDeletion.request, {
      userId: s.userId,
      acknowledgePaidMembership: true,
    });
    await t.run((ctx) => ctx.db.patch(s.userId, { deletionAttempts: DELETE_MAX_ATTEMPTS - 1 }));
    await t.finishAllScheduledFunctions(vi.runAllTimers);

    expect(await residue(t, s.userId)).toEqual(GONE);
    // The mirrors went regardless: a key that may still route must not stay in a bucket.
    expect(s3.some((k) => k.startsWith('obj-a'))).toBe(true);
    await t.run(async (ctx) => {
      const abandoned = (await ctx.db.query('auditLog').collect()).filter(
        (a) => a.action === 'account.delete.backend_abandoned',
      );
      expect(
        abandoned.map((a) => (a.payload as { backendUserId: string }).backendUserId).sort(),
      ).toEqual(['bu-active', 'bu-grace']);
      for (const a of abandoned) expect(a.targetId).toBeUndefined();
    });
  });
});

describe('account deletion: the request', () => {
  test('a current paid membership needs an explicit acknowledgement', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t);
    const cookie = await memberCookie(t, s.userId);
    const res = await deleteRequest(t, cookie, { confirm: ACCOUNT_DELETE_CONFIRM });
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({
      error: {
        code: 'account.delete_paid_membership',
        details: { membershipExpiresAt: expect.any(String) },
      },
    });
    const u = await t.run((ctx) => ctx.db.get(s.userId));
    expect(u?.status).toBe('active');
    expect(u?.deletionRequestedAt).toBeUndefined();
  });

  test('without the confirm string nothing happens', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t, { paid: false });
    const cookie = await memberCookie(t, s.userId);
    for (const body of [
      {},
      { confirm: 'yes' },
      { confirm: ACCOUNT_DELETE_CONFIRM.toUpperCase() },
    ]) {
      expect((await deleteRequest(t, cookie, body)).status).toBe(400);
    }
    expect((await t.run((ctx) => ctx.db.get(s.userId)))?.status).toBe('active');
  });

  test('a session older than the re-sign-in window is sent to sign in again', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t, { paid: false });
    const cookie = await memberCookie(t, s.userId);
    vi.advanceTimersByTime(6 * 60_000);
    const res = await deleteRequest(t, cookie, { confirm: ACCOUNT_DELETE_CONFIRM });
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ error: { code: 'auth.reauthentication_required' } });
    expect((await t.run((ctx) => ctx.db.get(s.userId)))?.status).toBe('active');
  });

  test('a second request while one is pending changes nothing', async () => {
    const t = convexTest(schema, modules);
    const s = await seedAccount(t, { paid: false });
    panelAnswers(500);
    await t.mutation(internal.accountDeletion.request, {
      userId: s.userId,
      acknowledgePaidMembership: false,
    });
    const first = await t.run((ctx) => ctx.db.get(s.userId));
    expect(
      await t.mutation(internal.accountDeletion.request, {
        userId: s.userId,
        acknowledgePaidMembership: false,
      }),
    ).toEqual({ ok: true });
    const second = await t.run((ctx) => ctx.db.get(s.userId));
    expect(second?.deletionRequestedAt).toBe(first?.deletionRequestedAt);
    const requests = await t.run(async (ctx) =>
      (await ctx.db.query('auditLog').collect()).filter(
        (a) => a.action === 'account.delete.request',
      ),
    );
    expect(requests).toHaveLength(1);
  });
});
