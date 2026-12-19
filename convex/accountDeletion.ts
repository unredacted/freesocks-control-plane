/**
 * Member-requested account deletion (`POST /api/v1/account/delete`,
 * docs/privacy.md § "Deleting an account").
 *
 * Three stages, each safe to run again:
 *
 *  1. `request` (one mutation, at the member's confirmation): the account is
 *     locked at once. Status 'deleted' (sign-in, sessions and tokens all refuse
 *     it), every session and user token deleted, every key's FCP link
 *     (`subToken`) cleared so the fronted route stops serving it. The resumable
 *     state lives on the row (`deletionRequestedAt` / `deletionAttempts` /
 *     `deletionRetryAfter`), and `run` is scheduled now.
 *  2. `run`, backend first (P1-5: never drop local rows before the backend
 *     user): every key that is not yet deleted goes through
 *     `deleteSubscriptionEverywhere` (backend user, then S3 mirrors, then the
 *     row marked deleted), with the revocation drain like any teardown. A
 *     failed backend call leaves everything in place and defers the whole
 *     deletion with a backoff; after DELETE_MAX_ATTEMPTS the remaining keys are
 *     abandoned like an abandoned tombstone (mirrors deleted, row marked, an
 *     audit row naming the backend user for the operator) so the deletion
 *     always completes.
 *  3. `run`, local rows: `purgeStep` deletes or unlinks a bounded batch per
 *     transaction, in a fixed order, and deletes the `users` row last. An
 *     issuance already waiting on the backend at stage 1 cannot store its key
 *     afterwards (`subscriptions.insertSubscription` refuses an owner that is
 *     gone or being deleted, and the saga's compensation deletes the backend
 *     user it made). As a second guard, `purgeStep` refuses while any key is
 *     still open, which sends the run back to stage 2.
 *
 * A crashed or timed-out run holds a short lease (`deletionRetryAfter`); the
 * `account-deletions` cron resumes any deletion whose next attempt is due.
 * Nothing here logs or audits the account number, and the audit rows written
 * carry no user id (the old ones that named it are unlinked in stage 3).
 */
import { v } from 'convex/values';
import { internal } from './_generated/api';
import {
  internalAction,
  internalMutation,
  internalQuery,
  type ActionCtx,
  type MutationCtx,
} from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { deleteSubscriptionEverywhere } from './lib/issuance';
import { writeAuditLog } from './lib/audit';
import {
  applyCountsDelta,
  bumpSessionCounts,
  sessionBucket,
  type SessionBump,
} from './lib/statusCounters';
import { bumpCountryKeysForRow } from './lib/countryKeyCounts';
import { bumpNodeKeysForRow } from './lib/nodeKeyCounts';
import { dropBodies } from './lib/subscriptionBodies';
import { deleteCopiesOf } from './mirrorCopies';
import { forgetAccount } from './edgeTrust';
import { relayReportMarkKey } from './lib/relayReportMark';
import { runWithCronOutcome } from './cronHeartbeat';

/** How long one run may hold the deletion before another may take it over. */
export const DELETE_LEASE_MS = 5 * 60_000;
/** Backoff after a failed backend delete: base, doubling, capped. */
export const DELETE_RETRY_BASE_MS = 5 * 60_000;
export const DELETE_RETRY_CAP_MS = 12 * 3_600_000;
/** Failed attempts before the remaining backend users are abandoned (~2.5 days). */
export const DELETE_MAX_ATTEMPTS = 12;
/** Keys torn down per round, and rounds per run. */
const KEY_PAGE = 10;
const KEY_ROUNDS = 20;
/** Rows deleted or unlinked per `purgeStep` transaction, and steps per run. */
const PURGE_BUDGET = 200;
const PURGE_STEPS = 200;

const AUDIT_ACTOR_TYPES = ['system', 'admin', 'member', 'anonymous', 'webhook'] as const;

export function deletionBackoffMs(attempts: number): number {
  return Math.min(DELETE_RETRY_BASE_MS * 2 ** Math.max(0, attempts - 1), DELETE_RETRY_CAP_MS);
}

/** A current paid membership: a non-free tier whose expiry is still ahead. */
async function paidMembershipOf(
  ctx: MutationCtx,
  user: Doc<'users'>,
  now: number,
): Promise<number | null> {
  if (!user.membershipExpiresAt || user.membershipExpiresAt <= now) return null;
  const tier = await ctx.db.get(user.tierId);
  return tier && !tier.isDefaultFree ? user.membershipExpiresAt : null;
}

// --- stage 1 -----------------------------------------------------------------------------------

export const request = internalMutation({
  args: {
    userId: v.id('users'),
    acknowledgePaidMembership: v.boolean(),
    requestId: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { userId, acknowledgePaidMembership, requestId },
  ): Promise<
    | { ok: true }
    | { ok: false; code: 'account.delete_paid_membership'; membershipExpiresAt: string }
    | { ok: false; code: 'auth.unauthenticated' }
  > => {
    const user = await ctx.db.get(userId);
    // resolveMember already refused a deleted account; a second click that
    // raced the first lands here and changes nothing.
    if (!user || user.deletionRequestedAt !== undefined || user.status === 'deleted') {
      return user?.deletionRequestedAt !== undefined
        ? { ok: true }
        : { ok: false, code: 'auth.unauthenticated' };
    }
    const now = Date.now();
    const paidUntil = await paidMembershipOf(ctx, user, now);
    if (paidUntil !== null && !acknowledgePaidMembership) {
      return {
        ok: false,
        code: 'account.delete_paid_membership',
        membershipExpiresAt: new Date(paidUntil).toISOString(),
      };
    }
    await ctx.db.patch(userId, {
      status: 'deleted',
      deletionRequestedAt: now,
      deletionAttempts: 0,
      deletionRetryAfter: now,
      updatedAt: now,
    });
    await applyCountsDelta(ctx, {
      statusFrom: user.status,
      statusTo: 'deleted',
      creationTime: user._creationTime,
    });
    // Signed out everywhere now, not when the row goes: no session or token
    // outlives the confirmation. A remainder past one page is taken by stage 3.
    await deleteSessions(ctx, userId, PURGE_BUDGET);
    await deleteUserTokens(ctx, userId, PURGE_BUDGET);
    // Stop the fronted subscription route serving the keys before their backend
    // users go (stage 2 deletes those within seconds, or retries).
    for (const state of ['active', 'disabled'] as const) {
      const rows = await ctx.db
        .query('subscriptions')
        .withIndex('by_user_state', (q) => q.eq('userId', userId).eq('state', state))
        .take(PURGE_BUDGET);
      for (const s of rows)
        if (s.subToken !== undefined)
          await ctx.db.patch(s._id, { subToken: undefined, updatedAt: now });
    }
    await writeAuditLog(ctx, {
      actorType: 'member',
      action: 'account.delete.request',
      targetType: 'user',
      payload: { paidMember: paidUntil !== null },
      requestId,
    });
    await ctx.scheduler.runAfter(0, internal.accountDeletion.run, { userId });
    return { ok: true };
  },
});

// --- stage 2 -----------------------------------------------------------------------------------

/** Take the deletion for one run when it is due. False: not pending, gone, or another run holds it. */
export const claim = internalMutation({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }): Promise<boolean> => {
    const user = await ctx.db.get(userId);
    if (!user || user.deletionRequestedAt === undefined) return false;
    const now = Date.now();
    if ((user.deletionRetryAfter ?? 0) > now) return false;
    await ctx.db.patch(userId, { deletionRetryAfter: now + DELETE_LEASE_MS });
    return true;
  },
});

/** Put the next attempt at `at` (a failure counts one attempt; a drain counts none). */
export const defer = internalMutation({
  args: { userId: v.id('users'), at: v.number(), failed: v.boolean() },
  handler: async (ctx, { userId, at, failed }): Promise<{ attempts: number } | null> => {
    const user = await ctx.db.get(userId);
    if (!user || user.deletionRequestedAt === undefined) return null;
    const attempts = (user.deletionAttempts ?? 0) + (failed ? 1 : 0);
    await ctx.db.patch(userId, { deletionAttempts: attempts, deletionRetryAfter: at });
    return { attempts };
  },
});

/** Keys of the account that are not deleted yet (active, or disabled in a grace). */
export const openKeys = internalQuery({
  args: { userId: v.id('users'), limit: v.number() },
  handler: async (ctx, { userId, limit }) => {
    const out: Doc<'subscriptions'>[] = [];
    for (const state of ['active', 'disabled'] as const) {
      if (out.length >= limit) break;
      out.push(
        ...(await ctx.db
          .query('subscriptions')
          .withIndex('by_user_state', (q) => q.eq('userId', userId).eq('state', state))
          .take(limit - out.length)),
      );
    }
    return out.map((s) => ({
      subscriptionId: s._id,
      backend: s.backend,
      backendUserId: s.backendUserId,
      mirrors: s.subscriptionMirrors
        .filter((m): m is typeof m & { objectPath: string } => typeof m.objectPath === 'string')
        .map((m) => ({ provider: m.provider, objectPath: m.objectPath })),
    }));
  },
});

/** The attempt count, to decide between another retry and abandoning. */
export const attemptsOf = internalQuery({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }) => (await ctx.db.get(userId))?.deletionAttempts ?? 0,
});

type RunOutcome = 'deleted' | 'deferred' | 'draining' | 'not_due';

/** Resume one deletion. Scheduled by `request` and by every deferral; the cron is the backstop. */
export const run = internalAction({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }): Promise<RunOutcome> => runDeletion(ctx, userId),
});

async function deferTo(
  ctx: ActionCtx,
  userId: Id<'users'>,
  at: number,
  failed: boolean,
): Promise<{ attempts: number } | null> {
  const res = await ctx.runMutation(internal.accountDeletion.defer, { userId, at, failed });
  await ctx.scheduler.runAt(at, internal.accountDeletion.run, { userId });
  return res;
}

export async function runDeletion(ctx: ActionCtx, userId: Id<'users'>): Promise<RunOutcome> {
  if (!(await ctx.runMutation(internal.accountDeletion.claim, { userId }))) return 'not_due';
  try {
    for (let round = 0; round < KEY_ROUNDS; round++) {
      const keys = await ctx.runQuery(internal.accountDeletion.openKeys, {
        userId,
        limit: KEY_PAGE,
      });
      if (keys.length === 0) break;
      const failed: typeof keys = [];
      let drainUntil = 0;
      for (const k of keys) {
        try {
          const out = await deleteSubscriptionEverywhere(
            ctx,
            { backend: k.backend, backendUserId: k.backendUserId },
            { drain: true },
          );
          if (out.kind === 'draining') drainUntil = Math.max(drainUntil, out.until);
        } catch {
          failed.push(k);
        }
      }
      if (failed.length > 0) {
        const attempts = (await ctx.runQuery(internal.accountDeletion.attemptsOf, { userId })) + 1;
        if (attempts < DELETE_MAX_ATTEMPTS) {
          await deferTo(ctx, userId, Date.now() + deletionBackoffMs(attempts), true);
          return 'deferred';
        }
        // Give up on these backend users, like an abandoned tombstone: the
        // account still goes, its mirrors too, and the operator gets the
        // backend user to remove by hand.
        for (const k of failed) {
          if (k.mirrors.length > 0)
            await ctx.runAction(internal.storage.deleteMirrors, {
              items: k.mirrors,
              subscriptionId: k.subscriptionId,
            });
          await ctx.runMutation(internal.subscriptions.markSubscriptionDeleted, {
            subscriptionId: k.subscriptionId,
          });
          await ctx.runMutation(internal.audit.record, {
            actorType: 'system',
            action: 'account.delete.backend_abandoned',
            targetType: 'subscription',
            payload: { backend: k.backend, backendUserId: k.backendUserId, attempts },
          });
        }
      }
      if (drainUntil > 0) {
        await deferTo(ctx, userId, drainUntil, false);
        return 'draining';
      }
    }
    const relayMarkKey = await relayReportMarkKey(userId);
    for (let step = 0; step < PURGE_STEPS; step++) {
      const res = await ctx.runMutation(internal.accountDeletion.purgeStep, {
        userId,
        relayMarkKey,
      });
      if (res === 'done') {
        // The public "free accounts reached" figure counts active free users;
        // a status move cannot adjust it (it does not know the tier).
        await ctx.scheduler.runAfter(0, internal.userStats.refreshFreeActive, {});
        return 'deleted';
      }
      if (res === 'not_pending') return 'not_due';
      if (res === 'open_keys') {
        // A key was issued after the confirmation: tear it down first.
        await deferTo(ctx, userId, Date.now(), false);
        return 'deferred';
      }
    }
    await deferTo(ctx, userId, Date.now(), false);
    return 'deferred';
  } catch (err) {
    // An unexpected failure (a mirror delete that threw, a transaction that
    // failed): retried like a failed backend delete, never left half-way
    // without a next attempt.
    console.warn(
      `[accountDeletion] attempt failed: ${err instanceof Error ? err.name : 'unknown'}`,
    );
    const attempts = (await ctx.runQuery(internal.accountDeletion.attemptsOf, { userId })) + 1;
    await deferTo(ctx, userId, Date.now() + deletionBackoffMs(attempts), true);
    return 'deferred';
  }
}

// --- stage 3 -----------------------------------------------------------------------------------

async function deleteSessions(
  ctx: MutationCtx,
  userId: Id<'users'>,
  budget: number,
): Promise<number> {
  const rows = await ctx.db
    .query('sessions')
    .withIndex('by_user', (q) => q.eq('userId', userId))
    .take(budget);
  const bumps: SessionBump[] = [];
  for (const r of rows) {
    await ctx.db.delete(r._id);
    bumps.push({ bucket: sessionBucket(r), creationTime: r._creationTime });
  }
  if (bumps.length > 0) await bumpSessionCounts(ctx, bumps, -1);
  return rows.length;
}

async function deleteUserTokens(
  ctx: MutationCtx,
  userId: Id<'users'>,
  budget: number,
): Promise<number> {
  const rows = await ctx.db
    .query('apiTokens')
    .withIndex('by_subject_user', (q) => q.eq('subjectUserId', userId))
    .take(budget);
  for (const r of rows) await ctx.db.delete(r._id);
  return rows.length;
}

type Step = (ctx: MutationCtx, userId: Id<'users'>, budget: number) => Promise<number>;

/**
 * The local rows, in order. Each step handles at most `budget` rows and
 * returns how many it handled; a step that handled fewer than its budget has
 * nothing left. Deletes and unlinks both move a row out of the index range
 * the step reads, so no cursor is needed.
 */
const STEPS: Step[] = [
  // Keys (all deleted by now): their copies ledger, cached bodies, counters, row.
  // Open withdrawal records (mirrorUploads) stay: they hold only an object
  // path and are how a failed S3 delete is retried.
  async (ctx, userId, budget) => {
    const rows = await ctx.db
      .query('subscriptions')
      .withIndex('by_user', (q) => q.eq('userId', userId))
      .take(Math.max(1, Math.floor(budget / 10)));
    for (const s of rows) {
      await deleteCopiesOf(ctx, s._id);
      await dropBodies(ctx, s._id);
      await bumpCountryKeysForRow(ctx, s, null);
      await bumpNodeKeysForRow(ctx, s, null);
      await ctx.db.delete(s._id);
    }
    return rows.length * 10;
  },
  async (ctx, userId, budget) => {
    const rows = await ctx.db
      .query('tierHistory')
      .withIndex('by_user', (q) => q.eq('userId', userId))
      .take(budget);
    for (const r of rows) await ctx.db.delete(r._id);
    return rows.length;
  },
  // Referrals name the account on both sides; the other side's row goes too.
  async (ctx, userId, budget) => {
    let n = 0;
    for (const index of ['by_referee', 'by_referrer'] as const) {
      const rows = await ctx.db
        .query('referrals')
        .withIndex(index, (q) =>
          q.eq(index === 'by_referee' ? 'refereeUserId' : 'referrerUserId', userId),
        )
        .take(budget - n);
      for (const r of rows) await ctx.db.delete(r._id);
      n += rows.length;
      if (n >= budget) break;
    }
    return n;
  },
  async (ctx, userId, budget) => {
    const rows = await ctx.db
      .query('memberPasskeyCredentials')
      .withIndex('by_user', (q) => q.eq('userId', userId))
      .take(budget);
    for (const r of rows) await ctx.db.delete(r._id);
    return rows.length;
  },
  async (ctx, userId, budget) => {
    const rows = await ctx.db
      .query('memberWebauthnRegistrationChallenges')
      .withIndex('by_user_expires', (q) => q.eq('userId', userId))
      .take(budget);
    for (const r of rows) await ctx.db.delete(r._id);
    return rows.length;
  },
  deleteSessions,
  deleteUserTokens,
  // Billing orders are KEPT for refunds and accounting, unlinked: no account,
  // and no gift codes waiting to be shown (the codes themselves stay valid:
  // they may already have been given away). A userless membership order is
  // refused at grant time (billing.ts), so a late payment grants nothing.
  async (ctx, userId, budget) => {
    const rows = await ctx.db
      .query('billingOrders')
      .withIndex('by_user', (q) => q.eq('userId', userId))
      .take(budget);
    for (const r of rows)
      await ctx.db.patch(r._id, {
        userId: undefined,
        giftReveal: undefined,
        giftRevealPending: undefined,
        updatedAt: Date.now(),
      });
    return rows.length;
  },
  // Redemption codes are KEPT (a redeemed code must stay spent; a bought one
  // stays valid for whoever holds it), unlinked from the account.
  async (ctx, userId, budget) => {
    let n = 0;
    const bought = await ctx.db
      .query('redemptionCodes')
      .withIndex('by_purchaser', (q) => q.eq('purchasedByUserId', userId))
      .take(budget);
    for (const r of bought)
      await ctx.db.patch(r._id, { purchasedByUserId: undefined, updatedAt: Date.now() });
    n += bought.length;
    if (n >= budget) return n;
    const redeemed = await ctx.db
      .query('redemptionCodes')
      .withIndex('by_redeemer', (q) => q.eq('redeemedByUserId', userId))
      .take(budget - n);
    for (const r of redeemed)
      await ctx.db.patch(r._id, { redeemedByUserId: undefined, updatedAt: Date.now() });
    return n + redeemed.length;
  },
  // Audit rows are KEPT (the operator's record, allowlisted payloads with no
  // account number), unlinked: none names the account any more.
  async (ctx, userId, budget) => {
    let n = 0;
    const targeted = await ctx.db
      .query('auditLog')
      .withIndex('by_target', (q) => q.eq('targetType', 'user').eq('targetId', userId))
      .take(budget);
    for (const r of targeted) await ctx.db.patch(r._id, { targetId: undefined });
    n += targeted.length;
    for (const actorType of AUDIT_ACTOR_TYPES) {
      if (n >= budget) break;
      const rows = await ctx.db
        .query('auditLog')
        .withIndex('by_actor', (q) => q.eq('actorType', actorType).eq('actorId', userId))
        .take(budget - n);
      for (const r of rows) await ctx.db.patch(r._id, { actorId: undefined });
      n += rows.length;
    }
    return n;
  },
];

/** One bounded transaction of stage 3; the `users` row goes in the last one. */
export const purgeStep = internalMutation({
  args: { userId: v.id('users'), relayMarkKey: v.union(v.string(), v.null()) },
  handler: async (
    ctx,
    { userId, relayMarkKey },
  ): Promise<'done' | 'more' | 'open_keys' | 'not_pending'> => {
    const user = await ctx.db.get(userId);
    if (!user) return 'done';
    if (user.deletionRequestedAt === undefined) return 'not_pending';
    for (const state of ['active', 'disabled'] as const) {
      const open = await ctx.db
        .query('subscriptions')
        .withIndex('by_user_state', (q) => q.eq('userId', userId).eq('state', state))
        .first();
      if (open) return 'open_keys';
    }
    let budget = PURGE_BUDGET;
    for (const step of STEPS) {
      const handled = await step(ctx, userId, budget);
      budget -= handled;
      if (budget <= 0) return 'more';
    }
    if (relayMarkKey) {
      const mark = await ctx.db
        .query('relayReportMarks')
        .withIndex('by_key', (q) => q.eq('key', relayMarkKey))
        .unique();
      if (mark) await ctx.db.delete(mark._id);
    }
    // Address suspicion's rows about the account (its first exposures are
    // deleted a page at a time by their own scheduled job).
    await forgetAccount(ctx, userId);
    await applyCountsDelta(ctx, {
      statusFrom: user.status,
      driftDelta: user.backendPushFailedAt != null ? -1 : 0,
      creationTime: user._creationTime,
    });
    await ctx.db.delete(userId);
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'account.delete.completed',
      targetType: 'user',
    });
    return 'done';
  },
});

// --- the backstop ------------------------------------------------------------------------------

/** Pending deletions whose next attempt (or a crashed run's lease) is due. */
export const findDue = internalQuery({
  args: { now: v.number(), limit: v.number() },
  handler: async (ctx, { now, limit }) => {
    const rows = await ctx.db
      .query('users')
      .withIndex('by_deletion_retry', (q) =>
        q.gt('deletionRetryAfter', 0).lte('deletionRetryAfter', now),
      )
      .take(limit);
    return rows.filter((u) => u.deletionRequestedAt !== undefined).map((u) => u._id);
  },
});

/** Cron `account-deletions`: resume every deletion that is due. */
export const resumeDue = internalAction({
  args: { limit: v.optional(v.number()) },
  handler: async (ctx, { limit }): Promise<{ deleted: number; pending: number }> =>
    runWithCronOutcome(ctx, 'account-deletions', async () => {
      const due = await ctx.runQuery(internal.accountDeletion.findDue, {
        now: Date.now(),
        limit: limit ?? 20,
      });
      let deleted = 0;
      for (const userId of due) if ((await runDeletion(ctx, userId)) === 'deleted') deleted++;
      return { deleted, pending: due.length - deleted };
    }),
});
