/**
 * The key's record of which apps fetched its link lately (lib/subscriptionApps.ts),
 * written from the subscription route. It holds a coarse app id and a time
 * only (docs/privacy.md), and is written at most twice a day per app however
 * often the app polls. The account page reads it to tell a member whose app
 * never refreshes by itself to update it by hand.
 */
import { v } from 'convex/values';
import { internalMutation, type ActionCtx, type DatabaseReader } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { internal } from './_generated/api';
import { readStateJson, writeStateJson } from './lib/appStateJson';
import {
  appSeenDue,
  isSubscriptionAppId,
  noteAppSeen,
  subscriptionAppOf,
} from './lib/subscriptionApps';

/**
 * Set by the rollback step (`clearForRollback`) before it clears anything: no
 * record is written while it is set. `resumeRecords` removes it.
 */
const RECORDS_OFF_KEY = 'appsSeen:recordsOff';
const recordsOff = async (db: DatabaseReader) =>
  (await readStateJson<boolean>(db, RECORDS_OFF_KEY)) === true;

/** Note that `app` fetched this key, when due, on a live key only. */
export const record = internalMutation({
  args: { subscriptionId: v.id('subscriptions'), app: v.string() },
  handler: async (ctx, a) => {
    if (!isSubscriptionAppId(a.app)) return null;
    const sub = await ctx.db.get(a.subscriptionId);
    if (!sub || sub.state !== 'active') return null;
    const now = Date.now();
    if (!appSeenDue(sub.appsSeen, a.app, now)) return null;
    if (await recordsOff(ctx.db)) return null;
    await ctx.db.patch(sub._id, { appsSeen: noteAppSeen(sub.appsSeen, a.app, now) });
    return null;
  },
});

/**
 * How long after the poll the record runs. The route writes the same
 * `subscriptions` row itself (the stored country guess, the delivery stamp),
 * and a record scheduled to run at once raced those writes: Convex conflicts
 * per document, so each retried the other and the route's write could run out
 * of retries. A minute later the request has answered; the record is due at
 * most twice a day, so a minute changes nothing it shows.
 */
export const APP_SEEN_RECORD_DELAY_MS = 60_000;

/**
 * The route's part: from the User-Agent it already holds, schedule the record
 * when the row it read says one is due (most polls schedule nothing), to run
 * after the request's own writes (`APP_SEEN_RECORD_DELAY_MS`). Never awaited
 * by the answer, and never failing it. The record judges "due" again when it
 * runs, so polls in between that schedule it too write once.
 */
export async function noteSubscriptionApp(
  ctx: Pick<ActionCtx, 'scheduler'>,
  sub: Pick<Doc<'subscriptions'>, 'appsSeen' | 'state'> & { _id: Id<'subscriptions'> },
  ua: string,
  now: number,
): Promise<void> {
  // A key that is not live is never written: asking would only repeat.
  if (sub.state !== 'active') return;
  const app = subscriptionAppOf(ua);
  if (!app || !appSeenDue(sub.appsSeen, app.id, now)) return;
  try {
    await ctx.scheduler.runAfter(APP_SEEN_RECORD_DELAY_MS, internal.appsSeen.record, {
      subscriptionId: sub._id,
      app: app.id,
    });
  } catch {
    /* best effort: the account page's line only */
  }
}

/**
 * The step before rolling back to a build without this record (docs/edges.md
 * "Deploy notes"): turns writes off first, in the same transaction as the
 * first page, then drops `subscriptions.appsSeen` page by page, scheduling
 * itself until done, so the older schema accepts every row.
 */
export const clearForRollback = internalMutation({
  args: { cursor: v.optional(v.union(v.string(), v.null())) },
  handler: async (ctx, { cursor }) => {
    if (!cursor) await writeStateJson(ctx.db, RECORDS_OFF_KEY, true);
    const page = await ctx.db
      .query('subscriptions')
      .paginate({ cursor: cursor ?? null, numItems: 200 });
    let cleared = 0;
    for (const s of page.page)
      if (s.appsSeen !== undefined) {
        await ctx.db.patch(s._id, { appsSeen: undefined });
        cleared++;
      }
    if (!page.isDone)
      await ctx.scheduler.runAfter(0, internal.appsSeen.clearForRollback, {
        cursor: page.continueCursor,
      });
    return { cleared, done: page.isDone };
  },
});

/** Calls the rollback off; every deploy runs it (`seed:seedCutover`). */
export const resumeRecords = internalMutation({
  args: {},
  handler: async (ctx) => {
    const row = await ctx.db
      .query('appState')
      .withIndex('by_key', (q) => q.eq('key', RECORDS_OFF_KEY))
      .unique();
    if (row) await ctx.db.delete(row._id);
    return { resumed: !!row };
  },
});
