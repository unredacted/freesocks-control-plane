/**
 * A member's own profile settings (the account page's "Advanced settings"):
 * storage, and the reads the serving routes make. What each setting changes in
 * a body is pure in lib/profileSettings.ts.
 *
 * Kept on the account (`users.profileSettings`), not on a key, so a new key
 * (regenerate, a switch) keeps them. The fronted subscription route reads them
 * with the rest of its context (convex/deliveryContext.ts); a mirror reads them
 * when its objects are rendered (convex/storage.ts), and a change rewrites the
 * mirrors of the member's active keys straight away.
 */
import { internalMutation, internalQuery } from './_generated/server';
import type { DatabaseReader } from './_generated/server';
import type { Id } from './_generated/dataModel';
import { internal } from './_generated/api';
import { v } from 'convex/values';
import { profileSettingsOf, type ProfileSettings } from './lib/profileSettings';

/** The settings of the account a key belongs to (the default for a missing row). */
export async function profileSettingsForUser(
  db: DatabaseReader,
  userId: Id<'users'>,
): Promise<ProfileSettings> {
  const user = await db.get(userId);
  return profileSettingsOf(user?.profileSettings);
}

/** The settings a key's bodies are served with (a mirror render). */
export const forSubscription = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }): Promise<ProfileSettings> => {
    const sub = await ctx.db.get(subscriptionId);
    return sub ? profileSettingsForUser(ctx.db, sub.userId) : profileSettingsOf(undefined);
  },
});

/**
 * Set the member's settings (every key given; the caller validated them). A
 * change rewrites the mirrors of the member's active keys: their objects are
 * rendered with the settings, and an unchanged backend body would otherwise
 * keep the old ones until the sweep comes round.
 */
export const setForUser = internalMutation({
  args: { userId: v.id('users'), ownResolver: v.boolean() },
  handler: async (ctx, { userId, ownResolver }): Promise<ProfileSettings> => {
    const user = await ctx.db.get(userId);
    if (!user) return profileSettingsOf(undefined);
    const before = profileSettingsOf(user.profileSettings);
    const next: ProfileSettings = { ownResolver };
    if (before.ownResolver === next.ownResolver) return before;
    // Only what differs from the default is stored.
    await ctx.db.patch(userId, {
      profileSettings: ownResolver ? { ownResolver: true } : undefined,
      updatedAt: Date.now(),
    });
    // A member holds one or two active keys (one in its grace after a switch).
    const subs = await ctx.db
      .query('subscriptions')
      .withIndex('by_user_state', (q) => q.eq('userId', userId).eq('state', 'active'))
      .take(8);
    for (const s of subs) {
      if (s.subscriptionMirrors.length === 0) continue;
      await ctx.scheduler.runAfter(0, internal.storage.refreshMirrorsForSubscription, {
        subscriptionId: s._id,
      });
    }
    return next;
  },
});
