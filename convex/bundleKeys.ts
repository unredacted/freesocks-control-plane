/**
 * "Refresh Automatic keys" (Admin → Connection modes, docs/auto-mode-design.md):
 * a bundle key gets one group per member mode available when it is issued. A
 * mode that becomes available later is not added on its own (that would move
 * every key at once); the operator asks for it here. Each key of the bundle
 * then gains a group of every member mode it lacks and that its own backend
 * server now offers, in place (PATCH of the backend user's groups; the same
 * row, link and devices), a page at a time, spaced out. Nothing is ever taken
 * away: a mode the key already has keeps its group, and the main group stays.
 */
import { v, ConvexError } from 'convex/values';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { writeAuditLog } from './lib/audit';
import { resolveModeCatalog } from './lib/connectionModes';
import { bundleModesOf } from './lib/bundleDelivery';
import { resolveBundleTarget } from './lib/bundleIssue';
import { placementSetOf } from './lib/placementSet';
import { poolFromConfig } from './lib/remnawavePlacement';
import { capabilitiesOf } from './lib/backends/capabilities';
import { currentOrActiveSub } from './subscriptions';
import { defaultModeIdOf } from './connectionModes';

const PAGE = 100;
/** Between two keys' PATCHes, so a big bundle refreshes at a steady pace. */
const SPACING_MS = 1_000;

/** Start the sweep for one bundle mode (an admin asked). */
export const start = internalMutation({
  args: { slug: v.string(), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { slug, actorAdminId }): Promise<{ ok: true }> => {
    const mode = (await resolveModeCatalog(ctx.db)).modes.find((m) => m.id === slug);
    if (!mode || mode.bundleModeSlugs.length === 0)
      throw new ConvexError({ code: 'validation', message: 'Not a mode that combines others.' });
    await ctx.scheduler.runAfter(0, internal.bundleKeys.sweep, { slug, cursor: null });
    // Members with no stored mode are on the default: when it is this bundle,
    // their keys are its keys too.
    if (
      (await defaultModeIdOf(ctx.db)) === slug ||
      (await defaultModeIdOf(ctx.db, 'remnawave')) === slug
    )
      await ctx.scheduler.runAfter(0, internal.bundleKeys.sweep, {
        slug,
        cursor: null,
        implicit: true,
      });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.connection_mode.bundle_refresh',
      targetType: 'connection_mode',
      targetId: slug,
      payload: { slug },
    });
    return { ok: true };
  },
});

/**
 * One page of the members on a mode (active accounts only): those who chose
 * it, or with `implicit` those with no stored mode (on the default;
 * `missingGroups` resolves it per key).
 */
export const usersPage = internalQuery({
  args: {
    slug: v.string(),
    cursor: v.union(v.string(), v.null()),
    implicit: v.optional(v.boolean()),
  },
  handler: async (
    ctx,
    { slug, cursor, implicit },
  ): Promise<{ userIds: Id<'users'>[]; cursor: string; isDone: boolean }> => {
    const page = await ctx.db
      .query('users')
      .withIndex('by_connection_mode', (q) => q.eq('connectionModeId', implicit ? undefined : slug))
      .paginate({ numItems: PAGE, cursor });
    return {
      userIds: page.page.filter((u) => u.status === 'active').map((u) => u._id),
      cursor: page.continueCursor,
      isDone: page.isDone,
    };
  },
});

export const sweep = internalAction({
  args: {
    slug: v.string(),
    cursor: v.union(v.string(), v.null()),
    implicit: v.optional(v.boolean()),
  },
  handler: async (ctx, { slug, cursor, implicit }): Promise<null> => {
    const page = await ctx.runQuery(internal.bundleKeys.usersPage, { slug, cursor, implicit });
    let i = 0;
    for (const userId of page.userIds)
      await ctx.scheduler.runAfter(i++ * SPACING_MS, internal.bundleKeys.refreshOne, { userId });
    if (!page.isDone)
      await ctx.scheduler.runAfter(i * SPACING_MS, internal.bundleKeys.sweep, {
        slug,
        cursor: page.cursor,
        ...(implicit ? { implicit } : {}),
      });
    return null;
  },
});

/**
 * The groups a member's bundle key lacks: one per member mode it has no group
 * of, on the key's own backend server, in the member's country order and
 * without the modes left out there. Null when the key is not one to refresh
 * (another mode, no backend server, nothing missing).
 */
export const missingGroups = internalQuery({
  args: {
    userId: v.id('users'),
    preferred: v.union(v.array(v.string()), v.null()),
    leaveOut: v.array(v.string()),
  },
  handler: async (
    ctx,
    { userId, preferred, leaveOut },
  ): Promise<{
    subscriptionId: Id<'subscriptions'>;
    backend: Doc<'subscriptions'>['backend'];
    backendUserId: string;
    primary: string;
    extras: string[];
    add: string[];
  } | null> => {
    const user = await ctx.db.get(userId);
    if (!user) return null;
    const tier = await ctx.db.get(user.tierId);
    const sub = await currentOrActiveSub(ctx.db, user);
    if (!tier || !sub || sub.state !== 'active' || !sub.backendServerId || !sub.backendPlacement)
      return null;
    if (sub.backend !== tier.backend || !capabilitiesOf(sub.backend).placement) return null;
    // The member's mode: their choice, else the default on their backend.
    const modeId = user.connectionModeId ?? (await defaultModeIdOf(ctx.db, sub.backend));
    const mode = (await resolveModeCatalog(ctx.db)).modes.find((m) => m.id === modeId);
    if (!mode || mode.bundleModeSlugs.length === 0) return null;
    // The modes the key has: its groups' modes (its main one alone when one).
    const rows = await ctx.db
      .query('modePlacements')
      .withIndex('by_backend', (q) => q.eq('backend', sub.backend))
      .collect();
    const mainMode = rows.find((r) =>
      poolFromConfig(r.config).includes(sub.backendPlacement!),
    )?.modeSlug;
    const has = (await bundleModesOf(ctx.db, sub)) ?? (mainMode ? [mainMode] : []);
    const target = await resolveBundleTarget(ctx.db, sub.backend, mode.bundleModeSlugs, {
      onlyServerId: sub.backendServerId,
      tierId: user.tierId,
      preferred,
      leaveOut,
      rand: () => 0,
    });
    const groups = target.placement ? [target.placement, ...target.extraPlacements] : [];
    const held = placementSetOf(sub);
    const add = target.modes.flatMap((m, i) =>
      !has.includes(m) &&
      groups[i] &&
      groups[i] !== held.primary &&
      !held.extras.includes(groups[i]!)
        ? [groups[i]!]
        : [],
    );
    return add.length > 0
      ? {
          subscriptionId: sub._id,
          backend: sub.backend,
          backendUserId: sub.backendUserId,
          primary: held.primary!,
          extras: held.extras,
          add,
        }
      : null;
  },
});

/** Add the groups one member's bundle key lacks, in place. */
export const refreshOne = internalAction({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }): Promise<'refreshed' | 'unchanged' | 'locked' | 'failed'> => {
    const lock = await ctx.runMutation(internal.account.acquireIssuanceLock, { userId });
    // A member action in flight decides for itself (it reads the current modes).
    if (!lock.acquired) return 'locked';
    try {
      const country = await ctx.runQuery(internal.countryExits.modeOrderForIssue, {
        userId,
        now: Date.now(),
      });
      const missing = await ctx.runQuery(internal.bundleKeys.missingGroups, {
        userId,
        preferred: country.order,
        leaveOut: country.leaveOut,
      });
      if (!missing) return 'unchanged';
      const sub = { _id: missing.subscriptionId, ...missing };
      const was = { primary: missing.primary, extras: missing.extras };
      const extras = [...was.extras, ...missing.add];
      // Persisted before the backend PATCH, restored when it fails (as a mode
      // switch does: a concurrent tier push re-sends what is persisted).
      await ctx.runMutation(internal.subscriptions.setPlacementAndClearCache, {
        subscriptionId: sub._id,
        placement: was.primary,
        extraPlacements: extras,
      });
      try {
        await ctx.runAction(internal.backends.updateUser, {
          backend: sub.backend,
          backendUserId: sub.backendUserId,
          patch: { placementSet: { primary: was.primary, extras } },
        });
      } catch (e) {
        console.warn(
          `[bundleKeys.refreshOne] PATCH failed: ${e instanceof Error ? e.message.slice(0, 200) : 'unknown'}`,
        );
        await ctx.runMutation(internal.subscriptions.setPlacementAndClearCache, {
          subscriptionId: sub._id,
          placement: was.primary,
          extraPlacements: was.extras,
        });
        return 'failed';
      }
      // The same link hands out the new mode from its next fetch on.
      await ctx.runMutation(internal.subscriptions.placementApplied, { subscriptionId: sub._id });
      return 'refreshed';
    } finally {
      await ctx.runMutation(internal.account.releaseIssuanceLock, {
        userId,
        token: lock.token!,
      });
    }
  },
});
