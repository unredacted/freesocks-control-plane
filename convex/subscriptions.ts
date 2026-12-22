// Pass 2: every function here is internal — a subscription row carries the
// live proxy key (subscriptionUrl), so nothing in this module may be callable
// on the raw Convex channel. The old public `get` / `activeForUser` queries
// were dead code and were deleted outright.
import { hysteriaGroupsAfter, isHysteriaGroup } from './lib/hysteriaGroups';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import { resolveSniConfig } from './lib/sniConfig';
import type { DatabaseReader, MutationCtx } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { internal } from './_generated/api';
import { ConvexError, v } from 'convex/values';
import { moveOpenUploads, recordWithdrawal } from './mirrorUploads';
import {
  copiesOf,
  deleteCopiesOf,
  insertCopy,
  invalidateCopies,
  invalidateCopiesNotHolding,
  mirrorItemOf,
  moveCopies,
  type MirrorItem,
  type MirrorPage,
} from './mirrorCopies';
import { randomHex } from './lib/crypto';
import { handedProviders, liveOnly, union } from './lib/mirrorHanded';
import { extraModeDegradedOf, otherPinTargetsOf } from './lib/extraModeNodes';
import { placementSetOf } from './lib/placementSet';
import { backendIdValidator, type BackendId } from './lib/backendIds';
import { capabilitiesOf } from './lib/backends/capabilities';
import {
  entryNamingFrom,
  exitPlaceOf,
  instanceCountry,
  type EntryNaming,
} from './lib/memberEntryNames';
import type { MemberPlace } from '../src/shared/entryNames';
import { profileTitleValue, resolveSubscriptionTitle } from './lib/subscriptionTitle';
import { resolveUpdateIntervalHours } from './lib/edgeConfig';
import { resolveCensoredCountries } from './lib/censoredCountries';
import { isAnswer, storedCountry } from './lib/memberCountry';
import { carriedCountry, onPlacementChanged, resolveMemberCountryConfig } from './memberCountry';
import { memberFamilyOf, modesOfPlacement } from './lib/memberFamily';
import { bumpCountryKeysForRow } from './lib/countryKeyCounts';
import { bumpNodeKeysForRow } from './lib/nodeKeyCounts';
import { poolFromConfig } from './lib/remnawavePlacement';
import { memberLaneOfUser } from './edgeLanes';
import { noteExposures } from './edgeTrust';
import { needsStoredCountry, planDelivery, revCurrent } from './lib/deliveryStamp';
import { dropBodies, parseEntry, storeBodies, type BodyEntry } from './lib/subscriptionBodies';
import { mirrorFormatValidator } from './lib/mirrorFormats';
import { carryPeriodEnd, keyTrafficLimit, liveCarryBytes } from './lib/quotaCarry';
import { resolveTrafficLimitBytes } from './lib/backends/types';
import { resolveCurrentBonusGb } from './lib/donationBonus';
import { rowServesKey } from './lib/keyServing';

const mirror = v.object({
  provider: v.string(),
  publicUrl: v.string(),
  objectPath: v.optional(v.string()),
  status: v.optional(v.union(v.literal('ok'), v.literal('failed'))),
  formats: v.optional(v.array(mirrorFormatValidator)),
  validated: v.optional(
    v.object({
      policyVersion: v.number(),
      epoch: v.number(),
      edgeIds: v.array(v.string()),
      at: v.number(),
      stub: v.optional(v.boolean()),
    }),
  ),
});

/** Ambiguous or unrecorded source placements cannot prove a same-mode move. */
export const placementIsSolelyInMode = internalQuery({
  args: { placement: v.string(), modeId: v.string() },
  handler: async (ctx, { placement, modeId }) => {
    const modes = await modesOfPlacement(ctx.db, placement);
    return modes.length === 1 && modes[0] === modeId;
  },
});

/** Unique-index lookup by the backend's primary user id. */
/** Whether a key has a fronted token (then its raw panel URL is never handed out). */
export const hasSubToken = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }) => Boolean((await ctx.db.get(subscriptionId))?.subToken),
});

export const byBackendUserId = internalQuery({
  args: { backendUserId: v.string() },
  handler: (ctx, { backendUserId }) =>
    ctx.db
      .query('subscriptions')
      .withIndex('by_backend_user_id', (q) => q.eq('backendUserId', backendUserId))
      .unique(),
});

/**
 * Resolve a subscription by its opaque FCP-fronted token (the capability in
 * GET /api/v1/sub/<subToken>). Returns the full row or null (the cached bodies
 * are not on it: deliveryContext.forKey). Internal — the row carries the live proxy key.
 *
 * Only an `active` row resolves (lib/keyServing.ts `rowServesKey`). A
 * `deleted` row's backend user is gone (Review D-#12: the route would fetch →
 * backend 404 → a misleading "device limit reached" body that also confirms
 * the token exists). A tombstoned row (24h grace) still routes at the backend
 * for apps that loaded it, but its URL is retired at once.
 */
export const bySubToken = internalQuery({
  args: { subToken: v.string() },
  handler: async (ctx, { subToken }) => {
    const row = await ctx.db
      .query('subscriptions')
      .withIndex('by_sub_token', (q) => q.eq('subToken', subToken))
      .unique();
    return row && rowServesKey(row) ? row : null;
  },
});

/**
 * Core current-or-active resolution (replaces lib/current-subscription): prefer the
 * user's `currentSubscriptionId` (so a freshly regenerated key shows immediately),
 * but only if it's still active — never a tombstoned row during the 24h grace
 * window — else the newest active row. Plain fn so both resolveCurrentOrActive and
 * mirrorContextForUser share ONE copy of the rule.
 */
export async function currentOrActiveSub(
  db: DatabaseReader,
  user: Doc<'users'>,
): Promise<Doc<'subscriptions'> | null> {
  if (user.currentSubscriptionId) {
    const cur = await db.get(user.currentSubscriptionId);
    if (cur && cur.state === 'active') return cur;
  }
  // Newest active row via the (userId, state) index — within the equal prefix the
  // index orders by _creationTime, so desc->first is newest.
  return (
    (await db
      .query('subscriptions')
      .withIndex('by_user_state', (q) => q.eq('userId', user._id).eq('state', 'active'))
      .order('desc')
      .first()) ?? null
  );
}

/** The resolver shared by /account + /subscription. */
export const resolveCurrentOrActive = internalQuery({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }) => {
    const user = await ctx.db.get(userId);
    if (!user) return null;
    return currentOrActiveSub(ctx.db, user);
  },
});

// --- write mutations (issuance saga, P5c) ---

/**
 * The account's SEAT: the key its subscriptions' edge assignment and name
 * selection are computed from (`subscriptions.renderKey`). It lives on the
 * account (`users.renderSeat`), so a regenerate, a mode, server or backend
 * switch, or an issue long after every old row was swept keeps it: on a node
 * the account is always handed the same addresses, and re-issuing is no way to
 * draw new ones (docs/edges.md "Address enumeration"). An account without one
 * takes the key its members' apps hold now once (nobody moves when this
 * lands): its current or newest active key's, else its newest row's that was
 * not deleted (a failed issuance's compensation row is never one), else a new
 * one. Random, server-side only, never the subscription token.
 */
export async function seatOf(ctx: MutationCtx, userId: Id<'users'>): Promise<string> {
  const user = await ctx.db.get(userId);
  if (!user) return randomHex(32);
  if (user.renderSeat) return user.renderSeat;
  const active = await currentOrActiveSub(ctx.db, user);
  const held =
    active?.renderKey ??
    (
      await ctx.db
        .query('subscriptions')
        .withIndex('by_user', (q) => q.eq('userId', userId))
        .order('desc')
        .filter((q) =>
          q.and(q.neq(q.field('renderKey'), undefined), q.neq(q.field('state'), 'deleted')),
        )
        .first()
    )?.renderKey;
  const seat = held ?? randomHex(32);
  await ctx.db.patch(userId, { renderSeat: seat });
  return seat;
}

/**
 * The answer a new key may be born with (`insertSubscription` `region`): a
 * listed country or `ZZ`, on a key whose mode is freedom-family (judged as for
 * any key: its placement and the member's stored or default mode). Anything
 * else stores nothing, as a privacy-family key never holds a country.
 */
async function answerForNewKey(
  db: DatabaseReader,
  a: {
    userId: Id<'users'>;
    backend: Doc<'subscriptions'>['backend'];
    backendServerId?: Id<'backendServers'>;
    placement?: string;
    region?: string;
  },
): Promise<string | null> {
  if (a.region === undefined) return null;
  const region = a.region.trim().toUpperCase();
  const { codes } = await resolveCensoredCountries(db);
  if (!isAnswer(region, codes)) return null;
  const family = await memberFamilyOf(db, {
    backend: a.backend,
    backendPlacement: a.placement,
    backendServerId: a.backendServerId,
    pinnedNode: undefined,
    userId: a.userId,
  });
  return family === 'freedom' ? region : null;
}

/** Persist a freshly-issued subscription. Returns its id. */
export const insertSubscription = internalMutation({
  args: {
    userId: v.id('users'),
    backend: backendIdValidator,
    backendUserId: v.string(),
    backendShortId: v.string(),
    backendServerId: v.optional(v.id('backendServers')),
    subscriptionUrl: v.string(),
    subscriptionMirrors: v.array(mirror),
    rawContentHash: v.optional(v.string()),
    // The opaque backend placement handle this key was issued into (Remnawave:
    // the chosen mode group) — read back by lifecycle.activeSubAndTier so tier pushes
    // never re-home a live key.
    placement: v.optional(v.string()),
    // The other groups the key was issued into (its mode's fallback mode's),
    // stored with `placement` (lib/placementSet.ts).
    extraPlacements: v.optional(v.array(v.string())),
    // The node the PREVIOUS key was pinned to (regenerate) — avoided on the
    // next fetch's pin pick so the new key lands on a different node.
    excludeNode: v.optional(v.string()),
    // Carry the fronted-URL token FORWARD from this (about-to-be-tombstoned)
    // subscription, so the member's saved `<origin>/api/v1/sub/<token>` URL
    // survives a mode/backend-switch re-issue byte-identical. `regenerate`
    // deliberately omits it — rotating the URL is that action's whole point.
    carrySubTokenFromId: v.optional(v.id('subscriptions')),
    // `regenerate`: carry only the member's answer to "where are you connecting
    // from?" (not the URL, not a guessed country) from this row.
    carryCountryFromId: v.optional(v.id('subscriptions')),
    // `regenerate` with the member's answer given now (sign-up's first key): a
    // listed country or `ZZ`, already checked by the HTTP layer and checked
    // again here. Wins over a carried one. Stored only on a freedom-family key.
    region: v.optional(v.string()),
    // Bytes spent on earlier keys this period, and when that period ends
    // (lib/quotaCarry.ts; account.ts carriedTrafficLimit).
    periodCarryBytes: v.optional(v.number()),
    periodCarryUntil: v.optional(v.number()),
  },
  handler: async (ctx, a) => {
    // No key for an account that is gone or being deleted (convex/accountDeletion.ts).
    // An issuance already waiting on the backend when the member confirmed lands
    // here: the throw sends its saga to compensation, which deletes the backend
    // user it just made. This read and the deletion's final transaction are
    // serialized, so either the deletion sees this key (and tears it down first)
    // or this insert sees the account gone; never a row left behind.
    const owner = await ctx.db.get(a.userId);
    if (!owner || owner.status === 'deleted' || owner.deletionRequestedAt !== undefined) {
      throw new ConvexError({ code: 'auth.unauthenticated', message: 'Authentication required' });
    }
    // The fronted-URL token: carried from the old row when requested, else a
    // fresh 128-bit mint. INVARIANT: at most one row per token — bySubToken
    // resolves with .unique(), so a carry VACATES the old row and inserts the
    // new one inside this single serializable mutation (never two holders).
    let subToken: string | null = null;
    // S3 mirrors ride along with the token, for the same reason and by the same
    // rule: these paths promise the member's saved URLs keep working, and a
    // mirror URL is one of those. Without the carry the new row starts with no
    // mirrors, so the refresh cron (active rows only) never touches the object
    // again — the imported mirror serves the OLD key until the 24h tombstone
    // sweep deletes it, then 404s forever, while we reported "nothing to
    // re-import". Carrying is safe only WITH the vacate below: teardown deletes
    // the objects listed on the row it is tearing down, which would otherwise
    // destroy the very objects the new row now serves. The next refresh rewrites
    // them with the new key's config (the new row has no rawContentHash, so it
    // cannot short-circuit) well inside the old key's 24h grace.
    let carriedMirrors: typeof a.subscriptionMirrors | null = null;
    // The providers the key was ever handed travel with its URL too, even when
    // it lists none now (lib/mirrorHanded.ts): a switch must not reset the cap.
    let carriedHanded: string[] | null = null;
    // Where the member connects from follows them to a re-issued key of a
    // freedom-family mode, like the stable URL does: the choice and the guess on
    // a switch, the choice only on regenerate; nothing into a privacy mode
    // (convex/memberCountry.ts).
    let carried: Partial<Doc<'subscriptions'>> = {};
    if (a.carryCountryFromId && !a.carrySubTokenFromId)
      carried = await carriedCountry(
        ctx.db,
        await ctx.db.get(a.carryCountryFromId),
        a.placement,
        'choice',
      );
    if (a.region !== undefined) {
      // A choice clears any guess, so only the choice is written.
      const answer = await answerForNewKey(ctx.db, a);
      if (answer) carried = { sniRegion: answer };
    }
    if (a.carrySubTokenFromId) {
      const old = await ctx.db.get(a.carrySubTokenFromId);
      carried = await carriedCountry(ctx.db, old, a.placement, 'choice_and_guess');
      if (old?.subToken) {
        subToken = old.subToken;
      }
      if (old && old.subscriptionMirrors.length > 0) {
        carriedMirrors = old.subscriptionMirrors;
      }
      if (old) {
        const handed = handedProviders(old);
        if (handed.length > 0) carriedHanded = handed;
      }
      if (old) {
        await ctx.db.patch(old._id, {
          ...(old.subToken ? { subToken: undefined } : {}),
          ...(carriedMirrors ? { subscriptionMirrors: [] } : {}),
          updatedAt: Date.now(),
        });
      }
    }
    if (subToken === null) {
      // Mint; uniqueness enforced by an index read-check inside this mutation
      // (Convex has no UNIQUE constraint), matching the slug/tokenHash/
      // accountIdHash convention.
      subToken = randomHex(16);
      while (
        await ctx.db
          .query('subscriptions')
          .withIndex('by_sub_token', (q) => q.eq('subToken', subToken!))
          .first()
      ) {
        subToken = randomHex(16);
      }
    }
    const {
      placement,
      extraPlacements,
      carrySubTokenFromId: _carry,
      carryCountryFromId: _carryCountry,
      region: _region,
      ...rest
    } = a;
    const inserted = await ctx.db.insert('subscriptions', {
      ...rest,
      ...(carriedMirrors ? { subscriptionMirrors: carriedMirrors } : {}),
      ...(carriedHanded ? { mirrorProvidersHanded: carriedHanded } : {}),
      ...carried,
      // Map the generic arg onto the schema field name.
      backendPlacement: placement,
      ...(placement && extraPlacements?.length ? { backendExtraPlacements: extraPlacements } : {}),
      ...((await isHysteriaGroup(ctx.db, a.backend, placement))
        ? { hysteriaGroups: [placement!] }
        : {}),
      subToken,
      // Origin-edge assignment key: the account's seat (`seatOf`), never the
      // subToken (so neither a fronted-URL rotation nor a re-issue reshuffles
      // a member's endpoints).
      renderKey: await seatOf(ctx, a.userId),
      state: 'active',
      updatedAt: Date.now(),
    });
    // A key issued with an answer or a carried country is counted for it at once
    // (lib/countryKeyCounts.ts); most keys carry none and touch nothing.
    if (carried.sniRegion || carried.regionSeenCountry)
      await bumpCountryKeysForRow(ctx, null, await ctx.db.get(inserted));
    // The carried objects' open upload obligations follow them (the mirror
    // barrier), and so do their sync records: stale, since each object still
    // holds the old key until the refresh issuance schedules rewrites it.
    if (carriedMirrors && a.carrySubTokenFromId) {
      await moveOpenUploads(ctx, a.carrySubTokenFromId, inserted);
      await moveCopies(ctx, a.carrySubTokenFromId, inserted);
    }
    return inserted;
  },
});

/**
 * Lazily give a row that predates the key its account's seat (every new row
 * gets it at insert). Returns the key; idempotent.
 */
export const ensureRenderKey = internalMutation({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }): Promise<string | null> => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub) return null;
    if (sub.renderKey) return sub.renderKey;
    const renderKey = await seatOf(ctx, sub.userId);
    await ctx.db.patch(subscriptionId, { renderKey });
    return renderKey;
  },
});

// Delivery stamps are throttled so a polling client doesn't turn every cache hit
// into a row write; `contentAt` (when the served body was generated) always
// advances when newer content is delivered.
/**
 * Record a successful fronted delivery (GET /api/v1/sub/<token> returned 200):
 * `lastDeliveredAt` = now, `lastDeliveredContentAt` = when the served content
 * was generated by the backend (a cache hit serves older content than "now"),
 * and — when the body was origin-rendered — `lastRenderedEpoch` = the origin's
 * publication epoch it was rendered against (the cache entry's token). The
 * origin layer compares that epoch with the origin's current one to tell
 * whether this key has seen the current pool; a null `renderedEpoch` (body
 * served unrendered) leaves the stored epoch alone.
 */
/** The eligibility snapshot of a render (what the subscriber was handed). */
export const renderSnapshotValidator = v.object({
  epoch: v.number(),
  family: v.string(),
  listenerKeys: v.array(v.string()),
  primaryEdgeId: v.optional(v.id('edges')),
  backupEdgeId: v.optional(v.id('edges')),
  autoGroup: v.optional(v.boolean()),
  primaryTwin: v.optional(v.union(v.literal('fallback'), v.literal('only'), v.literal('plain'))),
  backupTwin: v.optional(v.union(v.literal('fallback'), v.literal('only'), v.literal('plain'))),
  twinNames: v.optional(v.literal('tagged')),
  method: v.optional(v.string()),
  country: v.optional(v.string()),
  primaryTier: v.optional(v.number()),
  backupTier: v.optional(v.number()),
});

export const markDelivered = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    contentAt: v.number(),
    renderedEpoch: v.optional(v.union(v.number(), v.null())),
    /** Present when this delivery was an origin render: persisted as `lastRender`. */
    render: v.optional(v.union(renderSnapshotValidator, v.null())),
    /** The row's `deliveryRev` the request read. */
    deliveryRev: v.optional(v.number()),
    /** The account's address lane the request rendered (or found the body) under. */
    lane: v.optional(v.union(v.literal('open'), v.literal('trusted'), v.null())),
    /** A bundle key's other slices' edges, handed out beside `render`'s. */
    otherEdgeIds: v.optional(v.array(v.id('edges'))),
  },
  handler: async (ctx, { subscriptionId, otherEdgeIds, ...facts }) => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub) return null;
    // Recorded on every delivery that carries them: their snapshots are not
    // stored, so no "same as before" check can skip them (each is one indexed
    // read once known, convex/edgeTrust.ts).
    if (otherEdgeIds?.length) await noteExposures(ctx, sub.userId, otherEdgeIds, Date.now());
    const now = Date.now();
    // What is due is decided by one pure plan (lib/deliveryStamp.ts), which the
    // route also evaluates first so a poll with nothing due never calls here.
    // Only the live reads it needs are made.
    const laneNow =
      facts.lane !== undefined ? await memberLaneOfUser(ctx.db, sub.userId, now) : undefined;
    let stored: string | null | undefined;
    if (needsStoredCountry(sub, facts)) {
      const [countryCfg, censored] = await Promise.all([
        resolveMemberCountryConfig(ctx.db),
        resolveCensoredCountries(ctx.db),
      ]);
      stored = storedCountry(sub, countryCfg, censored.codes, now);
    }
    const plan = planDelivery(sub, facts, now, { laneNow, storedCountry: stored });
    if (plan.noteExposures && facts.render)
      await noteExposures(
        ctx,
        sub.userId,
        [facts.render.primaryEdgeId, facts.render.backupEdgeId],
        now,
      );
    if (plan.patch) await ctx.db.patch(subscriptionId, plan.patch);
    return null;
  },
});

/**
 * Record that a subscription's S3 mirror now holds content generated at
 * `contentAt` (rendered against `renderedEpoch` when origin rendering applied).
 * A mirror-only member never hits the fronted route, so without this stamp the
 * origin heuristics (refresh nudge, report attribution) would treat them as
 * never having seen post-rotation content. `lastDeliveredAt` (a fronted 200)
 * is deliberately NOT touched.
 */
export const markMirrorRefreshed = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    contentAt: v.number(),
    renderedEpoch: v.optional(v.union(v.number(), v.null())),
    /** The row's `deliveryRev` the refresh read: an upload of a placement the key has left stamps nothing. */
    deliveryRev: v.optional(v.number()),
  },
  handler: async (ctx, { subscriptionId, contentAt, renderedEpoch, deliveryRev }) => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub || !revCurrent(sub, deliveryRev)) return null;
    const patch: Partial<Doc<'subscriptions'>> = {};
    if ((sub.lastDeliveredContentAt ?? 0) < contentAt) patch.lastDeliveredContentAt = contentAt;
    if (typeof renderedEpoch === 'number' && renderedEpoch !== sub.lastRenderedEpoch)
      patch.lastRenderedEpoch = renderedEpoch;
    if (Object.keys(patch).length > 0) await ctx.db.patch(subscriptionId, patch);
    return null;
  },
});

/**
 * Merge one freshly-fetched UA entry into the key's bounded per-UA content
 * cache for the fronted route (`subscriptionBodies`, lib/subscriptionBodies.ts;
 * the entry's shape is SubCacheEntry in convex/http.ts). Serializable
 * read-merge-write so concurrent distinct-UA writes don't clobber each other;
 * replaces this UA's slot and keeps the most-recent SUB_CACHE_MAX (bounded — no
 * growth). Moves the key's old `subCache` blob across, if it still has one.
 * Writes nothing to the subscription row otherwise, so the key's cached reads
 * stay valid.
 */
export const writeContentCache = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    entry: v.string(),
    /** The row's `deliveryRev` the request read: a body of a placement the key has left is never kept. */
    deliveryRev: v.optional(v.number()),
  },
  handler: async (ctx, { subscriptionId, entry, deliveryRev }) => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub || sub.state === 'deleted' || !revCurrent(sub, deliveryRev)) return;
    const incoming = parseEntry(entry);
    if (!incoming) return;
    // Where the member connects from (convex/memberCountry.ts): a body shaped
    // for a country is kept only while that is the row's stored country, so a
    // request that read an older one (a switch, "Somewhere else", a new guess,
    // a country taken off the list) can never write it back.
    const [countryCfg, censored] = await Promise.all([
      resolveMemberCountryConfig(ctx.db),
      resolveCensoredCountries(ctx.db),
    ]);
    const stored = storedCountry(sub, countryCfg, censored.codes, Date.now());
    // The address lane (the fence, convex/edgeLanes.ts): a body rendered for
    // the lane the account had when the request read it is kept only while it
    // still has that lane; an entry for another lane is dropped.
    const lane = await memberLaneOfUser(ctx.db, sub.userId, Date.now());
    const allowed = (e: BodyEntry) =>
      (e.region == null || e.region === stored) && (e.lane ?? null) === lane;
    if (!allowed(incoming)) return;
    await storeBodies(ctx, sub, { incoming: { entry: incoming, raw: entry }, allowed });
  },
});

// Record the node a subscription's content is currently pinned to (Remnawave
// node pinning) so a future issuance (regenerate) can exclude it. Written by
// the serve paths when the pin changes — never rewrites the content cache. A
// pin read from a body of a placement the key has since left (the request read
// an older `deliveryRev`) is not recorded.
export const recordPinnedNode = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    node: v.string(),
    deliveryRev: v.optional(v.number()),
  },
  handler: async (ctx, { subscriptionId, node, deliveryRev }) => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub || sub.pinnedNode === node || !revCurrent(sub, deliveryRev)) return;
    await ctx.db.patch(subscriptionId, { pinnedNode: node });
    // The key moves onto that node's count (lib/nodeKeyCounts.ts).
    await bumpNodeKeysForRow(ctx, sub, { ...sub, pinnedNode: node });
  },
});

/**
 * Record the node each OTHER mode of a bundle key ("Automatic") was pinned to,
 * with that mode's group on the key (docs/auto-mode-design.md). Written by the
 * serve path beside `recordPinnedNode`; a pin whose mode has no group on the
 * key is dropped, and a request that read an older `deliveryRev` records
 * nothing. The key's count follows (lib/nodeKeyCounts.ts).
 */
export const recordBundlePins = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    pins: v.array(v.object({ mode: v.string(), node: v.string() })),
    deliveryRev: v.optional(v.number()),
  },
  handler: async (ctx, { subscriptionId, pins, deliveryRev }) => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub || !revCurrent(sub, deliveryRev)) return;
    const rows = await ctx.db
      .query('modePlacements')
      .withIndex('by_backend', (q) => q.eq('backend', sub.backend))
      .collect();
    const groupOf = (mode: string) => {
      const pool = poolFromConfig(rows.find((r) => r.modeSlug === mode)?.config ?? '');
      return (sub.backendExtraPlacements ?? []).find((p) => pool.includes(p)) ?? null;
    };
    const next = pins.flatMap((p) => {
      const placement = groupOf(p.mode);
      return placement ? [{ mode: p.mode, placement, node: p.node }] : [];
    });
    const same =
      JSON.stringify(next) === JSON.stringify(sub.bundlePins ?? []) ||
      (next.length === 0 && !sub.bundlePins);
    if (same) return;
    await ctx.db.patch(subscriptionId, { bundlePins: next.length > 0 ? next : undefined });
    await bumpNodeKeysForRow(ctx, sub, { ...sub, bundlePins: next.length > 0 ? next : undefined });
  },
});

/**
 * What a key should carry moved IN PLACE (its row, token and backend user
 * stay): a mode or server switch landed on the backend, or its node pin was
 * rotated. Everything stored about what it carried before goes, so the next
 * fetch renders afresh for the new placement and node:
 *  - the per-UA bodies (`subscriptionBodies`) and the pin: the route reads its cache
 *    token at the STORED pin, so a body of the old node would still match it;
 *  - the render snapshot and epoch (the old origin's edges and epoch);
 *  - the mirror content hash, and the mirrors are re-rendered now when
 *    `refreshMirrors` (a mirror URL is one of the member's saved URLs).
 * `deliveryRev` moves, so a request that read the row before (one in flight
 * across the switch, holding the old body) writes none of it back: the cache,
 * the delivery stamp, the pin and the mirror stamps all compare it.
 * `excludePin`: the pin is also kept out of the next pick (the member asked to
 * leave that node). Returns the pin that was dropped, null when there was none.
 */
export async function invalidateDelivery(
  ctx: MutationCtx,
  sub: Doc<'subscriptions'>,
  opts: { excludePin?: boolean; refreshMirrors: boolean },
): Promise<string | null> {
  await dropBodies(ctx, sub._id);
  await ctx.db.patch(sub._id, {
    subCache: undefined,
    pinnedNode: undefined,
    bundlePins: undefined,
    lastRender: undefined,
    lastRenderedEpoch: undefined,
    lastRenderedAt: undefined,
    rawContentHash: undefined,
    ...(opts.excludePin && sub.pinnedNode ? { excludeNode: sub.pinnedNode } : {}),
    // A bundle key moves every mode off the node it was on.
    ...(opts.excludePin && sub.bundlePins?.length
      ? { excludeBundleNodes: sub.bundlePins.map((p) => p.node) }
      : {}),
    deliveryRev: (sub.deliveryRev ?? 0) + 1,
    updatedAt: Date.now(),
  });
  // Unpinned, the key is on no node until its next fetch (lib/nodeKeyCounts.ts).
  await bumpNodeKeysForRow(ctx, sub, { ...sub, pinnedNode: undefined, bundlePins: undefined });
  // What the mirrors hold is the placement the key left: stale until rewritten.
  await invalidateCopies(ctx, sub._id, 'invalidated');
  if (opts.refreshMirrors && sub.state === 'active' && sub.subscriptionMirrors.length > 0)
    await ctx.scheduler.runAfter(0, internal.storage.refreshMirrorsForSubscription, {
      subscriptionId: sub._id,
    });
  return sub.pinnedNode ?? null;
}

/**
 * Move a live key off the node it is pinned to (the member's switch-server
 * action): exclude the current node from the next rendezvous pick and drop
 * what was delivered from it (`invalidateDelivery`), so the next fetch and the
 * mirrors actually re-pin instead of serving the cached node's links. Cheap —
 * no backend call, no new key, and the member's saved subscription URL is
 * untouched.
 *
 * Returns the node that was left, or null when there was no pin to rotate (the
 * caller needs that to tell a real move from a no-op; nothing is written then).
 */
export const rotateNodePin = internalMutation({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }): Promise<string | null> => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub?.pinnedNode) return null;
    return invalidateDelivery(ctx, sub, { excludePin: true, refreshMirrors: true });
  },
});

/** A two-group key served only its backup's entry right now (lib/extraModeNodes.ts). */
export const extraModeDegraded = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }): Promise<boolean> => {
    const sub = await ctx.db.get(subscriptionId);
    return sub ? extraModeDegradedOf(ctx.db, sub) : false;
  },
});

/** Where "Switch server" may move a two-group key's pin (lib/extraModeNodes.ts). */
export const otherPinTargets = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }): Promise<string[] | null> => {
    const sub = await ctx.db.get(subscriptionId);
    return sub ? otherPinTargetsOf(ctx.db, sub) : null;
  },
});

/** The revisions a mirror upload is fenced by (storage.ts `mirrorToken`), null when the row is gone. */
export const mirrorRevsOf = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (
    ctx,
    { subscriptionId },
  ): Promise<{ deliveryRev: number; countryRev: number } | null> => {
    const sub = await ctx.db.get(subscriptionId);
    return sub ? { deliveryRev: sub.deliveryRev ?? 0, countryRev: sub.countryRev ?? 0 } : null;
  },
});

/** The row's `deliveryRev` (`invalidateDelivery`), null when the row is gone. */
export const deliveryRevOf = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }): Promise<number | null> => {
    const sub = await ctx.db.get(subscriptionId);
    return sub ? (sub.deliveryRev ?? 0) : null;
  },
});

/**
 * The backend now serves the placement `setPlacementAndClearCache` persisted
 * (its PATCH landed): everything stored from the old placement goes, including
 * what a request in flight across the switch wrote meanwhile, and the mirrors
 * are re-rendered (`invalidateDelivery`). `rotatePin`: the node the key was
 * pinned to is also excluded from the next pick (a server switch, not a mode
 * switch). Returns that node, null when the key had no pin.
 */
export const placementApplied = internalMutation({
  args: { subscriptionId: v.id('subscriptions'), rotatePin: v.optional(v.boolean()) },
  handler: async (ctx, { subscriptionId, rotatePin }): Promise<string | null> => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub) return null;
    // A new mode may be one the app can use: the app notice's record goes
    // (an app that still cannot gets the notice, and the record, again).
    if (rotatePin !== true && sub.appNotice)
      await ctx.db.patch(subscriptionId, { appNotice: undefined });
    return invalidateDelivery(ctx, sub, { excludePin: rotatePin === true, refreshMirrors: true });
  },
});

/**
 * Page active subscriptions for the S3 mirror-refresh cron. Mirrors are OPT-IN +
 * LAZY now, so the refresh only keeps EXISTING mirrors fresh — it pages only subs
 * that already have ≥1 mirror and reports each sub's OWN providers + the shared
 * object path (re-uploaded in place → a stable mirror URL). It never creates one.
 */
/** One page of mirrored active subs for a mirror pass (mirrorCopies.ts `MirrorPage`). */
export type ActiveMirrorPage = MirrorPage;

export const pageActiveForMirror = internalQuery({
  args: { cursor: v.union(v.string(), v.null()), numItems: v.number() },
  // Explicit return type breaks Convex's cross-module inference cycle (storage.ts
  // calls this), same convention as billing.ts/lifecycle.ts.
  handler: async (ctx, { cursor, numItems }): Promise<ActiveMirrorPage> => {
    const res = await ctx.db
      .query('subscriptions')
      .withIndex('by_state', (q) => q.eq('state', 'active'))
      .paginate({ cursor, numItems });
    const items: MirrorItem[] = [];
    // Opt-in only: refresh ONLY subs that already have a mirror; never create.
    for (const s of res.page) {
      const item = await mirrorItemOf(ctx.db, s);
      if (item) items.push(item);
    }
    return { isDone: res.isDone, continueCursor: res.continueCursor, items };
  },
});

/**
 * ONE subscription in the mirror-sweep's item shape, for the targeted refresh a
 * re-issue schedules. Same projection as pageActiveForMirror so both drive the
 * identical refresh helper; null when the row is gone, not active, or has no
 * mirror to refresh.
 */
export const mirrorRefreshTarget = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }): Promise<MirrorItem | null> => {
    const s = await ctx.db.get(subscriptionId);
    return s ? mirrorItemOf(ctx.db, s) : null;
  },
});

/**
 * Per-member context for the opt-in "try a mirror" flow: the active sub + which
 * providers it has already been mirrored to (the "tried" set) + the shared
 * capability object path (null until the first mirror). Same current-or-active
 * resolution as resolveCurrentOrActive.
 */
export interface MirrorContext {
  subscriptionId: Id<'subscriptions'>;
  backend: BackendId;
  backendServerId: Id<'backendServers'> | null;
  backendShortId: string;
  /** The backend-provided public subscription URL — where the raw content actually lives. */
  subscriptionUrl: string;
  /** The node the previous key was pinned to (regenerate exclusion hint). */
  excludeNode: string | null;
  triedProviders: string[];
  objectPath: string | null;
  /** The row's `deliveryRev` at read (subscriptions.ts `invalidateDelivery`). */
  deliveryRev: number;
  /** The row's `countryRev` at read (convex/memberCountry.ts). */
  countryRev: number;
}

/**
 * What a key was handed (lib/mirrorHanded.ts), counting only providers that
 * still exist and are not being removed. The provider table is a short,
 * admin-managed list.
 */
async function liveHandedProviders(
  db: DatabaseReader,
  row: Parameters<typeof handedProviders>[0],
): Promise<string[]> {
  const handed = handedProviders(row);
  if (handed.length === 0) return handed;
  const providers = await db.query('mirrorProviders').collect();
  return liveOnly(handed, new Set(providers.filter((p) => !p.removing).map((p) => p.name)));
}

export const mirrorContextForUser = internalQuery({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }): Promise<MirrorContext | null> => {
    const user = await ctx.db.get(userId);
    if (!user) return null;
    const sub = await currentOrActiveSub(ctx.db, user);
    if (!sub) return null;
    return {
      subscriptionId: sub._id,
      backend: sub.backend,
      backendServerId: sub.backendServerId ?? null,
      backendShortId: sub.backendShortId,
      subscriptionUrl: sub.subscriptionUrl,
      excludeNode: sub.excludeNode ?? null,
      // Every provider this key was ever handed, not only the ones it lists
      // now (lib/mirrorHanded.ts): removing the mirrors does not reset the cap.
      triedProviders: await liveHandedProviders(ctx.db, sub),
      objectPath: sub.subscriptionMirrors[0]?.objectPath ?? null,
      deliveryRev: sub.deliveryRev ?? 0,
      countryRev: sub.countryRev ?? 0,
    };
  },
});

/**
 * What the sealed raw-config view needs to fetch a member's body AND decide it
 * the way the subscription route does (lib/subscriptionDelivery.ts): the fetch
 * locator plus the stored pin and the stored country answer.
 */
export const deliveryContextForUser = internalQuery({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }) => {
    const user = await ctx.db.get(userId);
    if (!user) return null;
    const sub = await currentOrActiveSub(ctx.db, user);
    if (!sub) return null;
    return {
      subscriptionId: sub._id,
      backend: sub.backend,
      backendServerId: sub.backendServerId ?? null,
      backendShortId: sub.backendShortId,
      subscriptionUrl: sub.subscriptionUrl,
      excludeNode: sub.excludeNode ?? null,
      pinnedNode: sub.pinnedNode ?? null,
      // Where the member connects from (convex/memberCountry.ts): their answer,
      // the stored guess and the revision this read saw.
      sniRegion: sub.sniRegion ?? null,
      regionSeenCountry: sub.regionSeenCountry ?? null,
      regionSeenFirstAt: sub.regionSeenFirstAt ?? null,
      regionSeenAt: sub.regionSeenAt ?? null,
      regionNextCountry: sub.regionNextCountry ?? null,
      regionNextAt: sub.regionNextAt ?? null,
      countryRev: sub.countryRev ?? 0,
      deliveryRev: sub.deliveryRev ?? 0,
    };
  },
});

// The inventory rows read for an instance's flag (one per node, a handful in
// practice); an instance with more shows no flag rather than judge on part.
export const NODE_INVENTORY_SCAN = 200;

/**
 * What the entry names of a member body served from this backend instance are
 * built from (lib/memberEntryNames.ts): the site name, the instance's location
 * label and its nodes' country (the flag: `instanceCountry` over the backend's
 * node inventory), or null when they are off or the backend's names are not
 * panel remarks (a backend without node pinning). Two settings rows and one
 * instance row (point reads), and the instance's inventory rows (one per node,
 * at most `NODE_INVENTORY_SCAN`; past it, no flag).
 */
export async function entryNamingOf(
  db: DatabaseReader,
  backendServerId: Id<'backendServers'> | undefined,
): Promise<EntryNaming | null> {
  const server = backendServerId ? await db.get(backendServerId) : null;
  if (server && !capabilitiesOf(server.backend).nodePinning) return null;
  const settings: Record<string, unknown> = {};
  for (const key of ['subscription.entryNames', 'subscription.siteName']) {
    const row = await db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', key))
      .unique();
    if (!row) continue;
    try {
      settings[key] = JSON.parse(row.value);
    } catch {
      /* the default applies */
    }
  }
  const nodes = server
    ? await db
        .query('backendNodeInventory')
        .withIndex('by_server', (q) => q.eq('backendServerId', server._id))
        .take(NODE_INVENTORY_SCAN + 1)
    : [];
  // Every node must agree on the country: one past the scan could disagree.
  const country =
    nodes.length > NODE_INVENTORY_SCAN ? null : instanceCountry(nodes.map((n) => n.countryCode));
  return entryNamingFrom(settings, server?.locationLabel, country);
}

/**
 * The node's own place, leading the name of every entry that reaches it through
 * an edge (`🇨🇦 Example City via …`): read like its direct names
 * (`entryNamingOf`), null when names are off or the place is unknown.
 */
export async function entryExitOf(
  db: DatabaseReader,
  backendServerId: Id<'backendServers'> | undefined,
): Promise<MemberPlace | null> {
  return exitPlaceOf(await entryNamingOf(db, backendServerId));
}

export const entryNamingFor = internalQuery({
  args: { backendServerId: v.optional(v.id('backendServers')) },
  handler: (ctx, { backendServerId }): Promise<EntryNaming | null> =>
    entryNamingOf(ctx.db, backendServerId),
});

/**
 * The pins a member body's Hysteria entries may verify by: those of every
 * Hysteria transport FCP observed on this backend's profiles (public values;
 * lib/hysteriaGuard.ts). None without a backend: then no Hysteria entry passes.
 */
export const hysteriaPinsFor = internalQuery({
  args: { backendServerId: v.optional(v.id('backendServers')) },
  handler: (ctx, { backendServerId }) => hysteriaPinsOf(ctx.db, backendServerId),
});

export async function hysteriaPinsOf(
  db: DatabaseReader,
  backendServerId: Id<'backendServers'> | undefined,
): Promise<{ pinHex: string[]; spkiB64: string[] }> {
  const pinHex: string[] = [];
  const spkiB64: string[] = [];
  if (!backendServerId) return { pinHex, spkiB64 };
  for (const p of await db
    .query('panelProfiles')
    .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
    .collect())
    for (const i of p.inbounds) {
      if (i.hysteriaAuth?.pinHex) pinHex.push(i.hysteriaAuth.pinHex);
      if (i.hysteriaAuth?.spkiB64) spkiB64.push(i.hysteriaAuth.spkiB64);
    }
  return { pinHex, spkiB64 };
}

/** Append one freshly-provisioned mirror (opt-in flow), idempotent per provider.
 *  The cap is RE-CHECKED inside this serializable mutation (Review D-#8): the
 *  action's earlier read-then-act check raced two concurrent provisions, both
 *  passing `used < cap` before either appended. */
export const appendMirror = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    mirror,
    rawContentHash: v.string(),
    cap: v.number(),
    // What the uploaded body was rendered against (the sync record's served side).
    renderedEpoch: v.optional(v.union(v.number(), v.null())),
    stub: v.optional(v.boolean()),
  },
  handler: async (
    ctx,
    { subscriptionId, mirror: entry, rawContentHash, cap, renderedEpoch, stub },
  ) => {
    const row = await ctx.db.get(subscriptionId);
    if (!row || row.state !== 'active')
      return { appended: false as const, reason: 'gone' as const };
    // SUPERSEDED: a re-issue can land between provisionMirror's context read and
    // this write, and the old row stays `active` until the tombstone a moment
    // later — so `state` alone does not catch it. Appending here would attach the
    // mirror to a row that is about to be torn down: never refreshed, deleted
    // with the row after the grace period, and the member was already handed its
    // URL. Refuse instead, so the retry provisions against the live key.
    //
    // The NEWER-ROW test is the authoritative one. `currentSubscriptionId` is
    // repointed by a separate mutation after insertSubscription commits
    // (lib/issuance.ts), so between those two writes the pointer still names
    // this row while its replacement already exists — a pointer-only check
    // would wave the late append through in exactly that window. Active rows
    // per user are normally one (transiently two during a saga), so this stays
    // a tiny read.
    const actives = await ctx.db
      .query('subscriptions')
      .withIndex('by_user_state', (q) => q.eq('userId', row.userId).eq('state', 'active'))
      .collect();
    const hasNewer = actives.some(
      (s) => s._id !== subscriptionId && s._creationTime > row._creationTime,
    );
    const owner = await ctx.db.get(row.userId);
    const pointerMoved =
      !!owner?.currentSubscriptionId && owner.currentSubscriptionId !== subscriptionId;
    if (hasNewer || pointerMoved) {
      return { appended: false as const, reason: 'superseded' as const };
    }
    // The cap counts every provider the key was ever handed that still exists
    // (lib/mirrorHanded.ts). Writing it back below prunes removed ones.
    const handed = await liveHandedProviders(ctx.db, row);
    if (!handed.includes(entry.provider) && handed.length >= cap) {
      return { appended: false as const, reason: 'capped' as const };
    }
    const others = row.subscriptionMirrors.filter((m) => m.provider !== entry.provider);
    // Two requests for a key with no mirror yet that raced to the same provider
    // each uploaded under their own object path, and this entry replaces the
    // other's: that object holds the key's config with nothing pointing at it,
    // so it is withdrawn like any other copy nobody should serve.
    const replaced = row.subscriptionMirrors.find(
      (m) => m.provider === entry.provider && !!m.objectPath && m.objectPath !== entry.objectPath,
    );
    if (replaced?.objectPath)
      await recordWithdrawal(ctx, {
        subscriptionId,
        objectPath: replaced.objectPath,
        providers: [replaced.provider],
      });
    // The new copy holds the body just rendered, which is what FCP serves now.
    // A copy on another provider that holds something else is stale: it gets
    // the same body at once (a refresh), and the subscription-wide hash only
    // advances when every copy holds it (otherwise the next refresh would take
    // the unchanged-content short-circuit and never rewrite the older copies).
    const now = Date.now();
    const rows = await copiesOf(ctx.db, subscriptionId);
    let behind = 0;
    for (const m of others) {
      const copy = rows.find((r) => r.provider === m.provider);
      const held = copy ? copy.objectHash : m.status !== 'failed' ? row.rawContentHash : undefined;
      if (held !== rawContentHash) behind++;
    }
    await ctx.db.patch(subscriptionId, {
      subscriptionMirrors: [...others, entry],
      mirrorProvidersHanded: union(handed, [entry.provider]),
      rawContentHash: behind === 0 ? rawContentHash : undefined,
      updatedAt: now,
    });
    await deleteCopiesOf(ctx, subscriptionId, [entry.provider]);
    await insertCopy(ctx, {
      subscriptionId,
      provider: entry.provider,
      objectPath: entry.objectPath ?? '',
      sync: {
        state: 'in_sync',
        since: now,
        checkedAt: now,
        syncedAt: now,
        uploadedAt: now,
        objectHash: rawContentHash,
        servedHash: rawContentHash,
        servedEpoch: renderedEpoch ?? null,
        ...(stub ? { stub: true } : {}),
        failures: 0,
      },
    });
    if (behind > 0) {
      await invalidateCopiesNotHolding(ctx, subscriptionId, rawContentHash, 'content_changed');
      await ctx.scheduler.runAfter(0, internal.storage.refreshMirrorsForSubscription, {
        subscriptionId,
      });
    }
    return { appended: true as const, reason: null };
  },
});

/** Clear all of a sub's mirrors (member "remove" / reset). Returns the removed
 *  objects so the action can best-effort delete them from the buckets. */
export const clearMirrors = internalMutation({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (
    ctx,
    { subscriptionId },
  ): Promise<{ items: { provider: string; objectPath: string }[] }> => {
    const row = await ctx.db.get(subscriptionId);
    if (!row) return { items: [] };
    const items = row.subscriptionMirrors
      .filter((m): m is typeof m & { objectPath: string } => typeof m.objectPath === 'string')
      .map((m) => ({ provider: m.provider, objectPath: m.objectPath }));
    // The list empties; what the key was handed is remembered (lib/mirrorHanded.ts).
    await ctx.db.patch(subscriptionId, {
      subscriptionMirrors: [],
      mirrorProvidersHanded: handedProviders(row),
      updatedAt: Date.now(),
    });
    await deleteCopiesOf(ctx, subscriptionId);
    return { items };
  },
});

/**
 * Drop ONE provider's copy from a key's mirrors (the provider is being removed;
 * its object was deleted first, or recorded for withdrawal). The member may ask
 * for another mirror in its place: the cap counts listed copies.
 */
export const stripMirror = internalMutation({
  args: { subscriptionId: v.id('subscriptions'), provider: v.string() },
  handler: async (ctx, { subscriptionId, provider }) => {
    const row = await ctx.db.get(subscriptionId);
    if (
      row &&
      (row.subscriptionMirrors.some((m) => m.provider === provider) ||
        row.mirrorProvidersHanded?.includes(provider))
    )
      await ctx.db.patch(subscriptionId, {
        subscriptionMirrors: row.subscriptionMirrors.filter((m) => m.provider !== provider),
        // Forgotten too: the member may ask for another in its place.
        mirrorProvidersHanded: handedProviders(row).filter((p) => p !== provider),
        updatedAt: Date.now(),
      });
    await deleteCopiesOf(ctx, subscriptionId, [provider]);
    return null;
  },
});

/**
 * Merge a refresh round's results into a subscription's S3 mirrors + content hash
 * (the refresh cron). No-op if the row is gone or no longer active (tombstoned
 * mid-refresh). MERGE by provider (Review #2) rather than replace: a refreshed
 * provider → its fresh entry; a provider that FAILED this round → keep its existing
 * entry marked `status:'failed'` (so it isn't dropped — the member's account view
 * and the per-user cap both still count it, and the next refresh retries it);
 * others untouched. Wholesale-replacing with only the successes silently dropped a
 * failed provider's entry, shrinking `triedProviders` (re-provision past the cap).
 */
export const updateMirrors = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    successes: v.array(mirror),
    failedProviders: v.array(v.string()),
    // Omitted on a PARTIAL round: the stored hash is what makes the next refresh
    // short-circuit, so advancing it while a provider is still serving the old
    // content would strand that provider forever (never retried).
    rawContentHash: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { subscriptionId, successes, failedProviders, rawContentHash },
  ): Promise<{
    staleWriter: boolean;
    currentOwner: Id<'subscriptions'> | null;
    /** A row no longer active still lists these copies (a superseded key in its grace). */
    listedHere: boolean;
  }> => {
    const row = await ctx.db.get(subscriptionId);
    if (!row) return { staleWriter: true, currentOwner: null, listedHere: false };
    if (row.state !== 'active')
      return {
        staleWriter: true,
        currentOwner: await ownerOfObject(ctx.db, row, successes),
        listedHere: successes.some((w) =>
          row.subscriptionMirrors.some(
            (m) => m.provider === w.provider && m.objectPath === w.objectPath,
          ),
        ),
      };
    const fresh = new Map(successes.map((m) => [m.provider, m]));
    const failed = new Set(failedProviders);
    const merged = row.subscriptionMirrors.map((m) => {
      const hit = fresh.get(m.provider);
      if (hit) {
        fresh.delete(m.provider);
        return hit;
      }
      return failed.has(m.provider) ? { ...m, status: 'failed' as const } : m;
    });
    // Successes for providers the row no longer lists are DROPPED, never
    // appended. A refresh only ever targets providers the row already had, so
    // the only way to get here is that the list changed under the in-flight
    // upload — i.e. a re-issue vacated these mirrors onto a replacement row
    // between the page read and this write. Re-attaching them would leave two
    // rows owning one object path, and tearing the old row down would then
    // delete the object the live row is serving.
    //
    // Dropping the DB write is necessary but NOT sufficient: the S3 upload has
    // already happened, so this writer has just overwritten the shared object
    // with its own (old) key's config. Report that, plus who owns the object
    // now, so the caller can re-drive the owner's refresh and converge.
    const staleWriter = fresh.size > 0;
    await ctx.db.patch(subscriptionId, {
      subscriptionMirrors: merged,
      ...(rawContentHash !== undefined ? { rawContentHash } : {}),
      updatedAt: Date.now(),
    });
    if (!staleWriter) return { staleWriter: false, currentOwner: null, listedHere: true };
    return {
      staleWriter: true,
      currentOwner: await ownerOfObject(ctx.db, row, successes),
      listedHere: false,
    };
  },
});

/**
 * The live row of this key's account that holds the object these mirrors were
 * written to now (a re-issue carried it), or null when none does.
 */
async function ownerOfObject(
  db: DatabaseReader,
  row: Doc<'subscriptions'>,
  written: readonly { provider: string; objectPath?: string }[],
): Promise<Id<'subscriptions'> | null> {
  const paths = new Set(written.map((m) => m.objectPath).filter((p): p is string => !!p));
  if (paths.size === 0) return null;
  const actives = await db
    .query('subscriptions')
    .withIndex('by_user_state', (q) => q.eq('userId', row.userId).eq('state', 'active'))
    .collect();
  const holder = actives.find(
    (s) =>
      s._id !== row._id &&
      s.subscriptionMirrors.some((m) => !!m.objectPath && paths.has(m.objectPath)),
  );
  return holder?._id ?? null;
}

/** Hard-delete marker: state→deleted (used by cleanup + tombstone sweep). */
export const markSubscriptionDeleted = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    // Issuance-compensation only: the dying row may hold a subToken AND S3
    // mirrors CARRIED from this (still-live) source row — hand both back
    // atomically, or the member's saved URLs would die with the failed saga.
    // Everything insertSubscription vacates has to come back here, or the carry
    // is a one-way transfer out of a row that is still serving.
    returnSubTokenToId: v.optional(v.id('subscriptions')),
  },
  handler: async (ctx, { subscriptionId, returnSubTokenToId }) => {
    const dying = await ctx.db.get(subscriptionId);
    // The key no longer counts for its country (lib/countryKeyCounts.ts).
    await bumpCountryKeysForRow(ctx, dying, null);
    await bumpNodeKeysForRow(ctx, dying, null);
    // Its cached bodies go now (they carry the country they were shaped for).
    await dropBodies(ctx, subscriptionId);
    await ctx.db.patch(subscriptionId, {
      state: 'deleted',
      deletedAt: Date.now(),
      subToken: undefined,
      // Where the member connects from goes with the key, now rather than when
      // the row itself is swept (convex/memberCountry.ts): the choice, the guess
      // and any country pending beside it, the cached bodies (they carry the
      // country they were shaped for) and the last render's snapshot.
      sniRegion: undefined,
      regionSeenCountry: undefined,
      regionSeenFirstAt: undefined,
      regionSeenAt: undefined,
      regionNextCountry: undefined,
      regionNextAt: undefined,
      subCache: undefined,
      lastRender: undefined,
      countryRev: (dying?.countryRev ?? 0) + 1,
      // Released with the mirrors below, so the teardown of this dead row can't
      // delete S3 objects the source row is about to own again.
      ...(returnSubTokenToId && dying && dying.subscriptionMirrors.length > 0
        ? { subscriptionMirrors: [] }
        : {}),
      updatedAt: Date.now(),
    });
    if (returnSubTokenToId && dying) {
      const source = await ctx.db.get(returnSubTokenToId);
      if (source) {
        const restoreToken = dying.subToken && !source.subToken;
        // Only when the source is empty: a mirror it re-acquired on its own
        // meanwhile is newer than what this failed saga took.
        const restoreMirrors =
          dying.subscriptionMirrors.length > 0 && source.subscriptionMirrors.length === 0;
        if (restoreMirrors) await moveCopies(ctx, subscriptionId, source._id);
        if (restoreToken || restoreMirrors) {
          await ctx.db.patch(source._id, {
            ...(restoreToken ? { subToken: dying.subToken } : {}),
            // Returning the mirrors also INVALIDATES the source's content hash.
            // The failed saga may have rewritten the shared object with the
            // replacement key's config before compensation ran; leaving the old
            // hash in place would make the next refresh fetch the source key,
            // see a match, and skip the rewrite — stranding a deleted key's
            // config in the member's mirror permanently.
            ...(restoreMirrors
              ? {
                  subscriptionMirrors: dying.subscriptionMirrors,
                  mirrorProvidersHanded: union(handedProviders(source), handedProviders(dying)),
                  rawContentHash: undefined,
                }
              : {}),
            updatedAt: Date.now(),
          });
        }
      }
    }
    // A deleted key's mirrors are no longer tracked (their objects are deleted
    // with it; a returned set moved above).
    await deleteCopiesOf(ctx, subscriptionId);
    return null;
  },
});

/** Point a user at their current subscription. */
export const setCurrentSubscription = internalMutation({
  args: {
    userId: v.id('users'),
    subscriptionId: v.id('subscriptions'),
    retireSubTokenFromId: v.optional(v.id('subscriptions')),
  },
  handler: async (ctx, { userId, subscriptionId, retireSubTokenFromId }) => {
    if (retireSubTokenFromId) {
      const old = await ctx.db.get(retireSubTokenFromId);
      if (old?.userId !== userId || old._id === subscriptionId)
        throw new Error('Invalid source for private subscription switch');
      await ctx.db.patch(old._id, { subToken: undefined, updatedAt: Date.now() });
    }
    await ctx.db.patch(userId, { currentSubscriptionId: subscriptionId, updatedAt: Date.now() });
    return null;
  },
});

/**
 * Re-point an EXISTING key to a new backend placement IN PLACE (a connection-mode
 * switch that PATCHes the Remnawave user's mode group rather than re-issuing). Updates
 * `backendPlacement` and DROPS the per-UA content cache: the fronted
 * `/api/v1/sub/<token>` keeps the SAME `subToken`, so a stale cached body would keep
 * serving the OLD node's config for up to the cache TTL after the switch. `null`
 * clears the placement (mirrors insertSubscription's optional-field mapping). No
 * state/token change, so the member's saved URL keeps working.
 *
 * Written BEFORE the backend PATCH (so a concurrent tier push re-sends the new
 * placement), when the backend still serves the old one: a fetch in between
 * stores the old body again. The caller calls `placementApplied` once the PATCH
 * has landed; that drops everything stored from the old placement.
 */
/** Repair a subscription's hosting-instance pointer (the stored id went stale
 *  after a backend re-registration, or a legacy row never had one). Every
 *  key→instance resolution (getUser/updateUser/node-status/mode switch) reads
 *  this, so healing it fixes them all at once. */
export const setBackendServer = internalMutation({
  args: { subscriptionId: v.id('subscriptions'), backendServerId: v.id('backendServers') },
  handler: async (ctx, { subscriptionId, backendServerId }) => {
    const before = await ctx.db.get(subscriptionId);
    await ctx.db.patch(subscriptionId, { backendServerId, updatedAt: Date.now() });
    if (before) await bumpNodeKeysForRow(ctx, before, { ...before, backendServerId });
    return null;
  },
});

export const setPlacementAndClearCache = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    placement: v.union(v.string(), v.null()),
    // The whole set, always: absent = none (lib/placementSet.ts).
    extraPlacements: v.optional(v.array(v.string())),
  },
  handler: async (ctx, { subscriptionId, placement, extraPlacements }) => {
    await writePlacement(ctx, subscriptionId, placement, extraPlacements);
    return null;
  },
});

/** The write behind `setPlacementAndClearCache`: the whole set, the bodies dropped. */
async function writePlacement(
  ctx: MutationCtx,
  subscriptionId: Id<'subscriptions'>,
  placement: string | null,
  extraPlacements: readonly string[] | undefined,
): Promise<void> {
  const before = await ctx.db.get(subscriptionId);
  const hysteriaGroups = before
    ? await hysteriaGroupsAfter(ctx.db, before.backend, before.hysteriaGroups, placement)
    : undefined;
  await dropBodies(ctx, subscriptionId);
  await ctx.db.patch(subscriptionId, {
    ...(hysteriaGroups ? { hysteriaGroups } : {}),
    backendPlacement: placement ?? undefined,
    backendExtraPlacements: placement && extraPlacements?.length ? [...extraPlacements] : undefined,
    subCache: undefined,
    updatedAt: Date.now(),
  });
  // An in-place move into a mode that is not freedom-family takes the member's
  // country with it (convex/memberCountry.ts).
  const moved = await ctx.db.get(subscriptionId);
  if (before && moved) await bumpNodeKeysForRow(ctx, before, moved);
  if (moved) await onPlacementChanged(ctx, moved, placement);
}

/**
 * Claim one key for `connectionModes.dropBackupGroups`: take its backup group
 * off ONLY if it is still as the migration found it (in `placement`, holding
 * extras, its mode still without a backup). A member who switched mode or
 * server since the key was listed keeps what they chose. True when claimed.
 */
export const dropBackupGroupIfStill = internalMutation({
  args: {
    subscriptionId: v.id('subscriptions'),
    placement: v.string(),
    modeSlug: v.string(),
  },
  handler: async (ctx, { subscriptionId, placement, modeSlug }): Promise<boolean> => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub || sub.state === 'deleted') return false;
    if (sub.backendPlacement !== placement || !sub.backendExtraPlacements?.length) return false;
    const mode = await ctx.db
      .query('connectionModes')
      .withIndex('by_slug', (q) => q.eq('slug', modeSlug))
      .unique();
    if (!mode || mode.fallbackModeSlug) return false;
    await writePlacement(ctx, subscriptionId, placement, []);
    return true;
  },
});

/** A key's backend handles and its stored set, for a writer that re-sends it. */
export const placementOf = internalQuery({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (
    ctx,
    { subscriptionId },
  ): Promise<{
    userId: Id<'users'>;
    backend: BackendId;
    backendUserId: string;
    backendServerId: Id<'backendServers'> | null;
    primary: string | null;
    extras: string[];
  } | null> => {
    const sub = await ctx.db.get(subscriptionId);
    if (!sub || sub.state === 'deleted') return null;
    const set = placementSetOf(sub);
    return {
      userId: sub.userId,
      backend: sub.backend,
      backendUserId: sub.backendUserId,
      backendServerId: sub.backendServerId ?? null,
      ...set,
    };
  },
});

/**
 * Record a superseded key's spending during its grace against the member's
 * current key (lifecycle.settleGraceUsage). Serializable: the spend is
 * recomputed from the stored base, so two sweeps cannot both count it. Returns
 * the current key and its new provider limit, or null when there is nothing to
 * lower (no current key, or an unlimited tier).
 */
export const recordGraceSpend = internalMutation({
  args: { subscriptionId: v.id('subscriptions'), usedBytes: v.number() },
  handler: async (ctx, { subscriptionId, usedBytes }) => {
    const old = await ctx.db.get(subscriptionId);
    if (!old || old.state !== 'disabled' || old.graceBaseUsedBytes === undefined) return null;
    const used = Math.floor(usedBytes);
    // A counter below the base was reset during the grace (a new period):
    // everything on it now was spent since, in the new period.
    const extraBytes = used >= old.graceBaseUsedBytes ? used - old.graceBaseUsedBytes : used;
    if (extraBytes <= 0) return null;
    await ctx.db.patch(old._id, { graceBaseUsedBytes: used });
    const user = await ctx.db.get(old.userId);
    const currentId = user?.currentSubscriptionId;
    const current = currentId && currentId !== old._id ? await ctx.db.get(currentId) : null;
    const tier = user ? await ctx.db.get(user.tierId) : null;
    if (!current || !tier || current.state !== 'active' || current.userId !== old.userId)
      return null;
    const now = Date.now();
    const live = liveCarryBytes(current, now);
    const carry = {
      periodCarryBytes: live + extraBytes,
      periodCarryUntil:
        live > 0 ? current.periodCarryUntil! : carryPeriodEnd(tier.trafficStrategy, now),
    };
    await ctx.db.patch(current._id, carry);
    const tierLimit = resolveTrafficLimitBytes(tier, await resolveCurrentBonusGb(ctx.db, now));
    const trafficLimitBytes = keyTrafficLimit(tierLimit, carry, now);
    if (trafficLimitBytes === null) return null;
    return {
      userId: old.userId,
      backend: current.backend,
      backendUserId: current.backendUserId,
      trafficLimitBytes,
    };
  },
});

/** Rows whose carry period has ended (the quota-carry-expire cron), a page at a time. */
export const findExpiredCarries = internalQuery({
  args: { now: v.number(), cursor: v.union(v.string(), v.null()), numItems: v.number() },
  handler: async (ctx, { now, cursor, numItems }) => {
    const page = await ctx.db
      .query('subscriptions')
      .withIndex('by_period_carry_until', (q) =>
        q.gt('periodCarryUntil', 0).lte('periodCarryUntil', now),
      )
      .paginate({ cursor, numItems });
    const rows = [];
    for (const row of page.page) {
      const user = row.state === 'active' ? await ctx.db.get(row.userId) : null;
      const tier = user ? await ctx.db.get(user.tierId) : null;
      rows.push({
        subscriptionId: row._id,
        userId: row.userId,
        backend: row.backend,
        backendUserId: row.backendUserId,
        periodCarryUntil: row.periodCarryUntil!,
        // The full tier limit to restore on a live key; null = just clear.
        restoreLimitBytes:
          tier && user?.currentSubscriptionId === row._id
            ? resolveTrafficLimitBytes(tier, await resolveCurrentBonusGb(ctx.db, now))
            : null,
      });
    }
    return { rows, isDone: page.isDone, continueCursor: page.continueCursor };
  },
});

/** Drop a key's carry (its period ended, or an admin reset its traffic). */
export const clearPeriodCarry = internalMutation({
  args: { subscriptionId: v.id('subscriptions') },
  handler: async (ctx, { subscriptionId }) => {
    const row = await ctx.db.get(subscriptionId);
    if (row && (row.periodCarryBytes !== undefined || row.periodCarryUntil !== undefined)) {
      await ctx.db.patch(row._id, { periodCarryBytes: undefined, periodCarryUntil: undefined });
    }
    return null;
  },
});
/**
 * Soft-delete a subscription with a grace window: state→disabled,
 * deletedAt = now + graceMs; the backend user is left alive so apps that
 * already loaded the key stay connected until the tombstone sweep (P5d)
 * hard-deletes it. Its fronted URL and mirrors are retired at once
 * (lib/keyServing.ts). Re-tombstoning a
 * non-active row is a no-op (returns its existing deletedAt) so a double
 * regenerate can't reset the grace clock.
 */
export const tombstoneWithGrace = internalMutation({
  args: {
    backendUserId: v.string(),
    graceMs: v.number(),
    // The usage the successor's limit already counted (quota carryover).
    graceBaseUsedBytes: v.optional(v.number()),
  },
  handler: async (ctx, { backendUserId, graceMs, graceBaseUsedBytes }) => {
    const sub = await ctx.db
      .query('subscriptions')
      .withIndex('by_backend_user_id', (q) => q.eq('backendUserId', backendUserId))
      .unique();
    if (!sub) return null;
    if (sub.state !== 'active') return sub.deletedAt != null ? { deletedAt: sub.deletedAt } : null;
    const deletedAt = Date.now() + graceMs;
    await ctx.db.patch(sub._id, {
      state: 'disabled',
      deletedAt,
      updatedAt: Date.now(),
      ...(graceBaseUsedBytes !== undefined ? { graceBaseUsedBytes } : {}),
    });
    // A replaced key keeps its country through the grace, but only the key
    // that replaced it is counted (lib/countryKeyCounts.ts).
    await bumpCountryKeysForRow(ctx, sub, { ...sub, state: 'disabled' });
    await bumpNodeKeysForRow(ctx, sub, { ...sub, state: 'disabled' });
    // Its URL is retired now (lib/keyServing.ts): the bodies cached for it
    // can no longer be served.
    await dropBodies(ctx, sub._id);
    // The ledger tracks the mirrors of live keys. A superseded key's mirrors
    // are retired with its URL: recorded for withdrawal now (a re-issue that
    // carried them left this row none), so the repair pass deletes them, and
    // the record names their provider, which is kept until they are gone. The
    // tombstone sweep deletes whatever is left with the row.
    await deleteCopiesOf(ctx, sub._id);
    const byPath = new Map<string, string[]>();
    for (const m of sub.subscriptionMirrors)
      if (m.objectPath) byPath.set(m.objectPath, [...(byPath.get(m.objectPath) ?? []), m.provider]);
    for (const [objectPath, providers] of byPath)
      await recordWithdrawal(ctx, { subscriptionId: sub._id, objectPath, providers });
    return { deletedAt };
  },
});

// Post-issuance tombstone retry (L1): regenerate/switch mint a NEW key, then
// tombstone the old one — if that mutation fails transiently the old key would
// stay live FOREVER alongside the new one (no sweep re-tombstones an active
// row). The saga schedules this action on failure; it retries with bounded
// backoff and audits loudly at the end so two-live-keys never goes silent.
const TOMBSTONE_RETRY_BACKOFF_MS = [30_000, 120_000, 480_000, 1_800_000];

export const tombstoneWithGraceAction = internalAction({
  args: {
    backendUserId: v.string(),
    graceMs: v.number(),
    attempt: v.optional(v.number()),
    graceBaseUsedBytes: v.optional(v.number()),
  },
  handler: async (ctx, { backendUserId, graceMs, attempt, graceBaseUsedBytes }): Promise<null> => {
    const n = attempt ?? 0;
    try {
      await ctx.runMutation(internal.subscriptions.tombstoneWithGrace, {
        backendUserId,
        graceMs,
        graceBaseUsedBytes,
      });
      return null;
    } catch (err) {
      if (n >= TOMBSTONE_RETRY_BACKOFF_MS.length) {
        console.warn(
          `[subscription] tombstone retry exhausted for ${backendUserId.slice(0, 8)}…: ` +
            `${err instanceof Error ? err.message : String(err)}`,
        );
        await ctx.runMutation(internal.audit.record, {
          actorType: 'system',
          action: 'subscription.tombstone_failed',
          targetType: 'subscription',
          payload: { backendUserId },
        });
        return null;
      }
      await ctx.scheduler.runAfter(
        TOMBSTONE_RETRY_BACKOFF_MS[n]!,
        internal.subscriptions.tombstoneWithGraceAction,
        { backendUserId, graceMs, attempt: n + 1, graceBaseUsedBytes },
      );
      return null;
    }
  },
});

// --- Remnawave 2.x → 3.x key-id migration primitives (see backendServers.
// migrateRemnawaveUserIds). Both are internal: rows carry the live key. -----

/** One page of an instance's subscriptions (any state), for the id migration scan. */
export const listByServerPage = internalQuery({
  args: {
    backendServerId: v.id('backendServers'),
    cursor: v.union(v.string(), v.null()),
    numItems: v.number(),
  },
  handler: async (ctx, { backendServerId, cursor, numItems }) => {
    const res = await ctx.db
      .query('subscriptions')
      .withIndex('by_backend_server', (q) => q.eq('backendServerId', backendServerId))
      .paginate({ cursor, numItems });
    return {
      page: res.page.map((s) => ({
        _id: s._id,
        backendUserId: s.backendUserId,
        backendShortId: s.backendShortId,
        state: s.state,
      })),
      isDone: res.isDone,
      continueCursor: res.continueCursor,
    };
  },
});

/**
 * Rewrite one subscription's `backendUserId` (2.x uuid → the instance-scoped
 * 3.x id). Compare-and-set on the current value so a concurrent re-issue or a
 * rerun never clobbers a row that already moved on, and refuses a `next` that
 * another row already holds (the `by_backend_user_id` index must stay unique —
 * `.unique()` readers would throw forever otherwise).
 */
export const remapBackendUserId = internalMutation({
  args: { id: v.id('subscriptions'), expect: v.string(), next: v.string() },
  handler: async (ctx, { id, expect, next }) => {
    const sub = await ctx.db.get(id);
    if (!sub || sub.backendUserId !== expect) return 'stale' as const;
    const taken = await ctx.db
      .query('subscriptions')
      .withIndex('by_backend_user_id', (q) => q.eq('backendUserId', next))
      .first();
    if (taken && taken._id !== id) return 'conflict' as const;
    await ctx.db.patch(id, { backendUserId: next, updatedAt: Date.now() });
    return 'remapped' as const;
  },
});

/**
 * What the subscription route stamps on every answer, whatever path the body
 * took: FCP's `profile-title` (the service name and the key's connection mode,
 * never the backend's own title, lib/subscriptionTitle.ts) and the refresh hint
 * it sends with an edge-rendered body (`edge.updateIntervalHours`).
 */
export const responseHints = internalQuery({
  args: { subscriptionId: v.optional(v.id('subscriptions')) },
  handler: async (ctx, { subscriptionId }) =>
    responseHintsOf(ctx.db, subscriptionId ? await ctx.db.get(subscriptionId) : null),
});

/** `responseHints` over a row already in hand (convex/deliveryContext.ts). */
export async function responseHintsOf(
  db: DatabaseReader,
  sub: Doc<'subscriptions'> | null,
): Promise<{ title: string; updateIntervalHours: number }> {
  const [title, updateIntervalHours] = await Promise.all([
    resolveSubscriptionTitle(db, sub),
    resolveUpdateIntervalHours(db),
  ]);
  return { title: profileTitleValue(title), updateIntervalHours };
}
