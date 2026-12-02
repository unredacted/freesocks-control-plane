/**
 * Pool capacity follows coverage (docs/edges.md § Publication): every deployed,
 * enabled, non-retired listener needs one published slot, so `desiredPublished`
 * is never left below the listener count, and a pool whose free slots cannot
 * hold the coverage deficit is EXPANDED (within the cap) so upkeep can fill it.
 * `ensurePoolCapacity` never shrinks; at the cap the operator rebalances. A
 * node whose pool FOLLOWS its locations (`followsLocations`) is sized by the
 * reconcile instead (`followLocations`), up and down.
 *
 * Kept out of origins.ts so relayListeners.ts (which origins.ts imports) can call
 * it without a cycle: it reads the listener rows through the index directly.
 */
import type { MutationCtx } from '../../_generated/server';
import type { Doc } from '../../_generated/dataModel';
import { writeAuditLog } from '../audit';
import { MAX_DESIRED_PUBLISHED } from '../edgeConfig';
import { freeSlotCount } from './pool';
import { setStateOf } from './setState';
import { coverTargets, type Requirement } from './providerSet';
import { lanesOn, type LaneTargets } from './lanes';

/**
 * Whether a node's pool size follows its locations (docs/edges.md "Pool size"):
 * it has a provider set and its lanes are off. Such a node keeps as many
 * addresses in use as its locations ask for (one per location, a location's
 * count where it has one), so taking an address out of use by hand never
 * makes upkeep buy another one elsewhere. Lanes size their own pool.
 */
export function followsLocations(relay: {
  providerSet?: readonly unknown[];
  lanes?: LaneTargets;
  lanesSince?: number;
}): boolean {
  return (relay.providerSet?.length ?? 0) > 0 && !lanesOn(relay);
}

/**
 * Pure: how many addresses a following node keeps in use. The cover of an
 * empty pool (lib/edges/providerSet.ts `coverTargets`): one address per
 * location that carries a transport, a location's count where it asks for
 * more, some countries' own addresses, and never fewer than the transports.
 * A cooling or unusable location asks for nothing until it can be used again.
 */
export function locationsWanted(req: Requirement, coverageListeners: number): number {
  return Math.min(
    MAX_DESIRED_PUBLISHED,
    Math.max(1, coverageListeners, coverTargets(req, []).length),
  );
}

/**
 * The address count upkeep fills a node to: what its locations ask for when
 * its pool follows them (`followWanted`, kept by the reconcile), else
 * `desiredPublished`.
 */
export function wantedPublished(relay: {
  desiredPublished: number;
  followWanted?: number;
  providerSet?: readonly unknown[];
  lanes?: LaneTargets;
  lanesSince?: number;
}): number {
  return followsLocations(relay) && relay.followWanted !== undefined
    ? relay.followWanted
    : relay.desiredPublished;
}

/**
 * Pure: the `desiredPublished` a following node keeps. Never below what its
 * locations want, nor below its highest pool index in use (a member's address
 * is found by its index, so indexes never move), nor so small that the free
 * slots cannot hold the coverage deficit (else `ensurePoolCapacity` would
 * expand it again every tick). A gap below the highest index is not filled for
 * its own sake: upkeep fills to the wanted count, not to this.
 */
export function followingPoolSize(
  wanted: number,
  publishedEdgeIds: readonly unknown[],
  deficit = 0,
): number {
  const inUse = publishedEdgeIds.filter((e) => e !== null && e !== undefined).length;
  return Math.min(
    MAX_DESIRED_PUBLISHED,
    Math.max(wanted, publishedEdgeIds.length, inUse + deficit),
  );
}

/**
 * Keep a following node's pool on its locations (the reconcile, before its
 * upkeep): write `followWanted` and resize `desiredPublished` to
 * `followingPoolSize`, up or down. A node that no longer follows (its set
 * emptied, lanes turned on) loses `followWanted`. Returns the wanted count and
 * the coverage deficit (a location or transport with nothing in use: upkeep
 * fills it even when the count is met elsewhere), or null for a node that does
 * not follow.
 */
export async function followLocations(
  ctx: MutationCtx,
  relay: Doc<'relays'>,
): Promise<{ wanted: number; deficit: number } | null> {
  if (!followsLocations(relay)) {
    if (relay.followWanted !== undefined)
      await ctx.db.patch(relay._id, { followWanted: undefined, updatedAt: Date.now() });
    return null;
  }
  if (relay.deleting) return null;
  const state = await setStateOf(ctx.db, relay);
  const wanted = locationsWanted(state.requirement, state.listeners.length);
  const size = followingPoolSize(wanted, relay.publishedEdgeIds, state.deficit);
  if (relay.followWanted !== wanted || relay.desiredPublished !== size)
    await ctx.db.patch(relay._id, {
      followWanted: wanted,
      desiredPublished: size,
      updatedAt: Date.now(),
    });
  return { wanted, deficit: state.deficit };
}

export interface PoolCapacityResult {
  /** `desiredPublished` before / after (equal when nothing changed). */
  from: number;
  to: number;
  /** The coverage deficit it was sized for (lib/edges/setState.ts `deficit`). */
  deficit: number;
  /** Raised so every coverage listener has a slot (`edge.pool_raised`). */
  raised: boolean;
  /** Expanded a full pool to make room for an uncovered listener (`edge.pool_expanded`, audited). */
  expanded: boolean;
  /** Uncovered coverage listeners that no expansion can make room for (the cap is reached). */
  blocked: number;
}

/**
 * Pure: the `desiredPublished` an origin needs. Never below the coverage
 * listener count, and when the free slots cannot hold the coverage deficit
 * (lib/edges/providerSet.ts: a listener, a diversity group or a pick of the
 * provider set without an address) the pool is expanded to published + what
 * is missing, within the cap. `blocked` is what no expansion can make room for.
 */
export function requiredPoolSize(input: {
  desiredPublished: number;
  publishedEdgeIds: readonly (string | null)[];
  coverageListeners: number;
  deficit: number;
}): PoolCapacityResult {
  const from = input.desiredPublished;
  let to = from;
  let raised = false;
  let expanded = false;
  if (to < input.coverageListeners) {
    to = Math.min(MAX_DESIRED_PUBLISHED, input.coverageListeners);
    raised = to > from;
  }
  const free = freeSlotCount(input.publishedEdgeIds, to);
  if (input.deficit > free) {
    const want = Math.min(MAX_DESIRED_PUBLISHED, to + (input.deficit - free));
    if (want > to) {
      to = want;
      expanded = true;
    }
  }
  const blocked = Math.max(0, input.deficit - freeSlotCount(input.publishedEdgeIds, to));
  return { from, to, raised, expanded, blocked, deficit: input.deficit };
}

/**
 * Apply `requiredPoolSize` to an origin row. Never shrinks, never throws; a
 * deleting origin is left alone. Only an EXPANSION is audited (a raise at
 * registration rides in the registration's own audit row).
 */
export async function ensurePoolCapacity(
  ctx: MutationCtx,
  relay: Doc<'relays'>,
): Promise<PoolCapacityResult> {
  const state = await setStateOf(ctx.db, relay);
  const r = requiredPoolSize({
    desiredPublished: relay.desiredPublished,
    publishedEdgeIds: relay.publishedEdgeIds,
    coverageListeners: state.listeners.length,
    deficit: state.deficit,
  });
  if (relay.deleting || r.to === r.from)
    return { ...r, to: r.from, raised: false, expanded: false };
  await ctx.db.patch(relay._id, { desiredPublished: r.to, updatedAt: Date.now() });
  if (r.expanded) {
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'edge.pool_expanded',
      targetType: 'relay',
      targetId: relay._id,
      payload: { relaySlug: relay.slug, from: r.from, to: r.to, blocked: r.blocked },
    });
  }
  return r;
}
