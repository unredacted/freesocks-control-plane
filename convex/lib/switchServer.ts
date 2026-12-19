/**
 * The decisions behind the member's "Switch server" action
 * (`account.switchServer`), shared with the read-only check the account view
 * projects (`switchServerAvailable`), so the SPA offers the button exactly when
 * the action can move the key. The action keeps the writes and the reasoning
 * comments; this file holds the conditions both sides must agree on.
 *
 * The action's three levers, cheapest first:
 *  1. another mode group on the key's own backend (an in-place move);
 *  2. another node of the key's current group (rotating the node pin);
 *  3. another mode group anywhere (a re-issue, possibly to another backend).
 */
import type { DatabaseReader } from '../_generated/server';
import type { Doc } from '../_generated/dataModel';
import { capabilitiesOf } from './backends/capabilities';
import { resolverFor } from './placement';
import { NODE_STATS_STALE_MS } from './remnawavePlacement';
import { otherPinTargetsOf } from './extraModeNodes';
import { resolveIssueTargetIn } from '../connectionModes';

/** Lever 1: the in-place pick is a different group than a KNOWN source. A
 *  legacy row with no recorded group proves nothing either way. */
export function inPlaceMoveProven(source: string | null, picked: string | null): boolean {
  return picked !== null && source !== null && picked !== source;
}

/** Lever 2's precondition: a FRESH stats snapshot shows another node in the
 *  key's group. Unknown or stale counts as unproven. A key in two groups also
 *  needs another node in the tier its pin is picked from (`otherTargets`,
 *  lib/extraModeNodes.ts `otherPinTargetsOf`; null for any other key). */
export function groupHasOtherNode(
  stats: { nodeCount: number; lastStatsAt: number } | null,
  now: number,
  otherTargets: readonly string[] | null = null,
): boolean {
  return (
    stats != null &&
    now - stats.lastStatsAt < NODE_STATS_STALE_MS &&
    stats.nodeCount > 1 &&
    (otherTargets === null || otherTargets.length > 0)
  );
}

/** Lever 3: the unpinned pick lands somewhere provably different: another
 *  group when the source is known, else another backend. */
export function crossPanelMoveProven(
  source: string | null,
  target: { placement: string | null; serverId: string | null },
  ownPanelId: string | null,
): boolean {
  return source !== null
    ? target.placement !== null && target.placement !== source
    : target.serverId !== null && target.serverId !== ownPanelId;
}

/**
 * "Switch server" stays in the key's location; "Switch location" is the other
 * button. A re-issue target counts only when it is at the same location code
 * as the key's server now (or that location is unknown: an instance with no
 * location set keeps the old any-server behavior).
 */
export function sameLocationProven(
  ownLocation: string | null,
  targetLocation: string | null | undefined,
): boolean {
  return ownLocation === null || targetLocation === ownLocation;
}

/**
 * Whether `account.switchServer` would move this member's key right now, read
 * without side effects. True also when the action would answer the retryable
 * `backend.placement_unresolved` (bring-up on a multi-backend deployment):
 * that state heals by itself, so the button stays.
 *
 * One deliberate difference from the action: when the key's instance row is
 * missing or inactive the action locates the key on the backends; a view never
 * calls a backend, so such a key reads as on an unknown backend.
 */
export async function switchServerAvailable(
  db: DatabaseReader,
  user: Doc<'users'>,
  tier: Doc<'tiers'>,
  sub: Doc<'subscriptions'> | null,
  now: number,
): Promise<boolean> {
  if (!sub) return false;
  const subCaps = capabilitiesOf(sub.backend);
  if (!subCaps.placement && !subCaps.nodePinning) return false;

  const modeId = user.connectionModeId ?? null;
  const source = sub.backendPlacement ?? null;
  const canPlaceBackend = capabilitiesOf(tier.backend).placement && sub.backend === tier.backend;
  const resolver = resolverFor(tier.backend);
  const canPlace = canPlaceBackend && !(await resolver.effectiveGate(db, modeId)).blocked;
  let ownPanelId: string | null = null;
  const ownServer = sub.backendServerId ? await db.get(sub.backendServerId) : null;
  const ownLocation = ownServer?.location ?? null;
  if (canPlaceBackend && ownServer?.isActive && ownServer.backend === tier.backend)
    ownPanelId = ownServer._id;

  if (canPlace) {
    // The action's own resolution (account.switchServer): a bundle key moves
    // its whole group set in the member's country order, and a key whose
    // backup group cannot follow does not move.
    const { placement, fallbackUnresolved } = await resolveIssueTargetIn(db, {
      backend: tier.backend,
      modeId,
      onlyServerId: ownPanelId,
      excludePlacement: source,
      tierId: tier._id,
      forUserId: user._id,
      now,
    });
    if (!fallbackUnresolved && inPlaceMoveProven(source, placement)) return true;
  }

  // Rotating needs a pin to rotate: a key no app has fetched since it was
  // issued or last moved has none, and the action would refuse.
  if (subCaps.nodePinning && source && sub.pinnedNode) {
    const stats = await db
      .query('remnawaveNodeStats')
      .withIndex('by_placement', (q) => q.eq('placement', source))
      .unique();
    if (groupHasOtherNode(stats, now, await otherPinTargetsOf(db, sub))) return true;
  }

  if (canPlace) {
    const target = await resolveIssueTargetIn(db, {
      backend: tier.backend,
      modeId,
      location: ownLocation ?? user.preferredLocation ?? null,
      excludePlacement: source,
      tierId: tier._id,
      forUserId: user._id,
      now,
    });
    if (target.unattributedMultiPanel) return true;
    const targetServer = target.serverId
      ? await db.get(target.serverId as Doc<'backendServers'>['_id'])
      : null;
    if (
      crossPanelMoveProven(source, target, ownPanelId) &&
      sameLocationProven(ownLocation, targetServer?.location)
    )
      return true;
  }
  return false;
}
