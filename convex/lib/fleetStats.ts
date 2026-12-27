/**
 * The read-only fleet observability one backend instance reports (Remnawave
 * panel stats), cached by the backend-healthcheck cron in `backendServerHealth`
 * so the admin dashboard never makes a live backend call. Shared by the schema
 * and the mutation that stamps it.
 */
import { v } from 'convex/values';
import type { Doc } from '../_generated/dataModel';

export const fleetStatsValidator = v.object({
  onlineNow: v.number(),
  // LEGACY, never read: rows from before `fleetNodeCounts` hold a number of
  // PEOPLE here. Still required by the stored shape, so it is written as 0.
  nodesOnline: v.number(),
  nodesTotal: v.number(),
  distinctCountries: v.number(),
  monthTrafficBytes: v.number(),
  lifetimeTrafficBytes: v.number(),
  panelVersion: v.string(),
});

const { nodesOnline: _legacy, ...reported } = fleetStatsValidator.fields;
/** What a provider reports (`FleetStats`): the stored shape without the legacy field. */
export const reportedFleetStatsValidator = v.object(reported);

/** An inventory row older than this says nothing about now (three missed healthchecks). */
const NODE_FRESH_MS = 30 * 60_000;

/**
 * How many of one backend's nodes are online, from its `backendNodeInventory`
 * rows, counted like the Servers page counts them: a disabled node is off on
 * purpose, so it is in neither number. Null when that is unknown: the node list
 * was never read, or not lately. `listed` is the backend's own node count, which
 * tells a backend with no nodes from one whose list was never read.
 */
export function fleetNodeCounts(
  rows: readonly Pick<Doc<'backendNodeInventory'>, 'online' | 'disabled' | 'lastStatsAt'>[],
  listed: number,
  now: number,
): { online: number; total: number } | null {
  if (rows.length === 0) return listed === 0 ? { online: 0, total: 0 } : null;
  if (rows.some((n) => now - n.lastStatsAt >= NODE_FRESH_MS)) return null;
  const enabled = rows.filter((n) => !n.disabled);
  return { online: enabled.filter((n) => n.online).length, total: enabled.length };
}
