/**
 * What the donation job should do next for one platform (pure; the job in
 * convex/configDonations.ts carries it out). The admin sets how many configs
 * to keep live; this decides which go and where new ones are made.
 */
import type { DonationWithdrawReason } from '../../../src/shared/contracts/configDonations';

/** Hourly checks in a row that must find a config out of the pool before it is replaced. */
export const INACTIVE_CHECKS = 2;
/** Configs in a row that failed on a node before nothing more is donated from it. */
export const NODE_FAILURES = 3;

export interface PlanRow {
  id: string;
  nodeId: string;
  state: 'issuing' | 'submitting' | 'live' | 'withdrawing' | 'done' | 'failed';
  createdAt: number;
  /** Hourly checks in a row that found it out of the platform's pool. */
  inactiveChecks: number;
  /** Its traffic cap is used up. */
  outOfTraffic: boolean;
  /** The tier's cap refills by itself. */
  refills: boolean;
  /** The platform once tested it and had it in its pool. */
  passed: boolean;
  withdrawReason?: DonationWithdrawReason;
  deliveries: number;
}

export interface PlanInput {
  /** The platform is switched on and not paused: configs may be made and replaced. */
  open: boolean;
  target: number;
  /** How many more may be donated today. */
  budget: number;
  /** The nodes the admin allows, and whether each can take one now. */
  nodes: { id: string; usable: boolean }[];
  /** Failures before this moment no longer hold a node (the admin said to try again). */
  resumedAt: number;
  rows: PlanRow[];
}

export interface Plan {
  withdraw: { id: string; reason: DonationWithdrawReason }[];
  /** The node of each config to make. */
  create: string[];
  heldNodeIds: string[];
}

const OCCUPIES = new Set<PlanRow['state']>(['issuing', 'submitting', 'live']);

/** Out of the platform's pool for good, as far as FCP can tell. */
export function isDead(r: PlanRow): boolean {
  if (r.state !== 'live' || r.inactiveChecks < INACTIVE_CHECKS) return false;
  // Out of traffic until the cap refills: replacing it would hand out a fresh
  // cap each time one ran out, and the tier's limit would mean nothing.
  return !(r.outOfTraffic && r.refills);
}

/** Whether this config says its node does not work: it never got into the pool. */
function failedOnNode(r: PlanRow): boolean {
  if (r.passed || r.outOfTraffic) return false;
  return isDead(r) || r.withdrawReason === 'dropped' || r.withdrawReason === 'refused';
}

/** The nodes whose newest configs with a verdict all failed. */
export function heldNodes(rows: readonly PlanRow[], resumedAt: number): string[] {
  const byNode = new Map<string, PlanRow[]>();
  for (const r of rows) {
    if (r.createdAt < resumedAt || !(r.passed || failedOnNode(r))) continue;
    byNode.set(r.nodeId, [...(byNode.get(r.nodeId) ?? []), r]);
  }
  const held: string[] = [];
  for (const [id, list] of byNode) {
    const newest = list.sort((a, b) => b.createdAt - a.createdAt).slice(0, NODE_FAILURES);
    if (newest.length === NODE_FAILURES && newest.every(failedOnNode)) held.push(id);
  }
  return held.sort();
}

export function planDonations(input: PlanInput): Plan {
  const { rows, nodes, target } = input;
  const allowed = new Set(nodes.map((n) => n.id));
  const withdraw: Plan['withdraw'] = [];
  const heldNodeIds = heldNodes(rows, input.resumedAt).filter((id) => allowed.has(id));

  // A node the admin took off the list keeps none, whatever else is going on.
  let kept = rows.filter((r) => {
    if (!OCCUPIES.has(r.state)) return false;
    if (allowed.has(r.nodeId)) return true;
    withdraw.push({ id: r.id, reason: 'node_removed' });
    return false;
  });

  // More than asked for: the ones that do the least go first.
  if (kept.length > target) {
    const worstFirst = [...kept].sort(
      (a, b) =>
        Number(isDead(b)) - Number(isDead(a)) ||
        a.deliveries - b.deliveries ||
        b.createdAt - a.createdAt,
    );
    const gone = new Set(worstFirst.slice(0, kept.length - target).map((r) => r.id));
    for (const id of gone) withdraw.push({ id, reason: 'lowered' });
    kept = kept.filter((r) => !gone.has(r.id));
  }

  const takes = nodes.filter((n) => n.usable && !heldNodeIds.includes(n.id));
  if (!input.open || takes.length === 0) return { withdraw, create: [], heldNodeIds };

  // Dead ones leave only as fast as they can be replaced: a node down for an
  // afternoon must not empty the whole pool.
  let budget = Math.max(0, input.budget);
  const missing = Math.min(Math.max(0, target - kept.length), budget);
  budget -= missing;
  const replaced = kept
    .filter(isDead)
    .sort((a, b) => a.createdAt - b.createdAt)
    .slice(0, budget);
  for (const r of replaced) withdraw.push({ id: r.id, reason: 'dropped' });

  const load = new Map(takes.map((n) => [n.id, 0]));
  for (const r of kept)
    if (load.has(r.nodeId) && !replaced.includes(r)) load.set(r.nodeId, load.get(r.nodeId)! + 1);
  const create: string[] = [];
  for (let i = 0; i < missing + replaced.length; i++) {
    // The emptiest node next, in the admin's order when they are level.
    const [id, n] = [...load].reduce((best, cur) => (cur[1] < best[1] ? cur : best));
    load.set(id, n + 1);
    create.push(id);
  }
  return { withdraw, create, heldNodeIds };
}
