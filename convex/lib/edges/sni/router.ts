/**
 * The decisions of a per-name cover-site router (convex/sniRouter.ts), pure
 * and unit-tested: which loopback port it takes, whether a node may bind it,
 * how a through-node check counts, when a conversion is done or reverts, and
 * whether a name may be offered through a front on a network.
 */
import { MAX_PATCH_OPS } from '../../backend/patchOps';
import { ROUTER_PORT_RANGE } from '../../backend/sniRouter';
import { canonicalIp } from '../ip';

// --- the port --------------------------------------------------------------------------------

/**
 * The lowest port of the reserved range nobody uses on the profile (any
 * transport, any other router), and, where `free` is given, one every
 * role-run node reported free. Null: the range is used up.
 */
export function pickRouterPort(
  taken: ReadonlySet<number>,
  free: readonly (readonly number[])[] = [],
): number | null {
  for (let p = ROUTER_PORT_RANGE.min; p <= ROUTER_PORT_RANGE.max; p++)
    if (!taken.has(p) && free.every((f) => f.includes(p))) return p;
  return null;
}

export type NodePortVerdict = 'free' | 'waiting' | 'unverified';

/**
 * Whether one node may bind the router's port. A role-run node must have
 * reported it free on its CURRENT machine revision; an adopted node, or one
 * FCP never enrolled, cannot report: an operator acknowledges it.
 */
export function nodePortVerdict(
  intent:
    | {
        /** An adopted node (any record of its adoption): no role runs it. */
        adopted?: unknown;
        appliedRevision?: number;
        machineRevision: number;
        routerPorts?: { free: number[]; appliedRevision: number };
      }
    | null
    | undefined,
  port: number,
): NodePortVerdict {
  if (!intent || intent.adopted) return 'unverified';
  const r = intent.routerPorts;
  return r &&
    r.appliedRevision === intent.appliedRevision &&
    intent.appliedRevision === intent.machineRevision &&
    r.free.includes(port)
    ? 'free'
    : 'waiting';
}

// --- proof through a node --------------------------------------------------------------------------

/** Failures in a row, over at least this long, retire a name on one node. */
export const RETIRE_AFTER_FAILS = 3;
export const RETIRE_AFTER_MS = 30 * 60_000;
/** Passes in a row that offer a retired name on that node again. */
export const REOFFER_AFTER_PASSES = 2;
/** How often a proven name is checked through each node again. */
export const THROUGH_RECHECK_MS = 15 * 60_000;
/** How often a name still waiting (or failing) is checked. */
export const THROUGH_RETRY_MS = 3 * 60_000;
/** The name a fallback check is recorded under. */
export const FALLBACK_PROOF = '*';

export interface ThroughProof {
  through: 'pending' | 'ok' | 'failed';
  passes: number;
  fails: number;
  firstFailAt?: number;
  retiredAt?: number;
}

/**
 * One through-node result folded into the proof. `retire`: the name is to be
 * taken off this node (it was offered there, and failed often enough for long
 * enough); `reoffer`: a retired name passed enough times to be offered again.
 */
export function foldThrough(
  p: ThroughProof,
  ok: boolean,
  now: number,
): { next: ThroughProof; retire: boolean; reoffer: boolean } {
  if (ok) {
    const passes = p.passes + 1;
    const reoffer = p.retiredAt !== undefined && passes >= REOFFER_AFTER_PASSES;
    const next: ThroughProof = { through: 'ok', passes, fails: 0 };
    if (p.retiredAt !== undefined && !reoffer) next.retiredAt = p.retiredAt;
    return { next, retire: false, reoffer };
  }
  const fails = p.fails + 1;
  const firstFailAt = p.firstFailAt ?? now;
  const retire =
    p.retiredAt === undefined &&
    fails >= RETIRE_AFTER_FAILS &&
    now - firstFailAt >= RETIRE_AFTER_MS;
  return {
    next: {
      through: 'failed',
      passes: 0,
      fails,
      firstFailAt,
      ...(p.retiredAt !== undefined
        ? { retiredAt: p.retiredAt }
        : retire
          ? { retiredAt: now }
          : {}),
    },
    retire,
    reoffer: false,
  };
}

/** Whether a check of this proof is due now. */
export function throughDue(
  p: { through: ThroughProof['through']; checkedAt: number } | null,
  now: number,
): boolean {
  if (!p) return true;
  return now - p.checkedAt >= (p.through === 'ok' ? THROUGH_RECHECK_MS : THROUGH_RETRY_MS);
}

/**
 * Whether a certificate's DNS names cover a host (exact, or one `*.` label).
 * A fallback check passes when the DEFAULT site's names come back for an
 * unlisted name: a correct fallback still mismatches the presented name.
 */
export function certCovers(names: readonly string[], host: string): boolean {
  const h = host.toLowerCase();
  return names.some((n) => {
    const c = n.toLowerCase();
    if (c === h) return true;
    if (!c.startsWith('*.')) return false;
    const rest = h.slice(h.indexOf('.') + 1);
    return h.includes('.') && rest === c.slice(2);
  });
}

// --- conversion ---------------------------------------------------------------------------------

export type ConvertStep =
  | { kind: 'wait' }
  | { kind: 'active' }
  | { kind: 'failed'; code: string }
  | { kind: 'revert'; reason: 'deadline' | 'node_not_back' | 'proof_failed' };

/**
 * Where a conversion stands. Nothing landed (the write was refused): failed,
 * nothing to undo. A node that did not come back after the write, a held name
 * that failed through a node, or the deadline: revert. Every held name proven
 * through and authenticated on every node: active.
 */
export function convertStep(a: {
  now: number;
  deadline: number;
  write: 'writing' | 'landed' | 'refused';
  refusedCode?: string;
  nodesBack: 'yes' | 'pending' | 'no';
  /** Per node: per held name, `ok` (both proofs), `failed` (through failed), or `waiting`. */
  nodes: readonly (readonly ('ok' | 'failed' | 'waiting')[])[];
}): ConvertStep {
  if (a.write === 'refused') return { kind: 'failed', code: a.refusedCode ?? 'refused' };
  if (a.write === 'landed' && a.nodesBack === 'no')
    return { kind: 'revert', reason: 'node_not_back' };
  if (a.write === 'landed' && a.nodes.some((n) => n.includes('failed')))
    return { kind: 'revert', reason: 'proof_failed' };
  if (
    a.write === 'landed' &&
    a.nodesBack === 'yes' &&
    a.nodes.length > 0 &&
    a.nodes.every((n) => n.every((x) => x === 'ok'))
  )
    return { kind: 'active' };
  if (a.now > a.deadline) return { kind: 'revert', reason: 'deadline' };
  return { kind: 'wait' };
}

/**
 * The fallback check of one node as `convertStep` reads it. Only a through-node
 * check proves it: the random name it presents is no member's, so no
 * authenticated check ever covers it.
 */
export function fallbackVerdict(
  p: { through: ThroughProof['through']; fails: number } | undefined,
): 'ok' | 'failed' | 'waiting' {
  if (!p) return 'waiting';
  if (p.through === 'failed' && p.fails >= RETIRE_AFTER_FAILS) return 'failed';
  return p.through === 'ok' ? 'ok' : 'waiting';
}

/** The held names of one node as `convertStep` reads them. */
export function heldVerdicts(
  held: readonly string[],
  proofs: ReadonlyMap<string, { through: ThroughProof['through']; fails: number; auth: boolean }>,
): ('ok' | 'failed' | 'waiting')[] {
  return held.map((n) => {
    const p = proofs.get(n);
    if (!p) return 'waiting';
    // One failure is not a verdict: a name fails a conversion only as it
    // would be retired (several in a row).
    if (p.through === 'failed' && p.fails >= RETIRE_AFTER_FAILS) return 'failed';
    return p.through === 'ok' && p.auth ? 'ok' : 'waiting';
  });
}

// --- coherence ------------------------------------------------------------------------------------

export type Coherence = 'coherent' | 'off_network' | 'unchecked';

/**
 * One name through one front: `coherent` when the name's own site resolves on
 * the front's network, `off_network` when it does not, `unchecked` when either
 * side has no network (absent = anywhere, as for a list today).
 */
export function coherenceOf(
  siteNetworks: readonly string[] | undefined,
  frontNetwork: string | undefined,
): Coherence {
  if (!frontNetwork || !siteNetworks) return 'unchecked';
  return siteNetworks.includes(frontNetwork) ? 'coherent' : 'off_network';
}

/** Whether a name is offered through a front: off-network only once an operator allowed it. */
export function offeredThrough(
  entry: { siteNetworks?: readonly string[]; offNetworkOk?: boolean },
  frontNetwork: string | undefined,
): boolean {
  return (
    entry.offNetworkOk === true || coherenceOf(entry.siteNetworks, frontNetwork) !== 'off_network'
  );
}

/**
 * A router list's name across the fronts its ports are published through
 * (one network per front, undefined = not known): how many fronts, and how
 * many sit on a network its own site does not (none of those offers it unless
 * an operator allowed it off-network). A front or name with no network known
 * is never off.
 */
export function frontsOffNetwork(
  siteNetworks: readonly string[] | undefined,
  frontNetworks: readonly (string | undefined)[],
): { fronts: number; offNetwork: number } {
  return {
    fronts: frontNetworks.length,
    offNetwork: frontNetworks.filter((f) => coherenceOf(siteNetworks, f) === 'off_network').length,
  };
}

const spelled = (a: string): string => canonicalIp(a) ?? a;

/**
 * What a router's written guard owes, now that the addresses are `now`. Writing
 * it restarts Xray on every node of the profile, so only an address the guard
 * LACKS asks for a write (`missing`), and only a node's own asks for one at
 * once (`urgent`). One it still lists after the address left costs nothing: a
 * site is never there, and the next write drops it. Compared, and returned, in
 * an address's one spelling.
 */
export function guardOwed(
  written: readonly string[],
  now: { nodes: readonly string[]; edges: readonly string[] },
): { missing: string[]; urgent: boolean } {
  const has = new Set(written.map(spelled));
  const lacks = (list: readonly string[]) => list.map(spelled).filter((a) => !has.has(a));
  const nodes = lacks(now.nodes);
  const missing = new Set([...nodes, ...lacks(now.edges)]);
  return { missing: [...missing].sort(), urgent: nodes.length > 0 };
}

/**
 * Whether an edge address the guard lacks is written on this pass: in the
 * operator's hour (`edge.sni.router.guardHourUtc`), or at once when a site the
 * router dials answers at it (`dialed`), which is what the guard is there for.
 */
export function guardDue(
  owed: { missing: readonly string[]; urgent: boolean },
  dialed: readonly string[],
  at: { now: number; hourUtc: number },
): boolean {
  if (owed.missing.length === 0) return false;
  if (owed.urgent || new Date(at.now).getUTCHours() === at.hourUtc) return true;
  const missing = new Set(owed.missing);
  return dialed.some((a) => missing.has(spelled(a)));
}

/** The writes a profile's routers need: as few as the backend's operation limit allows. */
export function guardBatches<T>(routers: readonly T[]): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < routers.length; i += MAX_PATCH_OPS)
    out.push(routers.slice(i, i + MAX_PATCH_OPS));
  return out;
}
