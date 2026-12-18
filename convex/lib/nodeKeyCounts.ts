/**
 * Keys per node (docs/servers.md "Node numbers"): a maintained counter, so the
 * Servers pages never read the `subscriptions` table to say how many keys a
 * node carries.
 *
 * A key belongs to a node once its app fetched through FCP and the body was
 * pinned to one node (`subscriptions.pinnedNode`, a node NAME): before the
 * first fetch a key is on no node yet, and it is counted nowhere. Only active
 * keys count. The counter is kept per (backend server, mode group, node) so a
 * node page can split its keys by mode:
 *
 *   `<backendServerId>|<placement>|<nodeName>`   (placement '' when the key has none)
 *
 * COUNTS ONLY: nothing about any key or member is in it. Every write that
 * moves a key's state, backend server, placement or pin bumps it in the same
 * transaction (`bumpNodeKeysForRow`); the daily recount
 * (convex/nodeKeyCounts.ts) rebuilds it exactly with the protocol of
 * lib/statusCounters.ts, which heals any missed bump.
 */
import type { DatabaseReader, MutationCtx } from '../_generated/server';
import type { Doc } from '../_generated/dataModel';
import { applyCounterDeltas, readCounter, type CounterSpec } from './statusCounters';

export const NODE_KEY_COUNTS_KEY = 'stats:nodeKeys';
/** When the last full recount finished (`{ at }`). */
export const NODE_KEY_COUNTED_AT_KEY = 'stats:nodeKeys:countedAt';

export type NodeKeyCounts = Record<string, number>;

/** A bucket: three `|`-separated parts, the server id and the node name never empty. */
const BUCKET = /^[^|]+\|[^|]*\|[^|]+$/;

export const NODE_KEY_COUNTER: CounterSpec<NodeKeyCounts, 'subscriptions'> = {
  key: NODE_KEY_COUNTS_KEY,
  table: 'subscriptions',
  zero: {},
  // Keys were pinned before the counter existed: nothing is known until the
  // first recount, and a bump before it has nothing to add to.
  legacyInitialized: false,
  createOnBump: false,
  dynamicKey: (k) => BUCKET.test(k),
};

type NodeRow = Pick<
  Doc<'subscriptions'>,
  'state' | 'backendServerId' | 'backendPlacement' | 'pinnedNode' | 'bundlePins'
>;

function bucketOf(serverId: string, placement: string, node: string): string | null {
  // A name or placement holding the separator cannot be keyed: not counted.
  if (node.includes('|') || placement.includes('|')) return null;
  const bucket = `${serverId}|${placement}|${node}`;
  return BUCKET.test(bucket) ? bucket : null;
}

/** Where a row is counted for its main pin, from the row alone: null when it is on no node. */
export function nodeKeyBucket(row: NodeRow): string | null {
  if (row.state !== 'active' || !row.backendServerId || !row.pinnedNode) return null;
  return bucketOf(row.backendServerId, row.backendPlacement ?? '', row.pinnedNode);
}

/**
 * Every bucket a row is counted in: its main pin's, and for a key of a bundle
 * mode each other mode's pin (`bundlePins`), since its members may connect
 * through any of them (docs/auto-mode-design.md: a block moves a whole
 * country to the backup at once). Only beside a main pin; each bucket once.
 */
export function nodeKeyBuckets(row: NodeRow): string[] {
  const main = nodeKeyBucket(row);
  if (!main) return [];
  const out = [main];
  for (const p of row.bundlePins ?? []) {
    const b = bucketOf(row.backendServerId!, p.placement, p.node);
    if (b && !out.includes(b)) out.push(b);
  }
  return out;
}

/** One row before and after a write (null: the row is not there). Every write that moves it calls this. */
export async function bumpNodeKeysForRow(
  ctx: MutationCtx,
  before: (NodeRow & { _creationTime: number }) | null,
  after: (NodeRow & { _creationTime: number }) | null,
): Promise<void> {
  const row = before ?? after;
  if (!row) return;
  const delta: NodeKeyCounts = {};
  for (const b of before ? nodeKeyBuckets(before) : []) delta[b] = (delta[b] ?? 0) - 1;
  for (const b of after ? nodeKeyBuckets(after) : []) delta[b] = (delta[b] ?? 0) + 1;
  for (const k of Object.keys(delta)) if (delta[k] === 0) delete delta[k];
  if (Object.keys(delta).length === 0) return;
  await applyCounterDeltas(ctx, NODE_KEY_COUNTER, [{ delta, creationTime: row._creationTime }]);
}

/** One node's keys: the total and per mode group (placement '' = none). */
export interface NodeKeys {
  total: number;
  byGroup: { groupUuid: string; keys: number }[];
}

/**
 * The counter split per node of one backend server, by node name. Null until
 * the first recount finished (the numbers are unknown, never zero).
 */
export function nodeKeysOfServer(
  counts: NodeKeyCounts,
  initialized: boolean,
  backendServerId: string,
): Map<string, NodeKeys> | null {
  if (!initialized) return null;
  const out = new Map<string, NodeKeys>();
  const prefix = `${backendServerId}|`;
  for (const [k, raw] of Object.entries(counts)) {
    if (!k.startsWith(prefix) || !BUCKET.test(k)) continue;
    const n = Math.max(0, raw ?? 0);
    if (n === 0) continue;
    const [, placement, node] = k.split('|') as [string, string, string];
    const cur = out.get(node) ?? { total: 0, byGroup: [] };
    cur.total += n;
    if (placement) cur.byGroup.push({ groupUuid: placement, keys: n });
    out.set(node, cur);
  }
  for (const v of out.values()) v.byGroup.sort((a, b) => b.keys - a.keys);
  return out;
}

export async function readNodeKeys(
  db: DatabaseReader,
  backendServerId: string,
): Promise<{ byNode: Map<string, NodeKeys> | null; countedAt: number | null }> {
  const { counts, initialized } = await readCounter(db, NODE_KEY_COUNTER);
  const row = await db
    .query('appState')
    .withIndex('by_key', (q) => q.eq('key', NODE_KEY_COUNTED_AT_KEY))
    .unique();
  let countedAt: number | null = null;
  try {
    const at = row ? (JSON.parse(row.value) as { at?: unknown }).at : null;
    if (typeof at === 'number' && Number.isFinite(at)) countedAt = at;
  } catch {
    countedAt = null;
  }
  return { byNode: nodeKeysOfServer(counts, initialized, backendServerId), countedAt };
}
