/**
 * The numbers of every node of one backend server (lib/nodeNumbers.ts;
 * docs/servers.md "Node numbers"): what `serverAdmin.tree` puts on each node,
 * so the node page and the Nodes list read them from the endpoint they already
 * call.
 *
 * Bounded reads only: one counter row for the keys, the server's inventory
 * rows (one per node), and per node its check series by index (a handful of
 * addresses times a few countries). Nothing here reads a run or a key.
 */
import { v } from 'convex/values';
import type { Doc, Id } from './_generated/dataModel';
import { internalQuery, type DatabaseReader } from './_generated/server';
import { seriesOfNode } from './checkHistory';
import { originNameOf } from './lib/backend/nodeRename';
import { readNodeKeys } from './lib/nodeKeyCounts';
import {
  cpuView,
  keysView,
  nodeChecksV,
  nodeChecksView,
  nodeNumbersV,
  onlineView,
  trafficView,
  type NodeChecksOut,
  type NodeNumbersOut,
} from './lib/nodeNumbers';

export interface NodeNumbersEntry {
  numbers: NodeNumbersOut;
  checks: NodeChecksOut;
}

/** Per node name: its numbers and check bars. */
export async function nodeNumbersOfServer(
  db: DatabaseReader,
  backendServerId: Id<'backendServers'>,
  nodes: readonly Pick<Doc<'panelNodes'>, 'nodeUuid' | 'name'>[],
  now: number = Date.now(),
): Promise<Map<string, NodeNumbersEntry>> {
  const [keys, inventory] = await Promise.all([
    readNodeKeys(db, backendServerId),
    db
      .query('backendNodeInventory')
      .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
      .collect(),
  ]);
  const invByUuid = new Map(inventory.map((r) => [r.nodeUuid, r]));
  const invByName = new Map(inventory.map((r) => [r.name, r]));
  const out = new Map<string, NodeNumbersEntry>();
  for (const n of nodes) {
    const inv = invByUuid.get(n.nodeUuid) ?? invByName.get(n.name);
    // Check rows carry the node as its origin knows it (lowercased, trimmed).
    const series = await seriesOfNode(db, backendServerId, originNameOf(n.name));
    out.set(n.name, {
      numbers: {
        keys: keysView(keys.byNode?.get(n.name), keys.byNode !== null, keys.countedAt),
        online: onlineView(inv ? inv.usersOnline : null, inv?.onlineSlots, now),
        trafficToday: trafficView(inv?.trafficToday, now),
        cpu: cpuView(inv?.cpuLoad5, inv?.cpuCores),
        statsAt: inv ? new Date(inv.lastStatsAt).toISOString() : null,
      },
      checks: nodeChecksView(series, now),
    });
  }
  return out;
}

/**
 * The same numbers on their own, with the declared shape (the validators the
 * zod contract agrees with). For a caller that wants them without the tree.
 */
export const forServer = internalQuery({
  args: { backendServerId: v.id('backendServers') },
  returns: v.array(
    v.object({
      nodeUuid: v.string(),
      name: v.string(),
      numbers: nodeNumbersV,
      checks: nodeChecksV,
    }),
  ),
  handler: async (ctx, { backendServerId }) => {
    const nodes = await ctx.db
      .query('panelNodes')
      .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
      .collect();
    const by = await nodeNumbersOfServer(ctx.db, backendServerId, nodes);
    return nodes
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((n) => ({ nodeUuid: n.nodeUuid, name: n.name, ...by.get(n.name)! }));
  },
});
