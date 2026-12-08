/**
 * Per-NODE inventory cache (`backendNodeInventory`): one row per backend node per
 * instance, refreshed by the backend-healthcheck cron through the provider's
 * optional `getNodeInventory`. The origin block detector reads a node's live
 * users-online here; the per-PLACEMENT cache (remnawaveNodeStats) cannot
 * isolate one node behind a shared origin mode group. The public load bands
 * read the nodes' CPU load here too (lib/loadBands). Stats only, no secrets.
 */
import { internalAction, internalMutation } from './_generated/server';
import { internal } from './_generated/api';
import { v } from 'convex/values';
import { PROVIDERS, type BackendConfig } from './lib/backends/registry';
import type { NodeInventoryRow } from './lib/backends/types';
import { foldOnline } from './lib/nodeNumbers';

/**
 * The rows as this cache keeps them: the node's Xray version is read live
 * where it matters (edgeRealityClients.ts), never cached here.
 */
export function inventoryRows(nodes: readonly NodeInventoryRow[]) {
  return nodes.map(({ xrayVersion: _xray, ...row }) => row);
}

export const markNodeInventory = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    nodes: v.array(
      v.object({
        nodeUuid: v.string(),
        name: v.string(),
        usersOnline: v.number(),
        online: v.boolean(),
        disabled: v.optional(v.boolean()),
        address: v.optional(v.string()),
        port: v.optional(v.number()),
        countryCode: v.optional(v.string()),
        cpuLoad5: v.optional(v.number()),
        cpuCores: v.optional(v.number()),
        trafficToday: v.optional(v.object({ bytes: v.number(), day: v.string() })),
      }),
    ),
  },
  handler: async (ctx, { backendServerId, nodes }) => {
    const now = Date.now();
    const existing = await ctx.db
      .query('backendNodeInventory')
      .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
      .collect();
    const byUuid = new Map(existing.map((r) => [r.nodeUuid, r]));
    const seen = new Set<string>();
    for (const n of nodes) {
      seen.add(n.nodeUuid);
      const row = {
        backendServerId,
        nodeUuid: n.nodeUuid,
        name: n.name,
        usersOnline: n.usersOnline,
        online: n.online,
        disabled: n.disabled,
        lastStatsAt: now,
        address: n.address,
        port: n.port,
        countryCode: n.countryCode,
        // Absent = this cycle had no CPU report: the patch clears an old one.
        cpuLoad5: n.cpuLoad5,
        cpuCores: n.cpuCores,
      };
      const prev = byUuid.get(n.nodeUuid);
      // The node page's numbers (lib/nodeNumbers.ts): today's traffic (kept
      // through a cycle without a report), and the most users online per half
      // hour over the last day.
      const numbers = {
        trafficToday: n.trafficToday ? { ...n.trafficToday, at: now } : prev?.trafficToday,
        onlineSlots: foldOnline(prev?.onlineSlots, n.usersOnline, now),
      };
      if (prev) await ctx.db.patch(prev._id, { ...row, ...numbers });
      else await ctx.db.insert('backendNodeInventory', { ...row, ...numbers });
    }
    // A node the backend no longer lists is gone (retired/renamed): drop its row so
    // the detector reads "unknown" rather than a frozen snapshot.
    for (const r of existing) if (!seen.has(r.nodeUuid)) await ctx.db.delete(r._id);
    return null;
  },
});

/**
 * Pull the node list from one backend now (Admin → Edges → New origin, "Refresh
 * nodes"). Same provider call as the healthcheck cron; a failure is reported to
 * the caller instead of being swallowed.
 */
export const refreshNodeInventory = internalAction({
  args: { backendServerId: v.id('backendServers') },
  handler: async (ctx, { backendServerId }): Promise<{ nodes: number }> => {
    const server = await ctx.runQuery(internal.backendServers.getById, { id: backendServerId });
    if (!server) throw new Error('backend server not found');
    const provider = PROVIDERS[server.backend];
    if (!provider.getNodeInventory) return { nodes: 0 };
    const nodes = await provider.getNodeInventory(server.config as BackendConfig);
    await ctx.runMutation(internal.backendNodes.markNodeInventory, {
      backendServerId,
      nodes: inventoryRows(nodes),
    });
    return { nodes: nodes.length };
  },
});
