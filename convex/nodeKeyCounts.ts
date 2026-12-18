/**
 * Keys per node: the daily recount of the `stats:nodeKeys` counter
 * (lib/nodeKeyCounts.ts; docs/servers.md "Node numbers").
 *
 * The counter is bumped in the transaction that moves a key's state, backend
 * server, placement or pin, so the per-node numbers are current. This recount
 * rebuilds all of it exactly with the begin -> scan pages -> finish protocol of
 * lib/statusCounters.ts (bounded pages, never a whole-table read; exact under
 * concurrent writes), which heals any missed bump. Daily, and once after every
 * deploy. Numbers only: nothing here returns or logs anything about a key.
 */
import { internalAction, internalMutation } from './_generated/server';
import { internal } from './_generated/api';
import { v } from 'convex/values';
import { runWithCronOutcome } from './cronHeartbeat';
import {
  NODE_KEY_COUNTED_AT_KEY,
  NODE_KEY_COUNTER,
  nodeKeyBuckets,
  type NodeKeyCounts,
} from './lib/nodeKeyCounts';
import {
  beginCounterReconcile,
  finishCounterReconcile,
  scanCounterPage,
} from './lib/statusCounters';

/** Rows per page: judging a key reads nothing beyond its own row. */
const PAGE = 500;

export const beginReconcile = internalMutation({
  args: {},
  handler: async (ctx): Promise<number> => beginCounterReconcile(ctx, NODE_KEY_COUNTER),
});

export const scanPage = internalMutation({
  args: { pageSize: v.optional(v.number()) },
  handler: async (ctx, { pageSize }) =>
    scanCounterPage(
      ctx,
      NODE_KEY_COUNTER,
      (row): NodeKeyCounts => {
        const out: NodeKeyCounts = {};
        for (const b of nodeKeyBuckets(row)) out[b] = 1;
        return out;
      },
      pageSize ?? PAGE,
    ),
});

export const finishReconcile = internalMutation({
  args: { token: v.number() },
  handler: async (ctx, { token }): Promise<boolean> => {
    const applied = await finishCounterReconcile(ctx, NODE_KEY_COUNTER, token);
    if (!applied) return false;
    const value = JSON.stringify({ at: Date.now() });
    const row = await ctx.db
      .query('appState')
      .withIndex('by_key', (q) => q.eq('key', NODE_KEY_COUNTED_AT_KEY))
      .unique();
    if (row) await ctx.db.patch(row._id, { value, updatedAt: Date.now() });
    else
      await ctx.db.insert('appState', {
        key: NODE_KEY_COUNTED_AT_KEY,
        value,
        updatedAt: Date.now(),
      });
    return true;
  },
});

/** Recount every key (idempotent, self-healing). Daily, and once after a deploy. */
export const reconcile = internalAction({
  args: {},
  handler: async (ctx): Promise<{ applied: boolean; rows: number }> =>
    runWithCronOutcome(ctx, 'node-keys-reconcile', async () => {
      const token: number = await ctx.runMutation(internal.nodeKeyCounts.beginReconcile, {});
      let rows = 0;
      for (let i = 0; i < 100_000; i++) {
        const res: { done: boolean; rows: number } = await ctx.runMutation(
          internal.nodeKeyCounts.scanPage,
          {},
        );
        rows += res.rows;
        if (res.done) break;
      }
      const applied: boolean = await ctx.runMutation(internal.nodeKeyCounts.finishReconcile, {
        token,
      });
      if (!applied) console.warn('[node-keys-reconcile] superseded by a newer run; skipped');
      return { applied, rows };
    }),
});
