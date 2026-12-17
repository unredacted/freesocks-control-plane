/**
 * Agent tokens of the providers whose edges are served by an agent on the
 * node (capability `nodeAgent`: LocalToNet; docs/edges.md § "LocalToNet
 * tunnels"). One per account and origin: made with the origin's first tunnel
 * on the account (the adapter's `create_agent_token` step), kept here because
 * the provider shows its value only then, and shared by every later tunnel of
 * the origin, so an agent started once on the node serves every replacement.
 *
 * The token is a SECRET. `forEdge` hands it to the adapter config inside the
 * provider action only; `agentCommand` builds the node's command for the sealed
 * admin answer, masked unless the operator asks to see it, and a reveal is
 * audited without it. Nothing else reads the table.
 */
import { v } from 'convex/values';
import { internalMutation, internalQuery } from './_generated/server';
import type { Id } from './_generated/dataModel';
import type { MutationCtx, QueryCtx } from './_generated/server';
import { writeAuditLog } from './lib/audit';
import { servedByNodeAgent } from './lib/edges/providers/capabilities';
import { localtonetAgentCommand } from './lib/edges/agentCommand';

async function rowFor(
  ctx: QueryCtx | MutationCtx,
  accountId: Id<'edgeProviderAccounts'>,
  relayId: Id<'relays'>,
) {
  return ctx.db
    .query('edgeAgentTokens')
    .withIndex('by_account_relay', (q) => q.eq('accountId', accountId).eq('relayId', relayId))
    .first();
}

/** The origin's token on the edge's account, for the adapter config (never a view). */
export const forEdge = internalQuery({
  args: { edgeId: v.id('edges'), accountId: v.id('edgeProviderAccounts') },
  handler: async (ctx, a): Promise<{ name: string; token: string } | null> => {
    const edge = await ctx.db.get(a.edgeId);
    if (!edge) return null;
    const row = await rowFor(ctx, a.accountId, edge.relayId);
    return row ? { name: row.name, token: row.token } : null;
  },
});

/**
 * Keep a token the provider has just shown (the ops layer, before the step's
 * outcome leaves the action). A newer one replaces the origin's old one: the
 * old one is gone at the provider (the step makes one only when FCP holds none
 * it can find there), and an agent still on it must be restarted with this.
 */
export const store = internalMutation({
  args: {
    edgeId: v.id('edges'),
    accountId: v.id('edgeProviderAccounts'),
    name: v.string(),
    token: v.string(),
  },
  handler: async (ctx, a) => {
    const edge = await ctx.db.get(a.edgeId);
    if (!edge) return { stored: false as const };
    const row = await rowFor(ctx, a.accountId, edge.relayId);
    const now = Date.now();
    if (row) await ctx.db.patch(row._id, { name: a.name, token: a.token, createdAt: now });
    else
      await ctx.db.insert('edgeAgentTokens', {
        accountId: a.accountId,
        relayId: edge.relayId,
        name: a.name,
        token: a.token,
        createdAt: now,
      });
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'edge.agent_token_made',
      targetType: 'edge',
      targetId: a.edgeId,
      payload: { edgeId: a.edgeId, accountId: a.accountId, name: a.name, replaced: !!row },
    });
    return { stored: true as const };
  },
});

/** What the tunnel dials on the node, as its create recorded it (the ledger's `lb` meta). */
function localTargetOf(resources: Array<{ kind: string; deleteState: string; meta?: string }>) {
  const r = resources.find((x) => x.kind === 'lb' && x.deleteState !== 'confirmed_gone');
  if (!r?.meta) return null;
  try {
    const m = JSON.parse(r.meta) as { localIp?: unknown; localPort?: unknown };
    return typeof m.localIp === 'string' && typeof m.localPort === 'number'
      ? { localIp: m.localIp, localPort: m.localPort }
      : null;
  } catch {
    return null;
  }
}

export type AgentCommandView =
  | { state: 'not_agent' | 'no_tunnel' | 'no_token' }
  | {
      state: 'ready';
      tokenName: string;
      revealed: boolean;
      lines: string[];
      check: string;
      image: string;
      localIp: string;
      localPort: number;
      /** The edge waits for its agent now (`agent_not_connected`). */
      waiting: boolean;
    };

/**
 * The command to run on the edge's node. A mutation only so that a reveal is
 * audited in the same step (the token never is). `not_agent`: the provider
 * needs no agent; `no_tunnel`: nothing made yet tells what to dial;
 * `no_token`: FCP holds no token for the origin on that account.
 */
export const agentCommand = internalMutation({
  args: {
    edgeId: v.id('edges'),
    reveal: v.boolean(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a): Promise<AgentCommandView | null> => {
    const edge = await ctx.db.get(a.edgeId);
    if (!edge) return null;
    if (!servedByNodeAgent(edge.provider) || !edge.accountId) return { state: 'not_agent' };
    const target = localTargetOf(edge.resources);
    if (!target) return { state: 'no_tunnel' };
    const row = await rowFor(ctx, edge.accountId, edge.relayId);
    if (!row) return { state: 'no_token' };
    const cmd = localtonetAgentCommand({
      account: edge.accountId,
      token: row.token,
      ...target,
      masked: !a.reveal,
    });
    if (a.reveal)
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'admin.edge.agent_command_revealed',
        targetType: 'edge',
        targetId: a.edgeId,
        payload: { edgeId: a.edgeId, accountId: edge.accountId, tokenName: row.name },
      });
    return {
      state: 'ready',
      tokenName: row.name,
      revealed: a.reveal,
      lines: cmd.lines,
      check: cmd.check,
      image: cmd.image,
      ...target,
      waiting: edge.status === 'provisioning' && edge.waiting?.code === 'agent_not_connected',
    };
  },
});
