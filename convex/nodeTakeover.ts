/**
 * Handing an adopted node to the node role (docs/servers.md "Handing an
 * adopted node to the node role"). An adopted node keeps its FCP record and
 * its backend node; from the role's first enrollment on, the role runs its
 * machine like any node it set up (the same setup, the node secret, its
 * firewall, front server and kernel settings, egress).
 *
 *   request (admin) -> `takeover.state = 'awaiting_role'`: the role's
 *     enrollment under the node's name is accepted, and only from the same
 *     machine (nodeIntents.enroll, `takeoverMismatch`).
 *   enroll (role)   -> `enrolled`: `adopted` moves to `takenOver`, same
 *     intent, same backend node, live and serving throughout.
 *   applied (role)  -> `done`.
 *
 * `cancel` withdraws a request the role has not acted on yet.
 */
import { ConvexError, v } from 'convex/values';
import { internalMutation, type MutationCtx } from './_generated/server';
import type { Doc } from './_generated/dataModel';
import { writeAuditLog } from './lib/audit';
import { resolveServerConfig } from './lib/serverConfig';
import { claimKey } from './lib/backend/ops';
import { assertNoPanelClaim } from './backendLedger';
import { usableMachineName } from './nodeIntents';

const refuse = (code: string, message: string): never => {
  throw new ConvexError({ code, message });
};

type Intent = Doc<'panelNodeIntents'>;

async function audit(
  ctx: MutationCtx,
  intent: Intent,
  action: 'servers.node.takeover_requested' | 'servers.node.takeover_cancelled',
  actorAdminId: Doc<'adminUsers'>['_id'] | undefined,
) {
  const server = await ctx.db.get(intent.backendServerId);
  await writeAuditLog(ctx, {
    actorType: 'admin',
    actorId: actorAdminId ?? undefined,
    action,
    targetType: 'panel_node_intent',
    targetId: intent._id,
    payload: { backendSlug: server?.slug ?? '', name: intent.name },
  });
}

/** What the node page shows of a takeover (null: none asked for). */
export function takeoverView(intent: Intent) {
  const t = intent.takeover;
  if (!t) return null;
  return {
    state: t.state,
    machineName: t.machineName,
    requestedAt: new Date(t.requestedAt).toISOString(),
    doneAt: t.doneAt !== undefined ? new Date(t.doneAt).toISOString() : null,
    // What the role's run must report (nodeIntents.takeoverMismatch), so the
    // page's command passes FCP's own values.
    managementAddress: intent.observed.management.address,
    publicV4: intent.observed.publicIps.v4 ?? null,
  };
}

/**
 * Hand an adopted node to the node role. Refused for a node that is not
 * adopted, is being retired, or that a server change (a backend-write op on
 * its row, a rename) holds right now. Asked again while waiting, it takes the
 * new machine name.
 */
export const request = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    machineName: v.string(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    if (!(await resolveServerConfig(ctx.db)).manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    const intent = await ctx.db.get(a.intentId);
    if (!intent) return refuse('not_found', 'No such node');
    if (intent.state === 'retiring' || intent.state === 'retired')
      refuse('servers.node_retiring', 'This node is being retired');
    if (!intent.adopted)
      refuse('servers.node_not_adopted', 'The node role already runs this machine');
    const machineName = usableMachineName(a.machineName);
    if (!machineName)
      refuse('validation', 'The machine name is the inventory host the role runs on');
    if (intent.nodeUuid)
      await assertNoPanelClaim(ctx.db, intent.backendServerId, [claimKey.node(intent.nodeUuid)]);
    const renaming = (
      await ctx.db
        .query('panelNodeRenames')
        .withIndex('by_state', (q) => q.eq('state', 'running'))
        .collect()
    ).some((r) => r.intentId === intent._id);
    if (renaming)
      refuse(
        'servers.node_rename_running',
        'This node is being renamed. Try again once it is done',
      );
    const now = Date.now();
    await ctx.db.patch(intent._id, {
      takeover: {
        state: 'awaiting_role',
        requestedAt: now,
        machineName: machineName!,
        actorAdminId: a.actorAdminId,
      },
      updatedAt: now,
    });
    await audit(ctx, intent, 'servers.node.takeover_requested', a.actorAdminId);
    return takeoverView((await ctx.db.get(intent._id))!);
  },
});

/** Withdraw a takeover the role has not enrolled for yet: the node stays adopted. */
export const cancel = internalMutation({
  args: { intentId: v.id('panelNodeIntents'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, a) => {
    if (!(await resolveServerConfig(ctx.db)).manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    const intent = await ctx.db.get(a.intentId);
    if (!intent) return refuse('not_found', 'No such node');
    if (intent.takeover?.state !== 'awaiting_role')
      refuse('servers.takeover_not_pending', 'This node is not waiting for the node role');
    await ctx.db.patch(intent._id, { takeover: undefined, updatedAt: Date.now() });
    await audit(ctx, intent, 'servers.node.takeover_cancelled', a.actorAdminId);
    return null;
  },
});
