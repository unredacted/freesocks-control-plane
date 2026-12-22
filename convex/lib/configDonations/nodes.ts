/**
 * Which nodes a donated config may run on (docs/config-donations.md). The
 * admin picks from these; the job asks again before it makes a config and
 * before it hands out a link, so a node that stops qualifying stops at once.
 */
import type { DatabaseReader, QueryCtx } from '../../_generated/server';
import type { Doc } from '../../_generated/dataModel';
import type { DonationNodeReason } from '../../../src/shared/contracts/configDonations';
import { protectionAt } from '../../edgeRender';
import { modeSlug, nodeGateFor } from '../backend/nodeReads';
import { freedomEdgesOnly, freedomHoldOf, withheldReason } from '../edges/freedomDelivery';

export interface DonationPlace {
  reason: DonationNodeReason | null;
  /** The backend group a config of this node goes into. */
  groupUuid: string | null;
  /** The node's own address goes into the link. */
  exposesNode: boolean;
}

export async function donationPlaceOf(
  ctx: { db: DatabaseReader },
  intent: Doc<'panelNodeIntents'>,
  server: Doc<'backendServers'> | null,
): Promise<DonationPlace> {
  const qctx = ctx as { db: QueryCtx['db'] };
  const no = (reason: DonationNodeReason, exposesNode = false): DonationPlace => ({
    reason,
    groupUuid: null,
    exposesNode,
  });
  if (!server || !server.isActive || server.backend !== 'remnawave') return no('server_off');
  if (intent.state !== 'ready') return no('not_ready');
  const setup = await ctx.db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', server._id))
    .unique();
  const mode = setup?.modes.find((m) => m.slug === modeSlug(intent));
  if (!mode) return no('not_ready');
  // Hysteria needs an app that checks the certificate's pin, and FCP cannot
  // tell which app will use a donated config.
  if (mode.shape.transport === 'hysteria') return no('mode_unsupported');
  const fronting = mode.shape.fronting;
  const protection = await protectionAt(qctx, server._id, intent.name);
  const exposesNode = fronting === 'direct' && !protection.bound;
  if (!mode.groupUuid) return no('no_group', exposesNode);
  if (exposesNode) {
    // Freedom modes only through edges, for a donated config as for a member's key.
    const key = {
      backend: server.backend,
      backendPlacement: mode.groupUuid,
      backendServerId: server._id,
    };
    if ((await freedomEdgesOnly(ctx.db)) && (await freedomHoldOf(ctx.db, key, intent.name)))
      return no('needs_edge', true);
  } else if (withheldReason({ protection, enrolled: true, fronting }) !== null) {
    // Without a live edge the link would name the node behind it.
    return no('needs_edge');
  }
  const gate = await nodeGateFor(qctx, server._id, intent.name);
  if (gate.state === 'blocked' || intent.delivery.disposition !== 'live')
    return no('not_live', exposesNode);
  return { reason: null, groupUuid: mode.groupUuid, exposesNode };
}
