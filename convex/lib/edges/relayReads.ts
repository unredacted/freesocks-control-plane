/**
 * Reads of origins and their delivery bindings that the member delivery path
 * needs, kept apart from `convex/relays.ts` and `convex/relayListeners.ts`
 * so the delivery path does not load those modules' whole graphs on every call
 * (docs/convex-self-hosting.md "Module weight"). Both re-export them.
 */
import type { DatabaseReader, MutationCtx } from '../../_generated/server';
import type { Doc, Id } from '../../_generated/dataModel';
import { currentNodeName } from '../backend/nodeAliases';

type Db = DatabaseReader;
type Listener = Doc<'relayListeners'>;

/** The active binding covering (backend server, node) or the whole server; null = raw delivery. */
export async function deliveryBindingFor(
  db: Db,
  backendServerId: Id<'backendServers'>,
  nodeName: string | undefined,
): Promise<Doc<'edgeDeliveryBindings'> | null> {
  if (nodeName) {
    // A name a renamed node had (a pin not drained yet) is that node's binding.
    for (const name of [nodeName, await currentNodeName(db, backendServerId, nodeName)]) {
      if (!name) continue;
      const byNode = await db
        .query('edgeDeliveryBindings')
        .withIndex('by_server_node', (q) =>
          q.eq('backendServerId', backendServerId).eq('nodeName', name),
        )
        .unique();
      if (byNode && byNode.state === 'active') return byNode;
      if (byNode) break;
    }
  }
  const byServer = await db
    .query('edgeDeliveryBindings')
    .withIndex('by_server_node', (q) =>
      q.eq('backendServerId', backendServerId).eq('nodeName', undefined),
    )
    .unique();
  return byServer && byServer.state === 'active' ? byServer : null;
}

export function todayKey(now = Date.now()): string {
  return new Date(now).toISOString().slice(0, 10);
}

/**
 * The origin behind a subscription's resolved place: the backend node it was
 * pinned to, or the whole backend server. The attribution + render lookup.
 */
export async function relayForBackendNode(
  db: Db,
  backendServerId: Id<'backendServers'>,
  nodeName: string | undefined,
): Promise<Doc<'relays'> | null> {
  if (nodeName) {
    // A name a renamed node had (a pin not drained yet) is that node's origin.
    for (const name of [nodeName, await currentNodeName(db, backendServerId, nodeName)]) {
      if (!name) continue;
      const byNode = await db
        .query('relays')
        .withIndex('by_node', (q) => q.eq('backendServerId', backendServerId).eq('nodeName', name))
        .unique();
      if (byNode) return byNode;
    }
  }
  const rows = await db
    .query('relays')
    .withIndex('by_backend_server', (q) => q.eq('backendServerId', backendServerId))
    .collect();
  return rows.find((r) => r.origin.kind === 'backend-server') ?? null;
}

/** After a pool change: each listener's template edge = its lowest-index published edge. */
export async function refreshTemplateEdges(ctx: MutationCtx, origin: Doc<'relays'>): Promise<void> {
  const listeners = await listenersOf(ctx, origin._id);
  const relay = (await ctx.db.get(origin._id)) ?? origin;
  for (const l of listeners) {
    let pick: Id<'edges'> | undefined;
    for (const edgeId of relay.publishedEdgeIds) {
      if (!edgeId) continue;
      const e = await ctx.db.get(edgeId);
      // A contained address is never the template: the backend's Host (and
      // every raw body) would carry it to everyone.
      if (e && e.listenerId === l._id && e.publication === 'published' && !e.audience?.length) {
        pick = e._id;
        break;
      }
    }
    if ((l.templateEdgeId ?? undefined) !== pick)
      await ctx.db.patch(l._id, { templateEdgeId: pick, updatedAt: Date.now() });
  }
}

export async function listenersOf(
  ctx: { db: DatabaseReader },
  relayId: Id<'relays'>,
): Promise<Listener[]> {
  return ctx.db
    .query('relayListeners')
    .withIndex('by_relay', (q) => q.eq('relayId', relayId))
    .collect();
}
