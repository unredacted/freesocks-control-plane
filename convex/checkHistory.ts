/**
 * The 24-hour check history (`checkHistory`; the rule in lib/checkHistory.ts,
 * docs/servers.md "Node numbers"). Each result is folded into its series in the
 * transaction that records it, so a page reads the bars without rescanning
 * any run:
 *
 *   - FCP's own app check of an address: `edgeClientCheck.record`;
 *   - one country's verdict of a probe run: `probes.finishRun` (an edge, or a
 *     node's own origin address at one port).
 *
 * The node and the transport are stamped from the address at each write, so a
 * node's series are one indexed read (`by_node`). A series nothing wrote to for
 * a day has nothing left to show and is swept daily.
 */
import { v } from 'convex/values';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import {
  internalMutation,
  internalQuery,
  type DatabaseReader,
  type MutationCtx,
} from './_generated/server';
import { recordHeartbeat } from './cronHeartbeat';
import {
  CHECK_SLOTS,
  CHECK_SLOT_MS,
  COUNTRY_SERIES_CAP,
  NODE_SERIES_CAP,
  countryHistory,
  foldCheck,
  type CheckResultMark,
} from './lib/checkHistory';

interface CheckScope {
  backendServerId?: Id<'backendServers'>;
  nodeName?: string;
  tag?: string;
}

function nodeOfRelay(relay: Doc<'relays'> | null): CheckScope {
  if (!relay || relay.origin.kind !== 'panel-node') return {};
  return { backendServerId: relay.origin.backendServerId, nodeName: relay.origin.nodeName };
}

/** The node and transport behind an edge. */
export async function scopeOfEdge(db: DatabaseReader, edgeId: Id<'edges'>): Promise<CheckScope> {
  const edge = await db.get(edgeId);
  if (!edge) return {};
  const [relay, listener] = await Promise.all([db.get(edge.relayId), db.get(edge.listenerId)]);
  const tag = listener?.panelBinding?.inboundTag;
  return { ...nodeOfRelay(relay), ...(tag ? { tag } : {}) };
}

/**
 * The node and transport behind a node's own origin address at one port: the
 * listener on that port (TCP first, since a probe connects over TCP). No tag
 * when no listener, or more than one, sits there.
 */
export async function scopeOfOriginPort(
  db: DatabaseReader,
  relayId: Id<'relays'>,
  port: number | undefined,
): Promise<CheckScope> {
  const relay = await db.get(relayId);
  const scope = nodeOfRelay(relay);
  if (!relay || port === undefined) return scope;
  const listeners = (
    await db
      .query('relayListeners')
      .withIndex('by_relay', (q) => q.eq('relayId', relayId))
      .take(64)
  ).filter((l) => l.originPort === port && !l.retired);
  const tcp = listeners.filter((l) => l.transport === 'tcp');
  const pick = tcp.length === 1 ? tcp[0] : listeners.length === 1 ? listeners[0] : undefined;
  const tag = pick?.panelBinding?.inboundTag;
  return { ...scope, ...(tag ? { tag } : {}) };
}

export function seriesKey(a: {
  lane: 'app' | 'probe';
  targetKind: 'edge' | 'relay';
  targetRef: string;
  port?: number;
  country?: string;
}): string {
  return a.lane === 'app'
    ? `app:${a.targetKind}:${a.targetRef}`
    : `probe:${a.targetKind}:${a.targetRef}:${a.port ?? '-'}:${a.country ?? '-'}`;
}

/** Fold one result into its series (created on first use). */
export async function recordCheckResult(
  ctx: MutationCtx,
  a: {
    lane: 'app' | 'probe';
    targetKind: 'edge' | 'relay';
    targetRef: string;
    port?: number;
    country?: string;
    scope: CheckScope;
    mark: CheckResultMark;
    at: number;
  },
): Promise<void> {
  const now = Date.now();
  const series = seriesKey(a);
  const row = await ctx.db
    .query('checkHistory')
    .withIndex('by_series', (q) => q.eq('series', series))
    .first();
  const slots = foldCheck(row?.slots ?? [], a.at, a.mark, now);
  const fields = {
    backendServerId: a.scope.backendServerId,
    nodeName: a.scope.nodeName,
    tag: a.scope.tag,
    slots,
    updatedAt: now,
  };
  if (row) await ctx.db.patch(row._id, fields);
  else
    await ctx.db.insert('checkHistory', {
      series,
      lane: a.lane,
      targetKind: a.targetKind,
      targetRef: a.targetRef,
      ...(a.port !== undefined ? { port: a.port } : {}),
      ...(a.country ? { country: a.country } : {}),
      ...fields,
    });
}

export async function seriesOfNode(
  db: DatabaseReader,
  backendServerId: Id<'backendServers'>,
  nodeName: string,
): Promise<Doc<'checkHistory'>[]> {
  return db
    .query('checkHistory')
    .withIndex('by_node', (q) => q.eq('backendServerId', backendServerId).eq('nodeName', nodeName))
    .take(NODE_SERIES_CAP);
}

/** A series older than the window plus a slot has nothing left to show. */
export const CHECK_HISTORY_KEEP_MS = (CHECK_SLOTS + 1) * CHECK_SLOT_MS;
const SWEEP_PAGE = 500;
const SWEEP_ROUNDS = 50;

/** Daily: delete the series nothing wrote to for a day (bounded pages, chained). */
export const sweep = internalMutation({
  args: { rounds: v.optional(v.number()) },
  handler: async (ctx, { rounds }) => {
    await recordHeartbeat(ctx, 'retention-check-history');
    const cutoff = Date.now() - CHECK_HISTORY_KEEP_MS;
    const rows = await ctx.db
      .query('checkHistory')
      .withIndex('by_updated', (q) => q.lt('updatedAt', cutoff))
      .take(SWEEP_PAGE);
    for (const r of rows) await ctx.db.delete(r._id);
    if (rows.length === SWEEP_PAGE) {
      const n = rounds ?? 0;
      if (n >= SWEEP_ROUNDS)
        console.warn('[retention-check-history] drain cap hit; remainder next run');
      else await ctx.scheduler.runAfter(0, internal.checkHistory.sweep, { rounds: n + 1 });
    }
    return { removed: rows.length };
  },
});

/**
 * The 24-hour bars by country (`GET probes/history`): the Countries tab's
 * cards and the Reachability matrix. One indexed read of the series written in
 * the window, capped (`truncated` says when the cap was hit).
 */
export const byCountry = internalQuery({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const rows = await ctx.db
      .query('checkHistory')
      .withIndex('by_updated', (q) => q.gte('updatedAt', now - CHECK_HISTORY_KEEP_MS))
      .take(COUNTRY_SERIES_CAP + 1);
    const truncated = rows.length > COUNTRY_SERIES_CAP;
    return countryHistory(rows.slice(0, COUNTRY_SERIES_CAP), now, truncated);
  },
});
