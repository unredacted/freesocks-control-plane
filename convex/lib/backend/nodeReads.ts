/**
 * Reads of a backend's node intents that the member delivery path needs (a
 * node's addresses, its delivery gate, the names withheld from members), kept
 * apart from `convex/nodeIntents.ts` so the delivery path does not load that
 * module's whole graph on every call (docs/convex-self-hosting.md "Module
 * weight"). `nodeIntents.ts` re-exports them.
 */
import type { QueryCtx } from '../../_generated/server';
import type { Doc, Id } from '../../_generated/dataModel';
import { sameAddress } from '../edges/hosts';
import { currentNodeName, formerNamesByName } from './nodeAliases';
import { nodeGateOf, type NodeGate } from './deliveryGate';
import type { IngressMapping } from './ingress';
import { originHostname } from './originDns';

type Intent = Doc<'panelNodeIntents'>;
type Setup = Doc<'panelSetups'>;

/**
 * The mode a node serves. The field is optional in the schema only so a row
 * from the release before modes can be pushed (see schema.ts); such a row has
 * no mode and fails closed wherever one is needed.
 */
export const modeSlug = (intent: { mode?: string }): string => intent.mode ?? '';

export async function intentByName(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
  name: string,
): Promise<Intent | null> {
  const exact = await ctx.db
    .query('panelNodeIntents')
    .withIndex('by_server_name', (q) => q.eq('backendServerId', sid).eq('name', name))
    .unique();
  if (exact) return exact;
  // A name the node had before a rename (the role's inventory, a pin not
  // drained yet) is the same node.
  const current = await currentNodeName(ctx.db, sid, name);
  return current
    ? ctx.db
        .query('panelNodeIntents')
        .withIndex('by_server_name', (q) => q.eq('backendServerId', sid).eq('name', current))
        .unique()
    : null;
}

/** The origin hostname a front node presents, from its settings and the setup's zone. */
export function originHostnameOf(
  intent: Intent,
  setup: Pick<Setup, 'originDns'> | null,
): string | undefined {
  const s = intent.settings;
  if (s.originHostnameSource === 'managed' && setup?.originDns)
    return originHostname(intent.label, setup.originDns.zoneName);
  if (s.originHostnameSource === 'explicit') return s.explicitHostname;
  return undefined;
}

/** What edges dial (never published): the origin hostname of a WebSocket node, else the public v4. */
export function originAddressOf(intent: Intent, hostname: string | undefined): string {
  const s = intent.settings;
  if (s.originAddressOverride) return s.originAddressOverride;
  if (hostname) return hostname;
  return intent.observed.publicIps.v4 ?? intent.observed.management.address;
}

export function ingressOf(intent: Intent, hostname: string | undefined): IngressMapping | null {
  const i = intent.settings.ingress;
  if (!i || !hostname) return null;
  return {
    hostname,
    external: { port: i.externalPort, tls: 'caddy', hostHeader: i.hostHeader },
    internal: i.internal,
  };
}

/**
 * What an enrolled node's edges dial and how its loopback transports are
 * reached (docs/servers.md "Node lifecycle"): the origin address FCP gives
 * the role (never the management address), the declared ingress, and every
 * OTHER address a direct Host could still dial the node at, whatever form the
 * origin takes: its public IPv4 and IPv6, its name, its management address.
 * The setup plan and transport discovery read the node from here, not from
 * the backend's node row. Null for a node FCP does not manage.
 */
export async function enrolledOriginOf(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
  nodeName: string,
): Promise<{
  originAddress: string;
  ingress: IngressMapping | null;
  directAddresses: string[];
  /**
   * The ingress answers a foreign Host header, as `machine_ready` verified for
   * this machine revision (`ingress_verified`). The origin probe's own,
   * stricter reading (a 2xx at `/`) must not overrule what the node proved.
   */
  acceptsAnyHost: boolean;
  /** The connection mode the node serves (its slug). */
  mode: string;
} | null> {
  const intent = await intentByName(ctx, sid, nodeName);
  if (!intent) return null;
  // Whatever state the setup is in: while a change of it runs, edges keep
  // dialing the same name (the zone a node has a name in never changes).
  const setup = await ctx.db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .unique();
  const hostname = originHostnameOf(intent, setup);
  const originAddress = originAddressOf(intent, hostname);
  const others: string[] = [];
  for (const a of [
    hostname,
    intent.observed.publicIps.v4,
    intent.observed.publicIps.v6,
    intent.observed.management.address,
  ])
    if (a && ![originAddress, ...others].some((x) => sameAddress(x, a))) others.push(a);
  const ingressVerified = intent.activation.evidence.some(
    (e) => e.kind === 'ingress_verified' && e.machineRevision === intent.machineRevision,
  );
  return {
    originAddress,
    ingress: ingressOf(intent, hostname),
    directAddresses: others,
    acceptsAnyHost: ingressVerified && intent.settings.ingress?.hostHeader === 'any',
    mode: modeSlug(intent),
  };
}

/**
 * Every address besides its origin that IS the node behind an origin: an
 * enrolled node's other addresses (`enrolledOriginOf`), and the names among
 * its Hosts FCP found to resolve to it, with their answers
 * (`relays.nodeAddresses`). The direct-Host hide, its re-observation and
 * every leak check (member renders, the rehearsal, the restore's raw-body
 * checks) judge "this is the node" by the origin plus this one set.
 */
export async function nodeAddressesOf(
  ctx: { db: QueryCtx['db'] },
  relay: Doc<'relays'>,
): Promise<string[]> {
  const enrolled =
    relay.origin.kind === 'panel-node' && relay.backendServerId
      ? await enrolledOriginOf(ctx, relay.backendServerId, relay.origin.nodeName)
      : null;
  const out: string[] = [];
  for (const a of [...(enrolled?.directAddresses ?? []), ...(relay.nodeAddresses ?? [])])
    if (![relay.originAddress, ...out].some((x) => sameAddress(x, a))) out.push(a);
  return out;
}

/** The gate for one node of one backend (docs/servers.md "Node lifecycle"). */
export async function nodeGateFor(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
  nodeName: string | undefined,
): Promise<NodeGate> {
  const setup = await ctx.db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .unique();
  const gateVersion = setup?.gateVersion ?? 0;
  const intent = nodeName ? await intentByName(ctx, sid, nodeName) : null;
  const runs = intent
    ? await ctx.db
        .query('panelActivationRuns')
        .withIndex('by_intent', (q) => q.eq('intentId', intent._id))
        .collect()
    : [];
  // An unmanaged node is closed only by an open maintenance hold that names it
  // (under its current name, when this is one it had before a rename).
  const heldNames = !intent && nodeName ? await heldNodeNames(ctx, sid) : null;
  const held =
    !!heldNames &&
    !!nodeName &&
    (heldNames.has(nodeName) ||
      heldNames.has((await currentNodeName(ctx.db, sid, nodeName)) ?? nodeName));
  return nodeGateOf(intent, runs, gateVersion, held);
}

/**
 * The unmanaged node names an open maintenance hold of this backend keeps
 * closed. Every member fetch of a node without an intent reads this, so only
 * the open holds are read (released ones stay for the record until retention).
 */
export async function heldNodeNames(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
): Promise<Set<string>> {
  const holds = await ctx.db
    .query('panelMaintenanceHolds')
    .withIndex('by_server_released', (q) => q.eq('backendServerId', sid).eq('released', false))
    .collect();
  return new Set(holds.flatMap((h) => h.heldNodeNames));
}

/** The names of every node of a backend whose gate is closed (the pinner never picks one while another exists). */
export async function blockedNamesOf(
  ctx: { db: QueryCtx['db'] },
  backendServerId: Id<'backendServers'>,
): Promise<string[]> {
  const intents = await ctx.db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
    .collect();
  const held = await heldNodeNames(ctx, backendServerId);
  const blocked = [
    ...intents
      .filter((i) => i.delivery.disposition !== 'live' || !!i.maintenance)
      .map((i) => i.name),
    ...held,
  ];
  // A body whose Hosts still carry a renamed node's old remark names it by
  // its old name: excluded under that name too.
  const formers = await formerNamesByName(ctx.db, backendServerId);
  return [...blocked, ...blocked.flatMap((n) => formers.get(n) ?? [])];
}
