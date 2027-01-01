/**
 * A transport's per-name cover-site router (docs/edges.md "A list with a site
 * per name"): its REALITY target points at a loopback router on the node that
 * dials each listed name's own site (lib/backend/sniRouter.ts). Switch
 * `edge.sni.router.enabled`, off by default: off, no convert is accepted; a
 * router already on still runs its checks and can be turned off.
 *
 * Explicit states on the binding (`sniInboundBindings.router`), each reached
 * by its own op, never by a names rollout:
 *
 *   convert    preflight (every node of the profile reported the port free,
 *              or an operator acknowledged the ones that cannot report; every
 *              name members hold is served by its own site; the profile can
 *              carry the block beside egress), then ONE write: the router and
 *              the target. `converting`: the verification members' names
 *              already have is carried over provisionally (audited, only for
 *              those names, until the deadline); FCP proves each of them on
 *              every node, through the node (an unauthenticated handshake
 *              presenting the name gets a certificate valid for it) and
 *              authenticated (FCP's client check). All pass: `active`. Any
 *              node not back after the write, a held name failing through a
 *              node, or the deadline: an automatic revert.
 *   revert     from `converting` at once (no name only the router serves was
 *              ever issued); from `active`, names the original site does not
 *              serve stop being issued and drain first. Then one write: the
 *              target back, the block out. Its rollout row carries the new
 *              scope, so later tests are checked against what the backend holds.
 *
 * While a router is on, the witness of a names rollout proves only that the
 * generation landed: every name is offered on a node after its own
 * through-node check there and its own authenticated check
 * (`sniRouterProofs`). Repeated through failures retire it on that node, with
 * the drain; passes offer it again.
 */
import { ConvexError, v } from 'convex/values';
import {
  internalAction,
  internalMutation,
  internalQuery,
  type MutationCtx,
  type QueryCtx,
} from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { writeAuditLog } from './lib/audit';
import { edgeMs, resolveEdgeConfig } from './lib/edgeConfig';
import { isIpv4Literal, isIpv6Literal } from './lib/edges/ip';
import { parseRealityTarget } from './lib/edges/inboundMapping';
import { bumpEpochAndRefresh } from './lib/edges/relayGuards';
import { ROUTER_UPSTREAM_PORT, routerPortOf, routerTarget } from './lib/backend/sniRouter';
import { listenersOfTransport } from './lib/edges/networkScope';
import {
  FALLBACK_PROOF,
  convertStep,
  fallbackVerdict,
  frontsOffNetwork,
  foldThrough,
  heldVerdicts,
  nodePortVerdict,
  pickRouterPort,
  throughDue,
} from './lib/edges/sni/router';
import { resolveSniConfig } from './lib/sniConfig';
import { retireNamesOnListener } from './relayListeners';
import { testAddress } from './sniAutoConfirm';
import { beginRollout, boundListeners } from './sniRollouts';

const refuse = (code: string, message: string, data: Record<string, unknown> = {}): never => {
  throw new ConvexError({ code, message, ...data });
};
const actor = { actorAdminId: v.optional(v.id('adminUsers')) };

/** How long a conversion has to prove every held name on every node. */
export const CONVERT_DEADLINE_MS = 30 * 60_000;
/** How often a conversion or a revert looks at itself. */
const ADVANCE_EVERY_MS = 60_000;
/** Through-node checks one run makes (two handshakes a second at most). */
export const CHECKS_PER_RUN = 40;

type Db = QueryCtx['db'];

async function cachedProfile(db: Db, b: Doc<'sniInboundBindings'>) {
  return db
    .query('panelProfiles')
    .withIndex('by_server_uuid', (q) =>
      q.eq('backendServerId', b.backendServerId).eq('profileUuid', b.profileUuid),
    )
    .unique();
}

/** The enabled nodes serving the binding's profile (a router binds on every one of them). */
async function profileNodes(db: Db, b: Doc<'sniInboundBindings'>) {
  return (
    await db
      .query('panelNodes')
      .withIndex('by_server', (q) => q.eq('backendServerId', b.backendServerId))
      .collect()
  ).filter((n) => !n.isDisabled && n.configProfileUuid === b.profileUuid);
}

async function audit(
  ctx: MutationCtx,
  action: string,
  b: Doc<'sniInboundBindings'>,
  payload: Record<string, unknown>,
  actorAdminId?: Id<'adminUsers'>,
) {
  await writeAuditLog(ctx, {
    ...(actorAdminId
      ? { actorType: 'admin' as const, actorId: actorAdminId }
      : { actorType: 'system' as const }),
    action,
    targetType: 'sni_binding',
    targetId: b._id,
    payload: { inboundTag: b.inboundTag, ...payload },
  });
}

/** Names handed out now on any listener of the binding (what members hold). */
async function heldNamesOf(db: Db, b: Doc<'sniInboundBindings'>): Promise<string[]> {
  const out = new Set<string>();
  for (const { listener } of await boundListeners({ db } as never, b))
    for (const n of listener.tlsNames ?? []) if (n.status === 'active') out.add(n.name);
  return [...out].sort();
}

// --- front coherence ---------------------------------------------------------------------------------

/**
 * The network of every front a transport is published through (one entry per
 * published, active edge of its listeners; undefined = its location has none):
 * what a name's own site is compared with (lib/edges/sni/router.ts `coherenceOf`).
 */
export async function frontNetworksOf(
  db: Db,
  backendServerId: Id<'backendServers'>,
  inboundUuid: string,
): Promise<(string | undefined)[]> {
  const out: (string | undefined)[] = [];
  const locations = new Map<string, Doc<'edgeLocations'> | null>();
  for (const l of await listenersOfTransport(db, backendServerId, inboundUuid))
    for (const e of await db
      .query('edges')
      .withIndex('by_relay_status', (q) => q.eq('relayId', l.relayId).eq('status', 'active'))
      .collect()) {
      if (e.listenerId !== l._id || e.publication !== 'published') continue;
      const at = e.locationId as string | undefined;
      if (at && !locations.has(at)) locations.set(at, await db.get(e.locationId!));
      out.push(at ? (locations.get(at)?.networkId as string | undefined) : undefined);
    }
  return out;
}

// --- guard addresses ------------------------------------------------------------------------------

/**
 * Where a node of the profile can be reached, for the router's guard (a
 * listed name resolving to a node must never loop back into it): every
 * address the backend and the role know for those nodes, and every address of
 * the backend's edges. Hostnames are resolved by the Node action
 * (sniRouterChecks.guardAddresses).
 */
export const guardSources = internalQuery({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    const literals = new Set<string>();
    const hostnames = new Set<string>();
    const edges = new Set<string>();
    const add = (a: string | null | undefined) => {
      const x = (a ?? '').trim().replace(/^\[|\]$/g, '');
      if (!x) return;
      if (isIpv4Literal(x) || isIpv6Literal(x)) literals.add(x);
      else if (/^[A-Za-z0-9.-]{1,253}$/.test(x)) hostnames.add(x.toLowerCase());
    };
    const addEdge = (a: string | null | undefined) => {
      const x = (a ?? '').trim().replace(/^\[|\]$/g, '');
      if (isIpv4Literal(x) || isIpv6Literal(x)) edges.add(x);
    };
    const nodes = await profileNodes(ctx.db, b);
    for (const n of nodes) add(n.address);
    const intents = await ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server', (q) => q.eq('backendServerId', b.backendServerId))
      .collect();
    const names = new Set(nodes.map((n) => n.name));
    for (const i of intents) {
      if (!names.has(i.name) && !nodes.some((n) => n.nodeUuid === i.nodeUuid)) continue;
      add(i.observed?.publicIps?.v4);
      add(i.observed?.publicIps?.v6);
      add(i.observed?.management?.address);
    }
    for (const relay of await ctx.db
      .query('relays')
      .withIndex('by_backend_server', (q) => q.eq('backendServerId', b.backendServerId))
      .collect())
      for (const e of await ctx.db
        .query('edges')
        .withIndex('by_relay_status', (q) => q.eq('relayId', relay._id))
        .collect()) {
        addEdge(e.addresses.v4);
        addEdge(e.addresses.v6);
      }
    return {
      /** The nodes' own, apart from the edges': only these are written at once. */
      nodes: { literals: [...literals].sort(), hostnames: [...hostnames].sort() },
      edges: [...edges].sort(),
    };
  },
});

// --- convert ---------------------------------------------------------------------------------------

/** Everything a convert checks before it writes, and what it would write. */
export const convertPlan = internalQuery({
  args: { bindingId: v.id('sniInboundBindings'), acknowledgeUnverified: v.optional(v.boolean()) },
  handler: async (ctx, { bindingId, acknowledgeUnverified }) => {
    const cfg = await resolveSniConfig(ctx.db);
    if (!cfg.enabled || !cfg.routerEnabled)
      refuse('edge.sni.router_disabled', 'Cover-site routers are switched off');
    const b = await ctx.db.get(bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    if (b.router) refuse('conflict', 'This transport already has its router');
    const family = await ctx.db.get(b.familyId);
    if (!family || !family.enabled) return refuse('edge.sni.disabled', 'This list is switched off');
    if (family.target.kind !== 'sni-router')
      refuse('edge.sni.not_router_list', 'This list has one cover site. It needs no router');
    const profile = await cachedProfile(ctx.db, b);
    const inbound = profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid);
    if (!profile || !inbound?.reality)
      return refuse(
        'servers.unknown_inbound',
        'The transport is not on the backend. Refresh Servers',
      );
    const current = inbound.reality.target ?? '';
    const t = parseRealityTarget(current);
    // The router's default site is the list's own; the transport must use it
    // now, so the listener's site (what a prober sees off the list) stays the same.
    if (
      !t ||
      t.address.toLowerCase() !== family.target.address.toLowerCase() ||
      t.port !== family.target.port
    )
      refuse(
        'edge.sni.target_mismatch',
        "The transport forwards to another site than this list's default",
      );
    // Every name members hold must be served by its OWN site (it qualified by
    // being dialled itself), or a prober presenting it would see a mismatch.
    const held = await heldNamesOf(ctx.db, b);
    const rows = await ctx.db
      .query('sniNames')
      .withIndex('by_family_seq', (q) => q.eq('familyId', family._id))
      .collect();
    const ok = new Set(
      rows
        .filter((n) => n.status === 'active' && n.qualification.state === 'ok')
        .map((n) => n.name),
    );
    const unserved = held.filter((n) => !ok.has(n));
    if (unserved.length)
      refuse(
        'edge.sni.router_held_unserved',
        'Some names members hold are not proven on their own site',
        {
          count: unserved.length,
        },
      );
    // Under a router each name is offered through a front only where its own
    // site lives on the front's network, unless allowed off-network: a name
    // members hold that would stop being offered is the operator's call first.
    const fronts = await frontNetworksOf(ctx.db, b.backendServerId, b.inboundUuid);
    const offNetwork = rows.filter(
      (n) =>
        held.includes(n.name) &&
        !n.networkOverride &&
        frontsOffNetwork(
          n.qualification.networks?.map((x) => x as string),
          fronts,
        ).offNetwork > 0,
    );
    if (offNetwork.length)
      refuse(
        'edge.sni.router_held_off_network',
        'Some names members hold live on another network than a front of this port. Allow them off-network first, or members lose them there',
        { count: offNetwork.length },
      );
    const names = inbound.reality.serverNames;
    if (names.length === 0) refuse('validation', 'The transport lists no names');
    // Every proof (through the node, the fallback, FCP's client check) runs
    // through a fronted address of the port: a port nothing fronts could never
    // go active, and would only revert at the deadline.
    if (
      !(await boundListeners({ db: ctx.db } as never, b)).some(({ listener }) => listener.deployed)
    )
      refuse(
        'edge.sni.router_unfronted',
        'Nothing fronts this port, so the router cannot be proven. Front a node behind it first',
      );
    // The port: free on the profile (every transport and every other router),
    // and reported free by every role-run node; the others acknowledged.
    const taken = new Set<number>();
    for (const i of profile.inbounds) if (typeof i.port === 'number') taken.add(i.port);
    for (const other of await ctx.db.query('sniInboundBindings').collect())
      if (other.router && other.profileUuid === b.profileUuid) taken.add(other.router.port);
    const nodes = await profileNodes(ctx.db, b);
    if (nodes.length === 0) refuse('edge.sni.router_no_nodes', 'No node serves this profile');
    const intents = await ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server', (q) => q.eq('backendServerId', b.backendServerId))
      .collect();
    const intentOf = (n: Doc<'panelNodes'>) =>
      intents.find((i) => i.nodeUuid === n.nodeUuid && i.state !== 'retired') ?? null;
    const reports = nodes
      .map((n) => intentOf(n))
      .filter((i): i is Doc<'panelNodeIntents'> => !!i && !i.adopted && !!i.routerPorts)
      .map((i) => i.routerPorts!.free);
    const port = pickRouterPort(taken, reports);
    if (port === null)
      return refuse('edge.sni.router_no_port', 'No router port is free on every node');
    const verdicts = nodes.map((n) => ({ node: n, verdict: nodePortVerdict(intentOf(n), port) }));
    const waiting = verdicts.filter((x) => x.verdict === 'waiting').map((x) => x.node.name);
    if (waiting.length)
      refuse(
        'edge.sni.router_port_unreported',
        'Some nodes have not reported the port free. Run the node role there',
        {
          nodes: waiting,
        },
      );
    const unverified = verdicts.filter((x) => x.verdict === 'unverified');
    if (unverified.length && !acknowledgeUnverified)
      refuse('edge.sni.router_unverified_nodes', 'Some nodes cannot report the port free', {
        nodes: unverified.map((x) => x.node.name),
      });
    return {
      backendServerId: b.backendServerId,
      profileUuid: b.profileUuid,
      inboundTag: b.inboundTag,
      generation: b.generation + 1,
      port,
      defaultHost: family.target.address,
      defaultPort: family.target.port,
      originalTarget: current,
      names,
      held,
      acknowledgedNodes: unverified.map((x) => x.node.nodeUuid),
    };
  },
});

/** Record the convert before its write is sent: the router's pieces are FCP's from here on. */
export const beginConvert = internalMutation({
  args: {
    bindingId: v.id('sniInboundBindings'),
    generation: v.number(),
    port: v.number(),
    originalTarget: v.string(),
    names: v.array(v.string()),
    held: v.array(v.string()),
    acknowledgedNodes: v.array(v.string()),
    expectedToken: v.string(),
    expectedScope: v.optional(v.string()),
    opId: v.id('panelOps'),
    guard: v.array(v.string()),
    ...actor,
  },
  handler: async (ctx, a) => {
    const b = await ctx.db.get(a.bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    if (b.router) refuse('conflict', 'This transport already has its router');
    // Every proof is of THIS router: nothing from an earlier one counts.
    await dropProofs(ctx, b._id);
    const rolloutId = await beginRollout(ctx, {
      bindingId: b._id,
      generation: a.generation,
      names: a.names,
      added: [],
      removed: [],
      expectedToken: a.expectedToken,
      expectedScope: a.expectedScope,
      opId: a.opId,
      kind: 'router_on',
    });
    const now = Date.now();
    const deadline = now + CONVERT_DEADLINE_MS;
    await ctx.db.patch(b._id, {
      router: {
        state: 'converting',
        port: a.port,
        upstreamPort: ROUTER_UPSTREAM_PORT,
        originalTarget: a.originalTarget,
        written: true,
        heldNames: a.held,
        startedAt: now,
        deadline,
        opId: a.opId,
        rolloutId,
        acknowledgedNodes: a.acknowledgedNodes,
        guard: [...a.guard].sort(),
        updatedAt: now,
      },
      updatedAt: now,
    });
    await audit(
      ctx,
      'edge.sni.router.convert',
      b,
      { port: a.port, held: a.held.length, acknowledgedUnverified: a.acknowledgedNodes.length },
      a.actorAdminId,
    );
    // The provisional carry-over: the names members hold keep the verification
    // they have while every node proves them through the router, until the
    // deadline. The listener's site (the default cover site) does not move.
    await audit(ctx, 'edge.sni.router.carryover', b, { held: a.held.length, deadline });
    return { rolloutId };
  },
});

/**
 * Turn a transport's router on: preflight, one write (the router and the
 * target), then `converting` until every node proved every held name.
 */
export const convert = internalAction({
  args: {
    bindingId: v.id('sniInboundBindings'),
    acknowledgeUnverified: v.optional(v.boolean()),
    ...actor,
  },
  handler: async (ctx, a): Promise<{ state: 'converting'; port: number }> => {
    const p = await ctx.runQuery(internal.sniRouter.convertPlan, {
      bindingId: a.bindingId,
      acknowledgeUnverified: a.acknowledgeUnverified,
    });
    const guardAddresses = await ctx.runAction(internal.sniRouterChecks.guardAddresses, {
      bindingId: a.bindingId,
    });
    const ops = [
      {
        op: 'setSniRouter' as const,
        inboundTag: p.inboundTag,
        target: routerTarget(p.port),
        names: p.names,
        router: {
          port: p.port,
          upstreamPort: ROUTER_UPSTREAM_PORT,
          defaultHost: p.defaultHost,
          defaultPort: p.defaultPort,
          names: p.names,
          guardAddresses,
        },
        // Pieces already under these names are an operator's: refused.
        owned: false,
      },
    ];
    // The preview applies the block to the live profile: a profile that
    // cannot carry it beside its egress block refuses here, before any claim.
    const preview = await ctx.runAction(internal.backendWrites.previewProfilePatch, {
      backendServerId: p.backendServerId,
      profileUuid: p.profileUuid,
      ops,
    });
    if (!preview.changed || preview.expectedToken === null)
      refuse('validation', 'The profile would not change');
    const { opId } = await ctx.runMutation(internal.backendWrites.requestProfilePatch, {
      backendServerId: p.backendServerId,
      profileUuid: p.profileUuid,
      ops,
      baseToken: preview.baseToken,
      expectedToken: preview.expectedToken,
      inboundUuids: preview.inboundUuids,
      sniRollout: true,
      actorAdminId: a.actorAdminId,
    });
    const { rolloutId } = await ctx.runMutation(internal.sniRouter.beginConvert, {
      bindingId: a.bindingId,
      generation: p.generation,
      port: p.port,
      originalTarget: p.originalTarget,
      names: p.names,
      held: p.held,
      acknowledgedNodes: p.acknowledgedNodes,
      expectedToken: preview.expectedToken!,
      expectedScope: preview.expectedScopes?.[p.inboundTag],
      opId,
      guard: guardAddresses,
      actorAdminId: a.actorAdminId,
    });
    await ctx.runAction(internal.backendWrites.run, { opId });
    await ctx.runMutation(internal.sniRollouts.sync, { rolloutId });
    await ctx.runMutation(internal.sniRouter.advance, { bindingId: a.bindingId });
    await ctx.scheduler.runAfter(0, internal.sniRouterChecks.run, {});
    return { state: 'converting', port: p.port };
  },
});

// --- the state machine ----------------------------------------------------------------------------

/** Whether every node of the profile came back after the write (the ledger's node tracking). */
async function nodesBackAfter(
  db: Db,
  b: Doc<'sniInboundBindings'>,
  op: Doc<'panelOps'> | null,
): Promise<'yes' | 'pending' | 'no'> {
  if (!op) return 'pending';
  if (op.asyncEffect === 'unresolved') return 'no';
  const sentAt = op.sentAt ?? op.createdAt;
  // A node the backend saw offline after the write did not come back (a
  // failed bind stops its Xray).
  for (const n of await profileNodes(db, b)) if (!n.online && n.observedAt > sentAt) return 'no';
  return op.asyncEffect === 'pending' ? 'pending' : 'yes';
}

/** The proofs of one listener, by name. */
async function proofsOf(
  db: Db,
  bindingId: Id<'sniInboundBindings'>,
  listenerId: Id<'relayListeners'>,
) {
  const rows = await db
    .query('sniRouterProofs')
    .withIndex('by_binding_listener_name', (q) =>
      q.eq('bindingId', bindingId).eq('listenerId', listenerId),
    )
    .collect();
  return new Map(rows.map((r) => [r.name, r]));
}

/** Forget every proof of a binding's router: a new conversion proves itself afresh. */
async function dropProofs(ctx: MutationCtx, bindingId: Id<'sniInboundBindings'>) {
  for (const p of await ctx.db
    .query('sniRouterProofs')
    .withIndex('by_binding', (q) => q.eq('bindingId', bindingId))
    .collect())
    await ctx.db.delete(p._id);
}

/** The router is gone (failed, or turned off): its state and its proofs. */
async function clearRouterState(ctx: MutationCtx, b: Doc<'sniInboundBindings'>) {
  await ctx.db.patch(b._id, { router: undefined, updatedAt: Date.now() });
  await dropProofs(ctx, b._id);
}

/**
 * Router-only names a node still offers (active) or that are still draining
 * there: the revert's write waits for none. Active ones are retired again
 * (one skipped earlier: an origin being rotated, or a node's last name).
 */
async function routerOnlyHeld(ctx: MutationCtx, b: Doc<'sniInboundBindings'>, now: number) {
  const only = new Set(b.router?.routerOnly ?? []);
  let offered = 0;
  let draining = 0;
  if (only.size === 0) return { offered, draining };
  for (const { listener } of await boundListeners(ctx, b)) {
    const active = (listener.tlsNames ?? [])
      .filter((n) => n.status === 'active' && only.has(n.name))
      .map((n) => n.name);
    if (active.length) {
      const retired = await retireNamesOnListener(ctx, listener._id, active);
      offered += active.length - retired;
      if (retired) draining += retired;
    }
    for (const n of listener.tlsNames ?? [])
      if (n.status !== 'active' && only.has(n.name) && (n.drainUntil ?? 0) > now) draining++;
  }
  return { offered, draining };
}

/**
 * Look at a convert or a revert and take the next step. Scheduled every minute
 * while one runs, and from the `sni-router` cron.
 */
export const advance = internalMutation({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b?.router) return { state: null };
    const router = b.router;
    const now = Date.now();
    const rollout = router.rolloutId ? await ctx.db.get(router.rolloutId) : null;
    const op = router.opId ? await ctx.db.get(router.opId) : null;
    const again = () =>
      ctx.scheduler.runAfter(ADVANCE_EVERY_MS, internal.sniRouter.advance, { bindingId });

    if (router.state === 'converting') {
      const write =
        rollout?.phase === 'failed'
          ? 'refused'
          : rollout?.phase === 'panel_confirmed'
            ? 'landed'
            : 'writing';
      const nodes: ('ok' | 'failed' | 'waiting')[][] = [];
      for (const { listener } of await boundListeners(ctx, b)) {
        const active = new Set(
          (listener.tlsNames ?? []).filter((n) => n.status === 'active').map((n) => n.name),
        );
        const held = router.heldNames.filter((n) => active.has(n));
        // The fallback (a name off the list gets the default site) is proven
        // on every node too: a router that only serves its listed names is broken.
        const proofs = await proofsOf(ctx.db, b._id, listener._id);
        nodes.push([...heldVerdicts(held, proofs), fallbackVerdict(proofs.get(FALLBACK_PROOF))]);
      }
      const step = convertStep({
        now,
        deadline: router.deadline,
        write,
        refusedCode: rollout?.errorCode,
        nodesBack: write === 'landed' ? await nodesBackAfter(ctx.db, b, op) : 'pending',
        nodes,
      });
      if (step.kind === 'failed') {
        // Nothing landed: nothing to undo, and nothing of it is FCP's any more.
        await clearRouterState(ctx, b);
        await audit(ctx, 'edge.sni.router.failed', b, { code: step.code });
        return { state: null };
      }
      if (step.kind === 'active') {
        await ctx.db.patch(b._id, { router: { ...router, state: 'active', updatedAt: now } });
        await audit(ctx, 'edge.sni.router.active', b, { held: router.heldNames.length });
        return { state: 'active' };
      }
      if (step.kind === 'revert') {
        await startRevert(ctx, b, step.reason, []);
        await again();
        return { state: 'reverting' };
      }
      await again();
      return { state: 'converting' };
    }

    if (router.state === 'reverting') {
      // The revert's own write landed: the router is gone.
      if (rollout?.kind === 'router_off' && rollout.phase === 'panel_confirmed') {
        await clearRouterState(ctx, b);
        await audit(ctx, 'edge.sni.router.off', b, { reason: router.revertReason ?? 'operator' });
        return { state: null };
      }
      if (rollout?.kind === 'router_off' && rollout.phase === 'writing') {
        await again();
        return { state: 'reverting' };
      }
      // Not written yet (or the write failed): once no node offers a name only
      // the router serves, and its drain is over. Until then the router stays:
      // a prober presenting such a name would get the original site's answer.
      const held = await routerOnlyHeld(ctx, b, now);
      if (held.offered > 0 || held.draining > 0) {
        await again();
        return { state: 'reverting', waiting: held };
      }
      if (router.drainUntil === undefined || now >= router.drainUntil)
        await ctx.scheduler.runAfter(0, internal.sniRouter.revertWrite, { bindingId });
      await again();
      return { state: 'reverting' };
    }
    return { state: router.state };
  },
});

/**
 * Enter `reverting`. From `converting` the write follows at once: no name only
 * the router serves was issued (names rollouts wait for a conversion). From
 * `active`, `routerOnly` (names the original site does not serve) stop being
 * issued on every node and drain first.
 */
async function startRevert(
  ctx: MutationCtx,
  b: Doc<'sniInboundBindings'>,
  reason: string,
  routerOnly: readonly string[],
  actorAdminId?: Id<'adminUsers'>,
) {
  const router = b.router!;
  const now = Date.now();
  let drainUntil = now;
  let retired = 0;
  if (router.state === 'active' && routerOnly.length) {
    for (const { listener } of await boundListeners(ctx, b))
      retired += await retireNamesOnListener(ctx, listener._id, routerOnly);
    drainUntil = now + edgeMs.sniDrain(await resolveEdgeConfig(ctx.db));
  }
  await ctx.db.patch(b._id, {
    router: {
      ...router,
      state: 'reverting',
      revertReason: reason,
      drainUntil,
      ...(router.state === 'active' && routerOnly.length ? { routerOnly: [...routerOnly] } : {}),
      updatedAt: now,
    },
    updatedAt: now,
  });
  await audit(
    ctx,
    'edge.sni.router.revert',
    b,
    { reason, routerOnly: routerOnly.length, retired },
    actorAdminId,
  );
}

export const beginRevert = internalMutation({
  args: {
    bindingId: v.id('sniInboundBindings'),
    reason: v.string(),
    routerOnly: v.array(v.string()),
    ...actor,
  },
  handler: async (ctx, a) => {
    const b = await ctx.db.get(a.bindingId);
    if (!b?.router) return refuse('not_found', 'This transport has no router');
    if (b.router.state === 'reverting') return { state: 'reverting' as const };
    await startRevert(ctx, b, a.reason, a.routerOnly, a.actorAdminId);
    await ctx.scheduler.runAfter(0, internal.sniRouter.advance, { bindingId: b._id });
    return { state: 'reverting' as const };
  },
});

/** What a revert needs to know first: the names handed out now, and the original site. */
export const revertPlan = internalQuery({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b?.router) return refuse('not_found', 'This transport has no router');
    return {
      state: b.router.state,
      originalTarget: b.router.originalTarget,
      held: await heldNamesOf(ctx.db, b),
    };
  },
});

/**
 * Turn a transport's router off (an operator's ask, or an automatic revert
 * from `active`): names the original site does not serve, re-checked against
 * it now, stop being issued and drain; then the write.
 */
export const revert = internalAction({
  args: { bindingId: v.id('sniInboundBindings'), reason: v.optional(v.string()), ...actor },
  handler: async (ctx, a): Promise<{ state: 'reverting' }> => {
    const p = await ctx.runQuery(internal.sniRouter.revertPlan, { bindingId: a.bindingId });
    let routerOnly: string[] = [];
    if (p.state === 'active') {
      const served = await ctx.runAction(internal.sniRouterChecks.servedBy, {
        target: p.originalTarget,
        names: p.held,
      });
      routerOnly = p.held.filter((n) => !served.includes(n));
    }
    return ctx.runMutation(internal.sniRouter.beginRevert, {
      bindingId: a.bindingId,
      reason: a.reason ?? 'operator',
      routerOnly,
      actorAdminId: a.actorAdminId,
    });
  },
});

/** What the revert's write sends: the names on the backend now, the original target. */
export const revertWritePlan = internalQuery({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b?.router || b.router.state !== 'reverting') return null;
    const rollout = b.router.rolloutId ? await ctx.db.get(b.router.rolloutId) : null;
    // A write of this router still settling (the convert's, or an earlier
    // revert's) holds the profile: the revert waits for it.
    if (rollout?.phase === 'writing') return null;
    // Never while a node still offers, or drains, a name only the router serves.
    const only = new Set(b.router.routerOnly ?? []);
    const now = Date.now();
    if (only.size)
      for (const { listener } of await boundListeners(ctx as never, b))
        if (
          (listener.tlsNames ?? []).some(
            (n) => only.has(n.name) && (n.status === 'active' || (n.drainUntil ?? 0) > now),
          )
        )
          return null;
    const profile = await cachedProfile(ctx.db, b);
    const inbound = profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid);
    if (!inbound?.reality) return null;
    return {
      backendServerId: b.backendServerId,
      profileUuid: b.profileUuid,
      inboundTag: b.inboundTag,
      generation: b.generation + 1,
      names: inbound.reality.serverNames,
      originalTarget: b.router.originalTarget,
      // Only a target that is still the router's is put back.
      routed: routerPortOf(inbound.reality.target) !== null,
    };
  },
});

export const recordRevertWrite = internalMutation({
  args: {
    bindingId: v.id('sniInboundBindings'),
    generation: v.number(),
    names: v.array(v.string()),
    expectedToken: v.string(),
    expectedScope: v.optional(v.string()),
    opId: v.id('panelOps'),
  },
  handler: async (ctx, a) => {
    const b = await ctx.db.get(a.bindingId);
    if (!b?.router) return refuse('not_found', 'This transport has no router');
    const rolloutId = await beginRollout(ctx, {
      bindingId: b._id,
      generation: a.generation,
      names: a.names,
      added: [],
      removed: [],
      expectedToken: a.expectedToken,
      expectedScope: a.expectedScope,
      opId: a.opId,
      kind: 'router_off',
    });
    await ctx.db.patch(b._id, {
      router: { ...b.router, opId: a.opId, rolloutId, updatedAt: Date.now() },
    });
    return { rolloutId };
  },
});

/** The revert's ONE write: the target back to the original site, the router block out. */
export const revertWrite = internalAction({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }): Promise<{ written: boolean }> => {
    const p = await ctx.runQuery(internal.sniRouter.revertWritePlan, { bindingId });
    if (!p) return { written: false };
    const ops = [
      {
        op: 'setSniRouter' as const,
        inboundTag: p.inboundTag,
        target: p.originalTarget,
        names: p.names,
        router: null,
        owned: true,
      },
    ];
    let preview;
    try {
      preview = await ctx.runAction(internal.backendWrites.previewProfilePatch, {
        backendServerId: p.backendServerId,
        profileUuid: p.profileUuid,
        ops,
      });
    } catch {
      return { written: false };
    }
    if (!preview.changed || preview.expectedToken === null) {
      // Already gone (an operator, or an earlier attempt that settled late).
      await ctx.runMutation(internal.sniRouter.clearRouter, { bindingId });
      return { written: false };
    }
    const { opId } = await ctx.runMutation(internal.backendWrites.requestProfilePatch, {
      backendServerId: p.backendServerId,
      profileUuid: p.profileUuid,
      ops,
      baseToken: preview.baseToken,
      expectedToken: preview.expectedToken,
      inboundUuids: preview.inboundUuids,
      sniRollout: true,
    });
    const { rolloutId } = await ctx.runMutation(internal.sniRouter.recordRevertWrite, {
      bindingId,
      generation: p.generation,
      names: p.names,
      expectedToken: preview.expectedToken,
      expectedScope: preview.expectedScopes?.[p.inboundTag],
      opId,
    });
    await ctx.runAction(internal.backendWrites.run, { opId });
    await ctx.runMutation(internal.sniRollouts.sync, { rolloutId });
    await ctx.runMutation(internal.sniRouter.advance, { bindingId });
    return { written: true };
  },
});

export const clearRouter = internalMutation({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b?.router || b.router.state !== 'reverting') return null;
    await clearRouterState(ctx, b);
    await audit(ctx, 'edge.sni.router.off', b, { reason: b.router.revertReason ?? 'operator' });
    return null;
  },
});

// --- re-prove ----------------------------------------------------------------------------------------

/**
 * Fresh receipts for what the backend holds now, without a write: for when the
 * transport's own scope moved (an operator's edit, a key rotation) while its
 * names did not, so the last rollout's receipts can no longer be accepted. A
 * new rollout row of the same names, confirmed by the read cache, that FCP's
 * own test (or a person's) proves again node by node.
 */
export const reprove = internalMutation({
  args: { bindingId: v.id('sniInboundBindings'), ...actor },
  handler: async (ctx, { bindingId, actorAdminId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    if (b.router && b.router.state !== 'active')
      refuse('edge.sni.router_busy', 'The cover-site router is changing. Try again after');
    const last = (
      await ctx.db
        .query('sniRollouts')
        .withIndex('by_binding', (q) => q.eq('bindingId', b._id))
        .collect()
    ).find((r) => r.generation === b.generation);
    if (!last || (last.phase !== 'panel_confirmed' && last.phase !== 'superseded'))
      return refuse('edge.sni.nothing_to_reprove', 'No rollout of this transport has landed');
    const profile = await cachedProfile(ctx.db, b);
    const inbound = profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid);
    if (!profile || !inbound?.reality)
      return refuse(
        'servers.unknown_inbound',
        'The transport is not on the backend. Refresh Servers',
      );
    const onPanel = inbound.reality.serverNames;
    if (onPanel.length !== last.names.length || onPanel.some((n, i) => n !== last.names[i]))
      refuse(
        'edge.sni.names_moved',
        'The backend lists other names than the last rollout. Roll out again',
      );
    if (
      last.expectedScope &&
      inbound.scopeToken === last.expectedScope &&
      last.phase === 'panel_confirmed'
    )
      return { rolloutId: last._id, already: true };
    const now = Date.now();
    if (last.phase === 'panel_confirmed')
      await ctx.db.patch(last._id, { phase: 'superseded', updatedAt: now });
    const generation = b.generation + 1;
    const rolloutId = await ctx.db.insert('sniRollouts', {
      bindingId: b._id,
      backendServerId: b.backendServerId,
      generation,
      names: last.names,
      added: last.added,
      removed: [],
      witness: last.witness,
      expectedToken: profile.changeToken,
      ...(inbound.scopeToken ? { expectedScope: inbound.scopeToken } : {}),
      kind: 'reprove',
      phase: 'panel_confirmed',
      startedAt: now,
      updatedAt: now,
    });
    await ctx.db.patch(b._id, { generation, panelConfirmedGeneration: generation, updatedAt: now });
    await writeAuditLog(ctx, {
      ...(actorAdminId
        ? { actorType: 'admin' as const, actorId: actorAdminId }
        : { actorType: 'system' as const }),
      action: 'edge.sni.reprove',
      targetType: 'sni_binding',
      targetId: b._id,
      payload: { inboundTag: b.inboundTag, generation, count: last.names.length },
    });
    const sni = await resolveSniConfig(ctx.db);
    if (sni.enabled && sni.autoConfirm)
      await ctx.scheduler.runAfter(0, internal.sniAutoConfirm.sweep, { rolloutId });
    return { rolloutId, already: false };
  },
});

// --- proofs through the node -------------------------------------------------------------------------

/**
 * What a receipt on a router binding needs (sniRollouts.acceptReceipt): which
 * of `names` passed through this node, and where each name's own site lives
 * (coherence per front). With `auth`, the receipt's authenticated check is
 * recorded on each name's proof.
 */
export async function routerNameFacts(
  ctx: MutationCtx,
  b: Doc<'sniInboundBindings'>,
  listenerId: Id<'relayListeners'>,
  names: readonly string[],
  opts: { auth?: number } = {},
) {
  const throughOk = new Set<string>();
  const coherence = new Map<string, { siteNetworks?: string[]; offNetworkOk?: true }>();
  for (const name of names) {
    const proof = await ctx.db
      .query('sniRouterProofs')
      .withIndex('by_binding_listener_name', (q) =>
        q.eq('bindingId', b._id).eq('listenerId', listenerId).eq('name', name),
      )
      .unique();
    if (proof?.through === 'ok' && proof.retiredAt === undefined) throughOk.add(name);
    if (opts.auth !== undefined) {
      if (proof) await ctx.db.patch(proof._id, { auth: true, authAt: opts.auth });
      else
        await ctx.db.insert('sniRouterProofs', {
          bindingId: b._id,
          listenerId,
          name,
          through: 'pending',
          passes: 0,
          fails: 0,
          checkedAt: 0,
          auth: true,
          authAt: opts.auth,
        });
    }
    const row = await ctx.db
      .query('sniNames')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique();
    const nets = row?.qualification.networks;
    coherence.set(name, {
      ...(nets ? { siteNetworks: nets.map((n) => n as string) } : {}),
      ...(row?.networkOverride ? { offNetworkOk: true as const } : {}),
    });
  }
  return { throughOk, coherence };
}

/**
 * "Allow off-network" moved on names of a router list: the entries members get
 * follow at once (the render filters by them per front), and those origins'
 * renders move on.
 */
export async function syncOffNetwork(
  ctx: MutationCtx,
  familyId: Id<'sniFamilies'>,
  names: readonly string[],
  on: boolean,
): Promise<number> {
  const wanted = new Set(names);
  let touched = 0;
  for (const b of await ctx.db
    .query('sniInboundBindings')
    .withIndex('by_family', (q) => q.eq('familyId', familyId))
    .collect())
    for (const { relay, listener } of await boundListeners(ctx, b)) {
      let moved = false;
      const next = (listener.tlsNames ?? []).map((n) => {
        if (!wanted.has(n.name) || !!n.offNetworkOk === on) return n;
        moved = true;
        const { offNetworkOk: _o, ...rest } = n;
        return on ? { ...rest, offNetworkOk: true } : rest;
      });
      if (!moved) continue;
      await ctx.db.patch(listener._id, { tlsNames: next, updatedAt: Date.now() });
      await bumpEpochAndRefresh(ctx, relay);
      touched++;
    }
  return touched;
}

/**
 * A router list's name was qualified again and its own site now lives on
 * other networks: the entries members get follow at once (the render offers
 * it per front by them), and those origins' renders move on.
 */
export async function syncSiteNetworks(
  ctx: MutationCtx,
  familyId: Id<'sniFamilies'>,
  name: string,
  networks: readonly string[],
): Promise<number> {
  const want = [...networks].sort();
  const same = (a: readonly string[] | undefined) =>
    !!a && a.length === want.length && [...a].sort().every((x, i) => x === want[i]);
  let touched = 0;
  for (const b of await ctx.db
    .query('sniInboundBindings')
    .withIndex('by_family', (q) => q.eq('familyId', familyId))
    .collect())
    for (const { relay, listener } of await boundListeners(ctx, b)) {
      let moved = false;
      const next = (listener.tlsNames ?? []).map((n) => {
        if (n.name !== name || same(n.siteNetworks)) return n;
        moved = true;
        return { ...n, siteNetworks: want };
      });
      if (!moved) continue;
      await ctx.db.patch(listener._id, { tlsNames: next, updatedAt: Date.now() });
      await bumpEpochAndRefresh(ctx, relay);
      touched++;
    }
  return touched;
}

/** Whether a name waits on a node for FCP's authenticated test (sniAutoConfirm.sweep). */
export async function routerPending(
  db: Db,
  b: Doc<'sniInboundBindings'>,
  listener: Doc<'relayListeners'>,
  names: readonly string[],
  /** A Re-prove: names already offered here are tested again too (`proven` excepted). */
  reprove?: { proven: ReadonlySet<string> },
): Promise<string[]> {
  // A router being turned off offers nothing new: it would only put back the
  // names its turn-off just retired, and the turn-off would never finish.
  if (b.router?.state === 'reverting') return [];
  const proofs = await proofsOf(db, b._id, listener._id);
  const active = new Set(
    (listener.tlsNames ?? []).filter((n) => n.status === 'active').map((n) => n.name),
  );
  const converting = b.router?.state === 'converting';
  return names.filter((n) => {
    const p = proofs.get(n);
    // Only after its own through-node check, and never while retired there.
    if (!p || p.through !== 'ok' || p.retiredAt !== undefined) return false;
    if (reprove) return !reprove.proven.has(n);
    if (!active.has(n)) return true;
    // A held name proven again during a conversion.
    return converting && b.router!.heldNames.includes(n) && !p.auth;
  });
}

/** The through-node checks that are due now, at most `CHECKS_PER_RUN`. */
export const dueChecks = internalQuery({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const out: {
      bindingId: Id<'sniInboundBindings'>;
      listenerId: Id<'relayListeners'>;
      name: string;
      host: string;
      port: number;
      defaultHost: string;
      defaultPort: number;
    }[] = [];
    const bindings = (await ctx.db.query('sniInboundBindings').collect()).filter(
      (b) => b.router?.written && b.router.state !== 'reverting',
    );
    for (const b of bindings) {
      const family = await ctx.db.get(b.familyId);
      if (!family) continue;
      const profile = await cachedProfile(ctx.db, b);
      const inbound = profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid);
      // Only once the backend holds the router: before that a check proves nothing.
      if (routerPortOf(inbound?.reality?.target) === null) continue;
      const listed = new Set(inbound?.reality?.serverNames ?? []);
      for (const { relay, listener } of await boundListeners(ctx as never, b)) {
        const edge = await testAddress(ctx, relay, listener);
        const host = edge?.addresses.v4 ?? edge?.addresses.v6;
        if (!edge || !host) continue;
        const port = edge.listeners[0]?.edgePort ?? 443;
        const proofs = await proofsOf(ctx.db, b._id, listener._id);
        const wanted =
          b.router!.state === 'converting'
            ? b.router!.heldNames.filter((n) => listed.has(n))
            : [...listed];
        for (const name of [...wanted, FALLBACK_PROOF]) {
          if (out.length >= CHECKS_PER_RUN) return out;
          const p = proofs.get(name) ?? null;
          if (!throughDue(p, now)) continue;
          out.push({
            bindingId: b._id,
            listenerId: listener._id,
            name,
            host,
            port,
            defaultHost: family.target.address,
            defaultPort: family.target.port,
          });
        }
      }
    }
    return out;
  },
});

/**
 * Through-node results. A name failing on a node it is offered on, often
 * enough for long enough, is retired there (drained, never the node's last
 * name), audited, and offered again once it passes twice in a row.
 */
export const recordChecks = internalMutation({
  args: {
    results: v.array(
      v.object({
        bindingId: v.id('sniInboundBindings'),
        listenerId: v.id('relayListeners'),
        name: v.string(),
        ok: v.boolean(),
        code: v.optional(v.string()),
      }),
    ),
  },
  handler: async (ctx, { results }) => {
    const now = Date.now();
    let retired = 0;
    for (const r of results) {
      const b = await ctx.db.get(r.bindingId);
      if (!b?.router) continue;
      const row = await ctx.db
        .query('sniRouterProofs')
        .withIndex('by_binding_listener_name', (q) =>
          q.eq('bindingId', r.bindingId).eq('listenerId', r.listenerId).eq('name', r.name),
        )
        .unique();
      const prev = row ?? { through: 'pending' as const, passes: 0, fails: 0, auth: false };
      const { next, retire, reoffer } = foldThrough(prev, r.ok, now);
      const fields = {
        through: next.through,
        passes: next.passes,
        fails: next.fails,
        firstFailAt: next.firstFailAt,
        retiredAt: next.retiredAt,
        code: r.ok ? undefined : (r.code ?? 'failed'),
        checkedAt: now,
        // A name offered again is proven authenticated again too.
        ...(reoffer ? { auth: false, authAt: undefined } : {}),
      };
      if (row) await ctx.db.patch(row._id, fields);
      else
        await ctx.db.insert('sniRouterProofs', {
          bindingId: r.bindingId,
          listenerId: r.listenerId,
          name: r.name,
          auth: false,
          ...fields,
        });
      // The fallback kept failing on a node: names off the list no longer get
      // the default site there, so the router as a whole is reverted.
      if (r.name === FALLBACK_PROOF && retire && b.router.state === 'active') {
        await audit(ctx, 'edge.sni.router.fallback_failed', b, { fails: next.fails });
        await ctx.scheduler.runAfter(0, internal.sniRouter.revert, {
          bindingId: b._id,
          reason: 'fallback_failed',
        });
      }
      if (r.name === FALLBACK_PROOF || b.router.state !== 'active') continue;
      const listener = await ctx.db.get(r.listenerId);
      const relay = listener ? await ctx.db.get(listener.relayId) : null;
      if (!listener || !relay) continue;
      if (retire) {
        const n = await retireNamesOnListener(ctx, listener._id, [r.name]);
        retired += n;
        if (n > 0) await bumpEpochAndRefresh(ctx, relay);
        await audit(ctx, 'edge.sni.router.name_retired', b, {
          listenerKey: listener.listenerKey,
          fails: next.fails,
          retired: n,
        });
      }
      if (reoffer)
        await audit(ctx, 'edge.sni.router.name_reoffered', b, {
          listenerKey: listener.listenerKey,
        });
    }
    return { recorded: results.length, retired };
  },
});

/** Whether the `sni-router` cron has anything to do (cronGates.ts). */
export async function hasRouterWork(db: Db): Promise<boolean> {
  for (const b of await db.query('sniInboundBindings').collect()) if (b.router) return true;
  return false;
}

/** The bindings with a router, for the cron to advance. */
export const routerBindings = internalQuery({
  args: {},
  handler: async (ctx) =>
    (await ctx.db.query('sniInboundBindings').collect())
      .filter((b) => !!b.router)
      .map((b) => b._id),
});

/**
 * Active routers, the guard each last wrote and the sites each dials (its
 * listed names and the default cover site), with the hour an edge's new
 * address waits for (the cron decides per router, and writes per profile).
 */
export const routerGuards = internalQuery({
  args: {},
  handler: async (ctx) => {
    const { routerGuardHourUtc } = await resolveSniConfig(ctx.db);
    const routers = [];
    for (const b of await ctx.db.query('sniInboundBindings').collect()) {
      if (b.router?.state !== 'active') continue;
      const inbound = (await cachedProfile(ctx.db, b))?.inbounds.find(
        (i) => i.inboundUuid === b.inboundUuid,
      );
      const family = await ctx.db.get(b.familyId);
      routers.push({
        bindingId: b._id,
        profile: `${b.backendServerId}:${b.profileUuid}`,
        guard: b.router.guard ?? [],
        sites: [
          ...new Set([
            ...(inbound?.reality?.serverNames ?? []),
            ...(family ? [family.target.address] : []),
          ]),
        ],
      });
    }
    return { hourUtc: routerGuardHourUtc, routers };
  },
});

// --- what the page shows ------------------------------------------------------------------------------

export const status = internalQuery({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    const cfg = await resolveSniConfig(ctx.db);
    if (!b.router) return { enabled: cfg.routerEnabled, state: 'off' as const, nodes: [] };
    const nodes = [];
    for (const { relay, listener } of await boundListeners(ctx as never, b)) {
      const proofs = [...(await proofsOf(ctx.db, b._id, listener._id)).values()];
      const named = proofs.filter((p) => p.name !== FALLBACK_PROOF);
      const fallback = proofs.find((p) => p.name === FALLBACK_PROOF);
      nodes.push({
        relaySlug: relay.slug,
        listenerKey: listener.listenerKey,
        proven: named.filter((p) => p.through === 'ok' && p.auth).length,
        through: named.filter((p) => p.through === 'ok').length,
        failing: named.filter((p) => p.through === 'failed').length,
        retired: named.filter((p) => p.retiredAt !== undefined).length,
        fallback: fallback
          ? fallback.through === 'ok'
            ? 'ok'
            : (fallback.code ?? 'failed')
          : null,
      });
    }
    return {
      enabled: cfg.routerEnabled,
      state: b.router.state,
      port: b.router.port,
      held: b.router.heldNames.length,
      deadline: b.router.state === 'converting' ? b.router.deadline : null,
      drainUntil: b.router.state === 'reverting' ? (b.router.drainUntil ?? null) : null,
      revertReason: b.router.revertReason ?? null,
      acknowledgedNodes: b.router.acknowledgedNodes.length,
      nodes,
    };
  },
});
