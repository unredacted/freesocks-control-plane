/**
 * Server-name rollouts: a family's names go onto its backend transport, and reach
 * members only after each NODE has proven it accepts them.
 *
 * Order, and why:
 *
 *   ADD     backend first  ->  backend confirmed (a read-back)  ->  per node: an
 *           AUTHENTICATED session with a test link  ->  only then is the name
 *           handed to that node's members.
 *   REMOVE  the reverse: a name leaves the origins first (with its drain), and
 *           stays on the backend for as long as any origin hands it out or it is
 *           still draining (`planAllowlist` retains it); a later rollout drops it.
 *
 * A backend read-back proves the PANEL holds a name. It says nothing about a node
 * (measured: with a node held off the backend, the backend lists the name, a plain
 * TLS handshake with it completes, and no member can connect). So acceptance is
 * a RECEIPT: an operator connects through one of the node's verified edges with
 * an isolated test link that presents the name (or, with `edge.sni.autoConfirm`
 * on, FCP's own client check does, with the same link: sniAutoConfirm.ts). One
 * receipt proves that name on that node. If the name is a WITNESS (this transport has never listed it
 * before), a node that authenticates it must be running the generation that
 * introduced it, so the same receipt proves the whole generation there.
 *
 * Activation does not move the listener's `revision`: acceptance was proven, so
 * the operator's endpoint confirmation still describes the path (C7 of the
 * design: lib/edges/verification.ts).
 */
import { verificationListenerOf } from './lib/edges/verificationContext';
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
import { bumpEpochAndRefresh } from './lib/edges/relayGuards';
import { AUTO_FIRST_DELAY_MS } from './lib/edges/sni/autoTest';
import { planAllowlist } from './lib/edges/sni/family';
import { countryMarks } from './sniFamilies';
import { clearDisplaced, displacedOn, preferenceInputs } from './sniPreferences';
import { verificationBinding, verificationCurrent } from './lib/edges/verification';
import { resolveSniConfig } from './lib/sniConfig';
import { ROUTER_UPSTREAM_PORT, routerTarget } from './lib/backend/sniRouter';
import { routerNameFacts } from './sniRouter';

const refuse = (code: string, message: string): never => {
  throw new ConvexError({ code, message });
};
const actor = { actorAdminId: v.optional(v.id('adminUsers')) };
const RECEIPT_TTL_MS = 60 * 60_000;

/** Non-retired listeners bound to this transport, with their origin. */
export async function boundListeners(ctx: { db: MutationCtx['db'] }, b: Doc<'sniInboundBindings'>) {
  const relays = await ctx.db
    .query('relays')
    .withIndex('by_backend_server', (q) => q.eq('backendServerId', b.backendServerId))
    .collect();
  const out: { relay: Doc<'relays'>; listener: Doc<'relayListeners'> }[] = [];
  for (const relay of relays) {
    const listeners = await ctx.db
      .query('relayListeners')
      .withIndex('by_relay', (q) => q.eq('relayId', relay._id))
      .collect();
    for (const listener of listeners)
      if (!listener.retired && listener.panelBinding?.configProfileInboundUuid === b.inboundUuid)
        out.push({ relay, listener });
  }
  return out;
}

/** What the next rollout of a binding would write, and what it would add and drop. */
export const plan = internalQuery({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }) => {
    const b = await ctx.db.get(bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    const cfg = await resolveSniConfig(ctx.db);
    if (!cfg.enabled) refuse('edge.sni.disabled', 'Server-name families are switched off');
    const family = await ctx.db.get(b.familyId);
    if (!family || !family.enabled)
      return refuse('edge.sni.disabled', 'This family is switched off');
    // A list that follows each name's own site is served only through its
    // router: without one on this transport its names have no cover site.
    if (family.target.kind === 'sni-router' && !b.router?.written)
      refuse(
        'edge.sni.router_needed',
        'This list sends each name to its own site. Turn its router on for this transport first',
      );
    const profile = await ctx.db
      .query('panelProfiles')
      .withIndex('by_server_uuid', (q) =>
        q.eq('backendServerId', b.backendServerId).eq('profileUuid', b.profileUuid),
      )
      .unique();
    const onPanel =
      profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid)?.reality?.serverNames ?? null;
    if (!onPanel)
      return refuse(
        'servers.unknown_inbound',
        'The transport is not on the backend. Refresh Servers',
      );
    const names = await ctx.db
      .query('sniNames')
      .withIndex('by_family_seq', (q) => q.eq('familyId', family._id))
      .collect();
    // A name stays on the backend for as long as an origin hands it out or it is
    // still draining, whoever it belongs to and whatever its family says now.
    const now = Date.now();
    const inUse = new Set<string>();
    // How many listeners hand each name out now (what a displacement drains first).
    const handedOut = new Map<string, number>();
    for (const { listener } of await boundListeners(ctx as never, b))
      for (const n of listener.tlsNames ?? []) {
        if (n.status === 'active') handedOut.set(n.name, (handedOut.get(n.name) ?? 0) + 1);
        if (n.status === 'active' || (n.drainUntil !== undefined && n.drainUntil > now))
          inUse.add(n.name);
      }
    // So does a name an address members hold presents: the node refuses every
    // connection presenting a name its transport no longer lists. An address
    // FCP writes per name (an enrolled node's own) is removed once its name
    // has left, so it holds nothing; an adopted node's and an operator's are
    // never rewritten.
    const perName = new Set<string>();
    for (const i of await ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server', (q) => q.eq('backendServerId', b.backendServerId))
      .collect())
      if (!i.adopted) for (const u of i.addressUuids ?? []) perName.add(u);
    const presented = new Set<string>();
    for (const h of await ctx.db
      .query('panelHosts')
      .withIndex('by_server', (q) => q.eq('backendServerId', b.backendServerId))
      .collect())
      if (
        !h.isDisabled &&
        h.configProfileInboundUuid === b.inboundUuid &&
        h.sni &&
        !perName.has(h.hostUuid)
      )
        presented.add(h.sni.toLowerCase());
    const retained = onPanel.filter((n) => inUse.has(n) || presented.has(n.toLowerCase()));
    const offered = new Set(
      names
        .filter((n) => n.status === 'active' && n.qualification.state === 'ok')
        .map((n) => n.name),
    );
    const planned = planAllowlist(
      names.map((n) => ({
        name: n.name,
        seq: n.seq,
        status: n.status,
        qualified: n.qualification.state === 'ok',
        ...(displacedOn(n, b._id) ? { displaced: true } : {}),
      })),
      retained,
      { ...(await preferenceInputs(ctx.db, names, retained)), handedOut },
    );
    const before = new Set(onPanel);
    const after = new Set(planned.names);
    const added = planned.names.filter((n) => !before.has(n));
    // A witness has never been listed by this transport, under any binding.
    let witness: string | undefined;
    for (const name of added) {
      const seen = await ctx.db
        .query('sniInboundNameHistory')
        .withIndex('by_inbound_name', (q) =>
          q
            .eq('backendServerId', b.backendServerId)
            .eq('inboundUuid', b.inboundUuid)
            .eq('name', name),
        )
        .unique();
      if (!seen) {
        witness = name;
        break;
      }
    }
    return {
      backendServerId: b.backendServerId,
      profileUuid: b.profileUuid,
      inboundTag: b.inboundTag,
      // A transport with its cover-site router: the names go into the router
      // too, in the same patch (lib/backend/sniRouter.ts). Null: none.
      router: b.router?.written
        ? {
            state: b.router.state,
            port: b.router.port,
            upstreamPort: b.router.upstreamPort,
            defaultHost: family.target.address,
            defaultPort: family.target.port,
          }
        : null,
      generation: b.generation + 1,
      names: planned.names,
      added,
      removed: onPanel.filter((n) => !after.has(n)),
      // Kept only because an address members hold presents it.
      held: retained.filter((n) => !inUse.has(n) && !offered.has(n)),
      witness: witness ?? null,
      overflow: planned.overflow,
      // Preferred names that do not fit yet, and the names to drain for them.
      waiting: planned.waiting,
      displace: planned.displace,
      changed: added.length > 0 || onPanel.some((n) => !after.has(n)),
    };
  },
});

const beginArgs = {
  bindingId: v.id('sniInboundBindings'),
  generation: v.number(),
  names: v.array(v.string()),
  added: v.array(v.string()),
  removed: v.array(v.string()),
  witness: v.optional(v.string()),
  expectedToken: v.string(),
  expectedScope: v.optional(v.string()),
  opId: v.id('panelOps'),
  guard: v.optional(v.array(v.string())),
};

/**
 * Record a rollout row for a write about to be sent (`opId`), superseding
 * whatever was still waiting for proof. Shared with the cover-site router's
 * convert and revert (convex/sniRouter.ts), whose rows carry their `kind`.
 */
export async function beginRollout(
  ctx: MutationCtx,
  a: {
    bindingId: Id<'sniInboundBindings'>;
    generation: number;
    names: string[];
    added: string[];
    removed: string[];
    witness?: string;
    expectedToken: string;
    expectedScope?: string;
    opId: Id<'panelOps'>;
    kind?: 'router_on' | 'router_off';
    /** A router write: the guard addresses it carries (`sniInboundBindings.router.guard`). */
    guard?: string[];
  },
): Promise<Id<'sniRollouts'>> {
  const b = await ctx.db.get(a.bindingId);
  if (!b) return refuse('not_found', 'No such binding');
  if (a.generation !== b.generation + 1) refuse('conflict', 'Another rollout got there first');
  // A conversion is its own op: no names rollout while it is proving.
  if (!a.kind && b.router?.state === 'converting')
    refuse('edge.sni.router_converting', 'The cover-site router is being proven. Try again after');
  // A newer generation supersedes whatever was still waiting for proof.
  const earlier = await ctx.db
    .query('sniRollouts')
    .withIndex('by_binding', (q) => q.eq('bindingId', a.bindingId))
    .collect();
  const now = Date.now();
  for (const r of earlier)
    if (r.phase === 'writing' || r.phase === 'panel_confirmed')
      await ctx.db.patch(r._id, { phase: 'superseded', updatedAt: now });
  await ctx.db.patch(b._id, {
    generation: a.generation,
    ...(a.guard && b.router ? { router: { ...b.router, guard: [...a.guard].sort() } } : {}),
    updatedAt: now,
  });
  // Names displaced for room (sniPreferences) that this write keeps listing are no longer owed a drain here.
  await clearDisplaced(ctx, b.familyId, b._id, a.names);
  return ctx.db.insert('sniRollouts', {
    bindingId: a.bindingId,
    backendServerId: b.backendServerId,
    generation: a.generation,
    names: a.names,
    added: a.added,
    removed: a.removed,
    witness: a.witness,
    expectedToken: a.expectedToken,
    ...(a.expectedScope ? { expectedScope: a.expectedScope } : {}),
    ...(a.kind ? { kind: a.kind } : {}),
    opId: a.opId,
    phase: 'writing',
    startedAt: now,
    updatedAt: now,
  });
}

export const begin = internalMutation({
  args: beginArgs,
  handler: (ctx, a) => beginRollout(ctx, a),
});

/**
 * Follow the backend op: confirmed when its result was SEEN on the backend, failed
 * when it was refused. Called from every place a look can settle the op, not
 * only from `start`: the run's own look may fail (a backend read timeout) and the
 * op then settles minutes later under the reconcile cron, so the rollout must
 * follow it from there too or it stays `writing` with the backend already holding
 * its names.
 */
async function syncRollout(ctx: MutationCtx, rolloutId: Id<'sniRollouts'>) {
  {
    const r = await ctx.db.get(rolloutId);
    if (!r || r.phase !== 'writing' || !r.opId) return r?.phase ?? null;
    const op = await ctx.db.get(r.opId);
    if (!op) return r.phase;
    const now = Date.now();
    if (op.request === 'rejected_pre_mutation') {
      await ctx.db.patch(r._id, { phase: 'failed', errorCode: op.errorCode, updatedAt: now });
      return 'failed';
    }
    if (op.panelState !== 'observed') return r.phase;
    const b = await ctx.db.get(r.bindingId);
    if (b) {
      await ctx.db.patch(b._id, { panelConfirmedGeneration: r.generation, updatedAt: now });
      // From now on these names HAVE been listed by this transport.
      for (const name of r.added) {
        const seen = await ctx.db
          .query('sniInboundNameHistory')
          .withIndex('by_inbound_name', (q) =>
            q
              .eq('backendServerId', b.backendServerId)
              .eq('inboundUuid', b.inboundUuid)
              .eq('name', name),
          )
          .unique();
        if (!seen)
          await ctx.db.insert('sniInboundNameHistory', {
            backendServerId: b.backendServerId,
            inboundUuid: b.inboundUuid,
            name,
            firstSeenGeneration: r.generation,
          });
      }
    }
    // The ledger SAW the profile hold this generation's token. Reflect that in
    // the read cache now, rather than at its next scheduled refresh: receipts
    // are checked against it.
    if (b) {
      const cached = await ctx.db
        .query('panelProfiles')
        .withIndex('by_server_uuid', (q) =>
          q.eq('backendServerId', b.backendServerId).eq('profileUuid', b.profileUuid),
        )
        .unique();
      if (cached)
        await ctx.db.patch(cached._id, {
          changeToken: r.expectedToken,
          inbounds: cached.inbounds.map((i) =>
            i.inboundUuid === b.inboundUuid && i.reality
              ? {
                  ...i,
                  reality: {
                    ...i.reality,
                    serverNames: r.names,
                    // A router's convert or revert moves the target too.
                    ...(r.kind === 'router_on' && b.router
                      ? { target: routerTarget(b.router.port) }
                      : r.kind === 'router_off' && b.router
                        ? { target: b.router.originalTarget }
                        : {}),
                  },
                  ...(r.expectedScope ? { scopeToken: r.expectedScope } : {}),
                }
              : i,
          ),
        });
    }
    await ctx.db.patch(r._id, { phase: 'panel_confirmed', updatedAt: now });
    // FCP's own test of the send (switch `edge.sni.autoConfirm`), once the
    // nodes have had time to restart Xray with it. The sweep checks the
    // switches again when it runs.
    const sniCfg = await resolveSniConfig(ctx.db);
    if (sniCfg.enabled && sniCfg.autoConfirm)
      await ctx.scheduler.runAfter(AUTO_FIRST_DELAY_MS, internal.sniAutoConfirm.sweep, {
        rolloutId: r._id,
      });
    return 'panel_confirmed';
  }
}

export const sync = internalMutation({
  args: { rolloutId: v.id('sniRollouts') },
  handler: (ctx, { rolloutId }) => syncRollout(ctx, rolloutId),
});

/** The same, from the ledger's side: the rollout that owns `opId`, if any (`backendWrites.look`). */
export const syncByOp = internalMutation({
  args: { opId: v.id('panelOps') },
  handler: async (ctx, { opId }) => {
    const r = await ctx.db
      .query('sniRollouts')
      .withIndex('by_op', (q) => q.eq('opId', opId))
      .unique();
    return r ? syncRollout(ctx, r._id) : null;
  },
});

/**
 * Push a binding's allowlist: plan, preview against the live backend, claim and
 * write through the operations ledger (the ONE path that may edit a managed
 * transport), then follow it. Members get nothing from this; see `issueReceipt`.
 */
export const start = internalAction({
  args: {
    bindingId: v.id('sniInboundBindings'),
    /**
     * The `sni-router` cron: a router's guard addresses moved (a node or an
     * edge got another address). Written even with the names unchanged.
     */
    refreshGuard: v.optional(v.boolean()),
    ...actor,
  },
  handler: async (
    ctx,
    { bindingId, refreshGuard, actorAdminId },
  ): Promise<{
    rolloutId: Id<'sniRollouts'> | null;
    phase: string;
    added: number;
    removed: number;
  }> => {
    const p = await ctx.runQuery(internal.sniRollouts.plan, { bindingId });
    // Room for preferred names: drained like a retire, whether or not the list changes now.
    if (p.displace.length > 0)
      await ctx.runMutation(internal.sniPreferences.displaceForRoom, {
        bindingId,
        names: p.displace,
        actorAdminId,
      });
    if (!p.changed && !(refreshGuard && p.router))
      return { rolloutId: null, phase: 'nothing_to_change', added: 0, removed: 0 };
    if (p.router?.state === 'converting')
      refuse(
        'edge.sni.router_converting',
        'The cover-site router is being proven. Try again after',
      );
    // With a router the names are its allowlist as well: one patch writes both,
    // with the guard addresses as they are now.
    const guard = p.router
      ? await ctx.runAction(internal.sniRouterChecks.guardAddresses, { bindingId })
      : undefined;
    const ops = p.router
      ? [
          {
            op: 'setSniRouter' as const,
            inboundTag: p.inboundTag,
            target: routerTarget(p.router.port),
            names: p.names,
            router: {
              port: p.router.port,
              upstreamPort: p.router.upstreamPort ?? ROUTER_UPSTREAM_PORT,
              defaultHost: p.router.defaultHost,
              defaultPort: p.router.defaultPort,
              names: p.names,
              guardAddresses: guard ?? [],
            },
            owned: true,
          },
        ]
      : [{ op: 'setRealityServerNames' as const, inboundTag: p.inboundTag, names: p.names }];
    const preview = await ctx.runAction(internal.backendWrites.previewProfilePatch, {
      backendServerId: p.backendServerId,
      profileUuid: p.profileUuid,
      ops,
    });
    // A names edit always predicts its token (only a new REALITY transport cannot).
    if (!preview.changed || preview.expectedToken === null)
      return { rolloutId: null, phase: 'nothing_to_change', added: 0, removed: 0 };
    const expectedToken = preview.expectedToken;
    const { opId } = await ctx.runMutation(internal.backendWrites.requestProfilePatch, {
      backendServerId: p.backendServerId,
      profileUuid: p.profileUuid,
      ops,
      baseToken: preview.baseToken,
      expectedToken,
      inboundUuids: preview.inboundUuids,
      sniRollout: true,
      actorAdminId,
    });
    const rolloutId = await ctx.runMutation(internal.sniRollouts.begin, {
      bindingId,
      generation: p.generation,
      names: p.names,
      added: p.added,
      removed: p.removed,
      witness: p.witness ?? undefined,
      expectedToken,
      expectedScope: preview.expectedScopes?.[p.inboundTag],
      opId,
      guard,
    });
    await ctx.runAction(internal.backendWrites.run, { opId });
    const phase = await ctx.runMutation(internal.sniRollouts.sync, { rolloutId });
    return {
      rolloutId,
      phase: phase ?? 'writing',
      added: p.added.length,
      removed: p.removed.length,
    };
  },
});

// --- acceptance ------------------------------------------------------------------------------------------

/**
 * Validate a receipt request and answer what the test link must present. Shared
 * by an operator's test link (`issueReceipt`) and FCP's own test
 * (sniAutoConfirm.ts), so both ride the same guards.
 */
export async function receiptContextOf(
  db: QueryCtx['db'],
  { rolloutId, edgeId, sni }: { rolloutId: Id<'sniRollouts'>; edgeId: Id<'edges'>; sni?: string },
) {
  const r = await db.get(rolloutId);
  if (!r) return refuse('not_found', 'No such rollout');
  if (r.phase !== 'panel_confirmed')
    refuse(
      'edge.sni.rollout_not_confirmed',
      'The backend has not been seen to hold these names yet',
    );
  const b = await db.get(r.bindingId);
  if (!b || b.generation !== r.generation)
    return refuse('edge.sni.superseded', 'A newer rollout replaced this one');
  const edge = await db.get(edgeId);
  const raw = edge ? await db.get(edge.listenerId) : null;
  if (!edge || !raw) return refuse('not_found', 'Edge not found');
  // With the enrolled node's auth revision: the endpoint tick binds to it.
  const listener = await verificationListenerOf(db, raw);
  if (listener.panelBinding?.configProfileInboundUuid !== b.inboundUuid)
    refuse('validation', 'That edge does not front this transport');
  // The proof rides on an endpoint an operator already confirmed: an
  // untested edge would make a failure ambiguous (the name, or the path?).
  if (!verificationCurrent(edge, listener))
    refuse('edge.unverified_endpoint', 'Test this address first, then prove the names through it');
  const name = sni ?? r.witness ?? r.added[0];
  if (!name || !r.names.includes(name))
    return refuse('validation', 'That name is not part of this rollout');
  const binding = verificationBinding(edge, listener)!;
  return {
    sni: name,
    isWitness: name === r.witness,
    generation: r.generation,
    expectedToken: r.expectedToken,
    relayId: edge.relayId,
    listenerId: listener._id,
    binding,
  };
}

export const receiptContext = internalQuery({
  args: { rolloutId: v.id('sniRollouts'), edgeId: v.id('edges'), sni: v.optional(v.string()) },
  handler: (ctx, a) => receiptContextOf(ctx.db, a),
});

export const recordReceipt = internalMutation({
  args: {
    rolloutId: v.id('sniRollouts'),
    generation: v.number(),
    relayId: v.id('relays'),
    listenerId: v.id('relayListeners'),
    edgeId: v.id('edges'),
    sni: v.string(),
    isWitness: v.boolean(),
    expectedToken: v.string(),
    endpoint: v.string(),
    listenerRevision: v.number(),
    configHash: v.string(),
    ...actor,
  },
  handler: async (ctx, a) => {
    const now = Date.now();
    return ctx.db.insert('sniAcceptanceReceipts', {
      ...a,
      evidenceKind: 'operator_test_link',
      state: 'issued',
      issuedAt: now,
      expiresAt: now + RECEIPT_TTL_MS,
    });
  },
});

/** A test link presenting ONE name of the rollout, and the receipt that waits for the operator's tick. */
export const issueReceipt = internalAction({
  args: {
    rolloutId: v.id('sniRollouts'),
    edgeId: v.id('edges'),
    sni: v.optional(v.string()),
    ...actor,
  },
  handler: async (
    ctx,
    a,
  ): Promise<{
    receiptId: Id<'sniAcceptanceReceipts'>;
    link: string;
    sni: string;
    isWitness: boolean;
  }> => {
    const c = await ctx.runQuery(internal.sniRollouts.receiptContext, {
      rolloutId: a.rolloutId,
      edgeId: a.edgeId,
      sni: a.sni,
    });
    const built = await ctx.runAction(internal.edgeTestLinks.build, {
      edgeId: a.edgeId,
      candidateSni: c.sni,
    });
    const receiptId = await ctx.runMutation(internal.sniRollouts.recordReceipt, {
      rolloutId: a.rolloutId,
      generation: c.generation,
      relayId: c.relayId,
      listenerId: c.listenerId,
      edgeId: a.edgeId,
      sni: c.sni,
      isWitness: c.isWitness,
      expectedToken: c.expectedToken,
      endpoint: c.binding.endpoint,
      listenerRevision: c.binding.listenerRevision,
      configHash: c.binding.configHash,
      actorAdminId: a.actorAdminId,
    });
    return { receiptId, link: built.link, sni: c.sni, isWitness: c.isWitness };
  },
});

/** Who proved a receipt: an operator's "It connected", or FCP's own client check. */
export type ReceiptProver =
  { kind: 'admin'; actorAdminId?: Id<'adminUsers'> } | { kind: 'client_check'; engines: string };

export type Acceptance =
  | { ok: true; activated: number; witness: boolean; already: boolean }
  | {
      ok: false;
      /** What the receipt is now (null: it stays as it is). */
      state: 'expired' | 'superseded' | null;
      code: string;
      message: string;
    };

/**
 * A test link connected. Everything the receipt is bound to is derived again
 * from the live rows; any difference voids it. Then the name (or, for a
 * witness, every name of the generation) is handed to THIS node's members, and
 * only this node's. One function for an operator's tick and FCP's own test, so
 * neither skips a guard.
 *
 * Proven once is enough: when another receipt already proved this name (or the
 * generation) on the node and this one would change nothing, nothing is
 * written (`already`). So an operator's tick and FCP's test of the same send
 * never both confirm, whichever comes second.
 */
export async function acceptReceipt(
  ctx: MutationCtx,
  rc: Doc<'sniAcceptanceReceipts'>,
  by: ReceiptProver,
): Promise<Acceptance> {
  const no = (state: 'expired' | 'superseded' | null, code: string, message: string) =>
    ({ ok: false, state, code, message }) as const;
  if (rc.state !== 'issued')
    return no(null, 'conflict', 'This test link was already used or has lapsed');
  const now = Date.now();
  if (now > rc.expiresAt)
    return no('expired', 'edge.sni.receipt_expired', 'This test link lapsed. Get a new one');
  const r = await ctx.db.get(rc.rolloutId);
  const b = r ? await ctx.db.get(r.bindingId) : null;
  if (!r || !b || r.phase !== 'panel_confirmed' || b.generation !== rc.generation)
    return no('superseded', 'edge.sni.superseded', 'A newer rollout replaced this one');
  // The backend must still hold exactly the config this generation wrote.
  const profile = await ctx.db
    .query('panelProfiles')
    .withIndex('by_server_uuid', (q) =>
      q.eq('backendServerId', b.backendServerId).eq('profileUuid', b.profileUuid),
    )
    .unique();
  // The bound transport's own scope (its entry and its router) where the
  // rollout knows it, so an egress or logging write elsewhere on the profile
  // leaves the receipt valid; the whole-profile token on rows from before.
  const scope = profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid)?.scopeToken;
  const held = r.expectedScope
    ? !!profile && scope === r.expectedScope
    : !!profile && profile.changeToken === rc.expectedToken;
  if (!held)
    return no(
      'superseded',
      'edge.sni.profile_moved',
      'The profile changed since this rollout. Roll out again',
    );
  const edge = await ctx.db.get(rc.edgeId);
  const raw = await ctx.db.get(rc.listenerId);
  const relay = await ctx.db.get(rc.relayId);
  if (!edge || !raw || !relay || raw.retired)
    return no('superseded', 'edge.sni.binding_changed', 'The edge or its listener changed');
  const listener = await verificationListenerOf(ctx.db, raw);
  const live = verificationBinding(edge, listener);
  if (
    !live ||
    !verificationCurrent(edge, listener) ||
    live.endpoint !== rc.endpoint ||
    live.listenerRevision !== rc.listenerRevision ||
    live.configHash !== rc.configHash
  )
    return no(
      'superseded',
      'edge.sni.binding_changed',
      'The address changed since the link was made',
    );

  // What this proof covers: the one name, or for a witness the generation.
  const family = await ctx.db
    .query('sniNames')
    .withIndex('by_family_seq', (q) => q.eq('familyId', b.familyId))
    .collect();
  const usable = new Set(
    family
      // A name drained for room is never handed out again by this generation.
      .filter(
        (n) => n.status === 'active' && n.qualification.state === 'ok' && !displacedOn(n, b._id),
      )
      .map((n) => n.name),
  );
  // A cover-site router: the witness proves only that the generation landed.
  // Each name is offered on a node after its OWN through-node check there, and
  // this receipt (the authenticated check) is recorded on that name's proof.
  const routed = !!b.router?.written;
  let routerFacts: Awaited<ReturnType<typeof routerNameFacts>> | null = null;
  if (routed) {
    routerFacts = await routerNameFacts(ctx, b, listener._id, [rc.sni], { auth: now });
  }
  const proven = routed
    ? [rc.sni].filter((n) => usable.has(n) && routerFacts!.throughOk.has(n))
    : (rc.isWitness ? r.names : [rc.sni]).filter((n) => usable.has(n));
  const existing = listener.tlsNames ?? [];
  const wasActive = new Set(existing.filter((n) => n.status === 'active').map((n) => n.name));
  const activated = proven.filter((n) => !wasActive.has(n)).length;
  // A growing list needs the growth-stable selection. Moving a listener onto
  // it changes every member's name at their next refresh, so it is a
  // publication epoch bump and an audited change of its own (the same entry
  // `relayListeners.setSniPick` writes), whether or not a name was activated.
  const pickChanged = listener.sniPick !== 'hrw1';
  if (activated === 0 && !pickChanged) {
    const others = await ctx.db
      .query('sniAcceptanceReceipts')
      .withIndex('by_rollout', (q) => q.eq('rolloutId', rc.rolloutId))
      .collect();
    if (
      others.some(
        (x) =>
          x._id !== rc._id &&
          x.listenerId === rc.listenerId &&
          x.state === 'confirmed' &&
          (x.isWitness || x.sni === rc.sni),
      )
    )
      return { ok: true, activated: 0, witness: rc.isWitness, already: true };
  }
  const marks = new Map<string, Awaited<ReturnType<typeof countryMarks>>>();
  for (const name of proven)
    marks.set(name, {
      ...(await countryMarks(ctx, name)),
      // Coherence per front (lib/edges/sni/coherence in router.ts): where its own site lives.
      ...(routerFacts?.coherence.get(name) ?? {}),
    });
  const next = existing.map((n) =>
    proven.includes(n.name) && n.status !== 'active'
      ? {
          name: n.name,
          status: 'active' as const,
          origin: 'family' as const,
          ...marks.get(n.name),
        }
      : n,
  );
  const have = new Set(existing.map((n) => n.name));
  // Appended in the rollout's own order, never re-sorted.
  for (const name of proven)
    if (!have.has(name))
      next.push({ name, status: 'active', origin: 'family', ...marks.get(name) });
  await ctx.db.patch(listener._id, {
    tlsNames: next,
    ...(pickChanged ? { sniPick: 'hrw1' as const } : {}),
    namesRevision: (listener.namesRevision ?? 0) + 1,
    updatedAt: now,
  });
  const actorAdminId = by.kind === 'admin' ? by.actorAdminId : undefined;
  await ctx.db.patch(rc._id, { state: 'confirmed', confirmedAt: now, actorAdminId });
  if (activated > 0 || pickChanged) await bumpEpochAndRefresh(ctx, relay);
  // FCP's own test is the system's act, never an admin's.
  const who =
    by.kind === 'admin'
      ? { actorType: 'admin' as const, actorId: actorAdminId ?? undefined }
      : { actorType: 'system' as const };
  if (pickChanged)
    await writeAuditLog(ctx, {
      ...who,
      action: 'relay.listener.sni_pick',
      targetType: 'relay_listener',
      targetId: listener._id,
      payload: { relaySlug: relay.slug, listenerKey: listener.listenerKey, version: 'hrw1' },
    });
  await writeAuditLog(ctx, {
    ...who,
    action: 'edge.sni.names.accepted',
    targetType: 'relay_listener',
    targetId: listener._id,
    payload: {
      relaySlug: relay.slug,
      listenerKey: listener.listenerKey,
      generation: rc.generation,
      count: activated,
      witness: rc.isWitness,
      // `sing-box:ok xray:ok mihomo:ok`: codes only.
      ...(by.kind === 'client_check' ? { by: 'client_check', engines: by.engines } : {}),
    },
  });
  return { ok: true, activated, witness: rc.isWitness, already: false };
}

/**
 * The operator connected with the test link (`POST sni/receipts/{id}/confirm`):
 * `acceptReceipt`, refused with its code when it does not hold. A receipt FCP's
 * own test holds is never an operator's to confirm.
 */
export const confirmReceipt = internalMutation({
  args: { receiptId: v.id('sniAcceptanceReceipts'), ...actor },
  handler: async (ctx, { receiptId, actorAdminId }) => {
    const rc = await ctx.db.get(receiptId);
    if (!rc) return refuse('not_found', 'No such receipt');
    if (rc.evidenceKind === 'client_check')
      return refuse('conflict', "This receipt belongs to FCP's own test");
    const out = await acceptReceipt(ctx, rc, { kind: 'admin', actorAdminId });
    if (!out.ok) return refuse(out.code, out.message);
    // Proven already (FCP's test, or an earlier tick): this tick is recorded, nothing moves.
    if (out.already)
      await ctx.db.patch(rc._id, { state: 'confirmed', confirmedAt: Date.now(), actorAdminId });
    return { ok: true as const, activated: out.activated, witness: out.witness };
  },
});

/** Where a rollout stands, node by node. */
export const status = internalQuery({
  args: { rolloutId: v.id('sniRollouts') },
  handler: async (ctx, { rolloutId }) => {
    const r = await ctx.db.get(rolloutId);
    if (!r) return refuse('not_found', 'No such rollout');
    const b = await ctx.db.get(r.bindingId);
    const receipts = await ctx.db
      .query('sniAcceptanceReceipts')
      .withIndex('by_rollout', (q) => q.eq('rolloutId', rolloutId))
      .collect();
    // The edges a test link can be built through, per listener (live ones only).
    const edgesBy = new Map<string, { id: string; name: string; status: string }[]>();
    if (b)
      for (const { relay, listener } of await boundListeners(ctx as never, b)) {
        const rows = await ctx.db
          .query('edges')
          .withIndex('by_relay_status', (q) => q.eq('relayId', relay._id))
          .collect();
        edgesBy.set(
          listener._id as string,
          rows
            .filter(
              (e) =>
                e.listenerId === listener._id &&
                (e.status === 'active' || e.status === 'verifying'),
            )
            .map((e) => ({ id: e._id as string, name: e.name, status: e.status as string })),
        );
      }
    // Only the FAMILY's usable names count: a receipt activates nothing else
    // (`confirmReceipt`), so a name retained for another listener, or one that
    // stopped qualifying, must not be shown as "waiting for a test" forever.
    const usable = new Set<string>();
    if (b)
      for (const n of await ctx.db
        .query('sniNames')
        .withIndex('by_family_seq', (q) => q.eq('familyId', b.familyId))
        .collect())
        if (n.status === 'active' && n.qualification.state === 'ok') usable.add(n.name);
    const provable = r.names.filter((n) => usable.has(n));
    const nodes = b
      ? (await boundListeners(ctx as never, b)).map(({ relay, listener }) => {
          const active = new Set(
            (listener.tlsNames ?? []).filter((n) => n.status === 'active').map((n) => n.name),
          );
          return {
            relaySlug: relay.slug,
            listenerKey: listener.listenerKey,
            edges: edgesBy.get(listener._id as string) ?? [],
            proven: provable.filter((n) => active.has(n)).length,
            pending: provable.filter((n) => !active.has(n)).length,
            generationProven: receipts.some(
              (x) => x.listenerId === listener._id && x.state === 'confirmed' && x.isWitness,
            ),
          };
        })
      : [];
    return {
      id: r._id as string,
      generation: r.generation,
      phase: r.phase,
      errorCode: r.errorCode ?? null,
      added: r.added.length,
      removed: r.removed.length,
      hasWitness: !!r.witness,
      nodes,
    };
  },
});
