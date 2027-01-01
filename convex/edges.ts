/**
 * Origin EDGE rows: one provider load balancer each. This module owns the row
 * mutations the rotation machine and the reconcile cron drive:
 *
 *  - `insertPlanned` reserves capacity + budget and inserts the row in ONE
 *    transaction (a reservation and its edge commit together);
 *  - `claimOp` / `settleOp` bracket every external provider call so two actions
 *    can never perform the same allocating/destroying call at once, and an
 *    unsettled op blocks opposing work until it is re-observed;
 *  - ledger patches (`applyStepOutcome`, `applyDiscovery`, `recordDescribe`,
 *    `setResourceDeleteState`) record every child resource before anything else
 *    happens.
 *
 * The reconcile cron itself lives in edgeReconcile.ts (it needs the Node
 * provider actions and the rotation machine).
 */
import { nameBlockReader, type NameBlockView } from './probeDomains';
import { locationEdgeCapOf } from './lib/edges/providers/capabilities';
import { parseOptionValues } from './lib/edges/providers/options';
import { ConvexError, v } from 'convex/values';
import { probeReachabilitySummary } from './lib/edges/reachabilityValidators';
import { internalMutation, internalQuery } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { randomHex } from './lib/crypto';
import { reserveAllocation } from './edgeProviderAccounts';
import { defaultLocationOf, liveCountForLocation } from './edgeLocations';
import { EDGE_OBSERVED_PLACEMENT, edgeResourceName } from './lib/edges/accountSettings';
import { dropEdgeFromPool, liveEdgesOfAccount } from './relays';
import { EDGE_LIVE_STATUSES, FLEET_EDGE_PAGE_SIZE } from './lib/edges/pool';
import { parseIntent, parseObservedSettings, type ProvisionIntent } from './lib/edges/intent';
import {
  holdLearnedAddresses,
  needsEndpointVerification,
  verificationBinding,
  verificationCurrent,
  verificationStale,
} from './lib/edges/verification';
import { verificationListenersOf, type VerifiableListener } from './lib/edges/verificationContext';
import { nextFailure } from './lib/edges/rotation';
import { hasOpenName, namesEnabledOf } from './edgeNames';
import { SPEND_CAP_REACHED, capRefusal, edgeCostAt } from './edgePlans';

/** Consecutive `gone` describes before the pool drop + status transition act. */
export const GONE_OBSERVATIONS_REQUIRED = 2;
/**
 * Consecutive `active` describes that OMIT a known address before it is
 * dropped. Same reasoning as GONE: one truncated or narrowed answer must not
 * stop a published edge from rendering.
 */
export const ADDRESS_LOSS_OBSERVATIONS_REQUIRED = 2;

/**
 * The terminal row shape: every large blob (the live snapshot) is cleared so a
 * destroyed edge costs nothing to keep until the retention sweep removes it.
 */
export function destroyedPatch(now: number): Partial<Edge> {
  return {
    status: 'destroyed',
    publication: 'unpublished',
    poolIndex: undefined,
    currentOp: undefined,
    liveSnapshot: undefined,
    liveAt: undefined,
    destroyConfirm: undefined,
    goneObservations: undefined,
    addressLossObservations: undefined,
    destroyedAt: now,
    statusChangedAt: now,
    updatedAt: now,
  };
}

type Edge = Doc<'edges'>;
type Step = Edge['steps'][number];
type Resource = Edge['resources'][number];

/** Re-exported for the callers that iterate statuses (the single list lives in lib/edges/pool.ts). */
export const LIVE_STATUSES = EDGE_LIVE_STATUSES;

/** The statuses of an edge a run is still building. */
const IN_PROGRESS: ReadonlySet<string> = new Set(['planning', 'provisioning', 'verifying']);

const childResource = v.object({
  kind: v.string(),
  resourceId: v.string(),
  ownership: v.union(v.literal('created'), v.literal('adopted')),
  meta: v.optional(v.any()),
});
const addresses = v.object({
  v4: v.optional(v.string()),
  v6: v.optional(v.string()),
  /** L7: the fronted hostname, the only address its members receive. */
  hostname: v.optional(v.string()),
});

/** True when the reconcile cron must settle this edge before anything else. */
export function isDiscoverable(edge: Edge, now: number): boolean {
  if (edge.status === 'destroyed') return false;
  if (edge.currentOp && edge.currentOp.expiresAt < now) return true;
  return edge.steps.some((s) => s.state === 'requested' || s.state === 'unresolved');
}

export function edgeProgress(edge: Edge): { done: number; total: number; percent: number } {
  const total = edge.steps.length;
  const done = edge.steps.filter((s) => s.state === 'done').length;
  return { done, total, percent: total === 0 ? 0 : Math.round((done / total) * 100) };
}

/**
 * What an L7 edge froze about its front when it was planned: the zone, the DNS
 * account writing its records, the TLS configuration and the certificate
 * authority (lib/edges/intent.ts). Null for an L4 edge, or an intent that
 * cannot be read: never the location's or the account's CURRENT values.
 */
export function frozenFrontOf(e: Pick<Edge, 'layer' | 'provisionIntent'>) {
  if ((e.layer ?? 'l4') !== 'l7') return null;
  const intent = parseIntent(e.provisionIntent);
  if (!intent || typeof intent.zoneName !== 'string') return null;
  return {
    zoneName: intent.zoneName,
    dnsAccountId: intent.dnsAccountId ?? null,
    tlsConfigurationId: intent.tlsConfigurationId ?? null,
    certificateAuthority: intent.certificateAuthority ?? null,
  };
}

/**
 * The admin projection of an edge. `listener` (the edge's own listener row)
 * lets the L4 verification view say whether the confirmation is CURRENT; a
 * caller without it gets `current: null` (unknown), never a guess.
 */
export function mapEdgeAdmin(
  e: Edge,
  listener?: VerifiableListener | null,
  names?: NameBlockView | null,
) {
  const required = needsEndpointVerification(e);
  const rec = e.verification;
  const verification = {
    required,
    current: !required ? true : listener ? verificationCurrent(e, listener) : null,
    stale: !required ? false : listener ? verificationStale(e, listener) : null,
    learnedAddress: e.learnedAddresses?.v6 ?? e.learnedAddresses?.v4 ?? null,
    record: rec
      ? {
          rung: rec.rung,
          by: rec.by,
          at: new Date(rec.at).toISOString(),
          method: rec.method,
          listenerKey: rec.listenerKey,
          listenerRevision: rec.listenerRevision,
        }
      : null,
  };
  // FCP's own client check: current while it was taken against the
  // configuration the edge holds now (the same binding a tick binds to).
  const cc = e.clientCheck;
  const binding = cc && listener ? verificationBinding(e, listener) : null;
  const clientCheck = cc
    ? {
        at: new Date(cc.at).toISOString(),
        verdict: cc.verdict,
        ok: cc.ok,
        engines: cc.engines,
        control: cc.control,
        by: cc.by,
        current: listener
          ? !!binding &&
            binding.configHash === cc.configHash &&
            binding.listenerRevision === cc.listenerRevision
          : null,
      }
    : null;
  return {
    verification,
    clientCheck,
    id: e._id as string,
    relayId: e.relayId as string,
    listenerId: e.listenerId as string,
    // Address lanes (convex/edgeLanes.ts): `trusted`, or null for an open one.
    lane: e.lane ?? null,
    // Addresses only for some countries (docs/edges.md): the countries it is handed to, or none.
    audience: e.audience ?? [],
    accountId: (e.accountId as string | undefined) ?? null,
    locationId: (e.locationId as string | undefined) ?? null,
    placeKey: e.placeKey ?? null,
    templateId: (e.templateId as string | undefined) ?? null,
    templateHash: e.templateHash ?? null,
    // The node's options this edge was built with, frozen (null: built before options).
    choices: e.choices !== undefined ? parseOptionValues(e.choices) : null,
    provider: e.provider ?? null,
    managed: e.managed,
    name: e.name,
    steps: e.steps.map((s) => ({
      stepId: s.stepId,
      kind: s.kind,
      state: s.state,
      attempt: s.attempt,
      startedAt: s.startedAt ? new Date(s.startedAt).toISOString() : null,
      finishedAt: s.finishedAt ? new Date(s.finishedAt).toISOString() : null,
    })),
    resources: e.resources.map((r) => ({
      stepId: r.stepId,
      kind: r.kind,
      resourceId: r.resourceId,
      ownership: r.ownership,
      deleteState: r.deleteState,
    })),
    currentOp: e.currentOp
      ? {
          opId: e.currentOp.opId,
          kind: e.currentOp.kind,
          target: e.currentOp.target,
          attempt: e.currentOp.attempt,
          claimedAt: new Date(e.currentOp.claimedAt).toISOString(),
          expiresAt: new Date(e.currentOp.expiresAt).toISOString(),
        }
      : null,
    listeners: e.listeners,
    addresses: {
      v4: e.addresses.v4 ?? null,
      v6: e.addresses.v6 ?? null,
      hostname: e.addresses.hostname ?? null,
    },
    layer: e.layer ?? 'l4',
    front: frozenFrontOf(e),
    readiness: e.readiness
      ? {
          dns: e.readiness.dns,
          certificate: e.readiness.certificate,
          front: e.readiness.front,
          checkedAt: new Date(e.readiness.checkedAt).toISOString(),
        }
      : null,
    // The binding itself stays server-side (ids + hashes). `current` is the
    // cheap display answer: passing, unexpired and taken against the hostname
    // the edge now carries. The authoritative gate re-derives the WHOLE binding
    // inside the publishing mutation (origins.checkPublishable), which can also
    // see a slot or profile write this view cannot.
    frontQualification: e.frontQualification
      ? {
          ok: e.frontQualification.ok,
          code: e.frontQualification.code ?? null,
          checkedAt: new Date(e.frontQualification.checkedAt).toISOString(),
          expiresAt: new Date(e.frontQualification.expiresAt).toISOString(),
          current:
            e.frontQualification.ok &&
            e.frontQualification.expiresAt > Date.now() &&
            e.frontQualification.binding.hostname === (e.addresses.hostname ?? ''),
        }
      : null,
    publication: e.publication,
    poolIndex: e.poolIndex ?? null,
    publishedAt: e.publishedAt ? new Date(e.publishedAt).toISOString() : null,
    status: e.status,
    statusChangedAt: new Date(e.statusChangedAt).toISOString(),
    health: e.health,
    lastHealthAt: e.lastHealthAt ? new Date(e.lastHealthAt).toISOString() : null,
    liveAt: e.liveAt ? new Date(e.liveAt).toISOString() : null,
    reachability: e.reachability
      ? {
          byCountry: e.reachability.byCountry.map((c) => ({
            ...c,
            lastAt: new Date(c.lastAt).toISOString(),
          })),
          updatedAt: new Date(e.reachability.updatedAt).toISOString(),
        }
      : null,
    // A front's base domain, and where its name or its whole domain is blocked
    // (convex/probeDomains.ts `nameBlockReader`); absent for a caller without it.
    baseDomain: names?.baseDomain ?? null,
    nameBlocks: names?.nameBlocks ?? [],
    destroyAttempts: e.destroyAttempts,
    failure: e.failure ?? null,
    waiting: e.waiting
      ? {
          step: e.waiting.step,
          code: e.waiting.code,
          since: new Date(e.waiting.since).toISOString(),
        }
      : null,
    burnedAt: e.burnedAt ? new Date(e.burnedAt).toISOString() : null,
    drainUntil: e.drainUntil ? new Date(e.drainUntil).toISOString() : null,
    // A drained L7 front held up for apps that have not refreshed (counts only).
    drainHold:
      e.drainHold &&
      e.drainHold.releasedAt === undefined &&
      e.status === 'draining' &&
      // A record of an earlier drain (kept as a spare, published, drained again) says nothing.
      e.drainHold.since === e.statusChangedAt
        ? {
            until: new Date(e.drainHold.until).toISOString(),
            holders: e.drainHold.holders ?? null,
            keys: e.drainHold.keys ?? null,
            countedAt: e.drainHold.at ? new Date(e.drainHold.at).toISOString() : null,
          }
        : null,
    destroyedAt: e.destroyedAt ? new Date(e.destroyedAt).toISOString() : null,
    progress: edgeProgress(e),
    createdAt: new Date(e._creationTime).toISOString(),
    updatedAt: new Date(e.updatedAt).toISOString(),
  };
}

// --- reads ----------------------------------------------------------------------------

export const get = internalQuery({
  args: { id: v.id('edges') },
  handler: (ctx, { id }) => ctx.db.get(id),
});

/**
 * The frozen intent of one edge (the DNS account / zone a later call must use).
 * Read by the "use node" adapter loader, which cannot define queries itself.
 */
export const intentOf = internalQuery({
  args: { edgeId: v.id('edges') },
  handler: async (ctx, { edgeId }) => {
    const edge = await ctx.db.get(edgeId);
    return edge ? parseIntent(edge.provisionIntent) : null;
  },
});

export const listByRelayForAdmin = internalQuery({
  args: { relayId: v.id('relays') },
  handler: async (ctx, { relayId }) => {
    const relay = await ctx.db.get(relayId);
    const raw = await ctx.db
      .query('relayListeners')
      .withIndex('by_relay', (q) => q.eq('relayId', relayId))
      .collect();
    const listeners = relay ? await verificationListenersOf(ctx.db, relay, raw) : [];
    const names = await nameBlockReader(ctx.db);
    return (
      await ctx.db
        .query('edges')
        .withIndex('by_relay_status', (q) => q.eq('relayId', relayId))
        .collect()
    )
      .sort(
        (a, b) => (a.poolIndex ?? 99) - (b.poolIndex ?? 99) || b._creationTime - a._creationTime,
      )
      .map((e) =>
        mapEdgeAdmin(
          e,
          listeners.find((l) => l._id === e.listenerId),
          names(e),
        ),
      );
  },
});

/**
 * One page of the non-destroyed edges in one status, for the reconcile cron:
 * it pages through every live status (`allLiveEdges` in edgeReconcile.ts), so
 * a fleet of any size is read whole, each page within its own read budget.
 */
export const listLive = internalQuery({
  args: { status: v.string(), cursor: v.union(v.string(), v.null()) },
  handler: async (ctx, { status, cursor }) => {
    if (!(LIVE_STATUSES as readonly string[]).includes(status))
      throw new ConvexError({ code: 'validation', message: 'Not a live edge status' });
    const page = await ctx.db
      .query('edges')
      .withIndex('by_status', (q) => q.eq('status', status as Edge['status']))
      .paginate({ numItems: FLEET_EDGE_PAGE_SIZE, cursor });
    return { page: page.page, isDone: page.isDone, continueCursor: page.continueCursor };
  },
});

/**
 * Live edge count per account (the `maxLiveEdges` capacity gate), excluding
 * destroyed rows AND observe-only ones: an unmanaged edge was not provisioned
 * by FCP, is never destroyed by FCP and costs the account nothing FCP decided
 * to spend, so counting it would shrink the account's usable capacity for good.
 */
export async function liveCountForAccount(
  ctx: { db: import('./_generated/server').DatabaseReader },
  accountId: Id<'edgeProviderAccounts'>,
): Promise<number> {
  const rows = await liveEdgesOfAccount(ctx.db, accountId);
  return rows.filter((e) => e.managed).length;
}

// --- writes ---------------------------------------------------------------------------

export interface PlannedEdgeInput {
  relayId: Id<'relays'>;
  listenerId: Id<'relayListeners'>;
  accountId: Id<'edgeProviderAccounts'>;
  /** The location the edge is created in (the account's default when absent). */
  locationId?: Id<'edgeLocations'> | null;
  templateId?: Id<'edgeTemplates'> | null;
  templateHash: string;
  /** With a node's choices: the location's own template hash and the choices (JSON), frozen. */
  baseTemplateHash?: string;
  choices?: string;
  listeners: Array<{
    edgePort: number;
    originAddress: string;
    originPort: number;
    transport?: 'tcp' | 'udp';
  }>;
  steps: Array<{
    id: string;
    kind: string;
    resourceName: string;
    discoverability?: 'by_name' | 'by_tag' | 'none';
  }>;
  nameNonce?: string;
  /** L7 only: the frozen intent + its layer (lib/edges/intent.ts). */
  layer?: 'l4' | 'l7';
  provisionIntent?: ProvisionIntent | null;
  /** The load balancer size the edge builds (its effective template's), frozen for its cost. */
  planSize?: string | null;
  /** Made for these countries (a node's pick for them): `edges.audienceIntent`. */
  audienceIntent?: string[] | null;
}

/**
 * Reserve capacity + one allocation and insert the planned edge, atomically
 * (shared by the mutation below and the rotation machine's selection commit).
 * Throws typed codes: origin.capacity, origin.budget.
 */
export async function insertPlannedEdge(
  ctx: { db: import('./_generated/server').DatabaseWriter },
  a: PlannedEdgeInput,
): Promise<{ id: Id<'edges'>; name: string }> {
  const [origin, account] = await Promise.all([ctx.db.get(a.relayId), ctx.db.get(a.accountId)]);
  if (!origin) throw new ConvexError({ code: 'not_found', message: 'Origin not found' });
  if (!account) throw new ConvexError({ code: 'not_found', message: 'Account not found' });
  // Where the edge lives, frozen on the row with a copy of its placement: every
  // later step, describe and destroy acts there, whatever the location becomes.
  const location = a.locationId
    ? await ctx.db.get(a.locationId)
    : await defaultLocationOf(ctx.db, account);
  if (!location || location.accountId !== account._id)
    throw new ConvexError({
      code: 'edge.no_location',
      message: 'The account has no such location',
    });
  const live = await liveCountForAccount(ctx, a.accountId);
  if (live >= account.maxLiveEdges) {
    throw new ConvexError({ code: 'edge.capacity', message: 'Account is at its live-edge cap' });
  }
  // The location's own cap, under its provider's (a Spectrum zone holds one).
  const locationCap = locationEdgeCapOf(account.provider, location.maxLiveEdges);
  if (locationCap !== null && (await liveCountForLocation(ctx.db, location)) >= locationCap)
    throw new ConvexError({
      code: 'edge.location_capacity',
      message: 'The location is at its live-edge cap',
    });
  // The budget guard (an account with a monthly cap): the edge's cost at its
  // size here, added to the account's estimate, must not pass the cap.
  if (typeof account.cost?.monthlyCap === 'number') {
    const each = (await edgeCostAt(ctx.db, account, location._id, a.planSize ?? null)).cost;
    if (await capRefusal(ctx, account, each))
      throw new ConvexError({
        code: `edge.${SPEND_CAP_REACHED}`,
        message: 'The account would pass its monthly spend cap',
      });
  }
  if (!(await reserveAllocation(ctx, a.accountId))) {
    throw new ConvexError({
      code: 'edge.budget',
      message: 'Account allocation budget exhausted for today',
    });
  }
  const now = Date.now();
  const name = edgeResourceName(origin.slug, a.nameNonce ?? randomHex(4));
  // A value the location leaves to the provider's default (Scaleway: the API
  // key's default project) is frozen as it is NOW: a later key whose default
  // differs must not send this edge's discovery or destroy somewhere else.
  const placement: Record<string, unknown> = { ...(location.placement as object) };
  const observed = parseObservedSettings(account.observedSettings);
  for (const [key, { fact }] of Object.entries(EDGE_OBSERVED_PLACEMENT[account.provider]))
    if ((placement[key] === undefined || placement[key] === '') && observed[fact])
      placement[key] = observed[fact];
  const id = await ctx.db.insert('edges', {
    relayId: a.relayId,
    listenerId: a.listenerId,
    accountId: a.accountId,
    locationId: location._id,
    placeKey: location.placeKey,
    placement: placement as typeof location.placement,
    templateId: a.templateId ?? undefined,
    templateHash: a.templateHash,
    ...(a.choices !== undefined
      ? { choices: a.choices, baseTemplateHash: a.baseTemplateHash ?? a.templateHash }
      : {}),
    provider: account.provider,
    ...(a.planSize ? { planSize: a.planSize } : {}),
    ...(a.audienceIntent?.length ? { audienceIntent: a.audienceIntent } : {}),
    managed: true,
    name,
    steps: a.steps.map((s) => ({
      stepId: s.id,
      kind: s.kind,
      resourceName: s.resourceName,
      discoverability: s.discoverability,
      state: 'pending' as const,
      attempt: 0,
    })),
    resources: [],
    listeners: a.listeners,
    addresses: {},
    layer: a.layer ?? 'l4',
    // Planned while names for addresses are on: it gets one once addressed
    // (edgeNames.ts). An address planned before keeps its IP.
    ...((a.layer ?? 'l4') === 'l4' && (await namesEnabledOf(ctx.db)) ? { nameWanted: true } : {}),
    // Frozen here and never recomputed: every later step, discovery, describe
    // and destroy reads this instead of the account settings or the template.
    provisionIntent: a.provisionIntent ? JSON.stringify(a.provisionIntent) : undefined,
    publication: 'unpublished',
    status: 'planning',
    statusChangedAt: now,
    health: 'unknown',
    destroyAttempts: 0,
    updatedAt: now,
  });
  return { id, name };
}

/**
 * Claim the single in-flight external operation on an edge. Refuses while an
 * unexpired op is open. An EXPIRED op may be replaced only by an observing op
 * (`discover` / `poll_step`), never by another allocating/destroying call: the
 * unknown outcome must be read back first.
 */
export const claimOp = internalMutation({
  args: {
    edgeId: v.id('edges'),
    kind: v.union(
      v.literal('provision_step'),
      v.literal('poll_step'),
      v.literal('discover'),
      v.literal('destroy_step'),
    ),
    target: v.string(),
    claimMs: v.number(),
  },
  handler: async (ctx, { edgeId, kind, target, claimMs }) => {
    const edge = await ctx.db.get(edgeId);
    if (!edge) throw new ConvexError({ code: 'not_found', message: 'Edge not found' });
    const now = Date.now();
    if (edge.currentOp) {
      if (edge.currentOp.expiresAt > now)
        return { ok: false as const, code: 'edge.op_busy' as const };
      if (kind === 'provision_step' || kind === 'destroy_step')
        return { ok: false as const, code: 'edge.op_unsettled' as const };
    }
    const prevAttempt = edge.currentOp?.target === target ? edge.currentOp.attempt : 0;
    const op = {
      opId: randomHex(8),
      kind,
      target,
      attempt: prevAttempt + 1,
      claimedAt: now,
      expiresAt: now + claimMs,
    };
    // A provision step's `startedAt` is stamped WITH THE CLAIM, not with its
    // settle: the request is about to leave, and a lost settle would otherwise
    // leave discovery without a reference time. Discovery's settle floor
    // ("has enough time passed that an empty listing proves absence?") is
    // measured from it, so an unstamped step would let a slow compound create
    // be re-run seconds later and allocate a second, orphaned resource.
    // Stamped on EVERY claim: a step sent again (a refusal that may pass, a
    // create confirmed absent) is a new request with a settle window of its
    // own, and the first try's time would already be past the floor.
    const stamped = kind === 'provision_step' && edge.steps.some((s) => s.stepId === target);
    await ctx.db.patch(edgeId, {
      currentOp: op,
      ...(stamped
        ? { steps: edge.steps.map((s) => (s.stepId === target ? { ...s, startedAt: now } : s)) }
        : {}),
      updatedAt: now,
    });
    return { ok: true as const, opId: op.opId, attempt: op.attempt };
  },
});

/** Release the op (only by its holder) and apply the observed outcome. */
export const settleOp = internalMutation({
  args: {
    edgeId: v.id('edges'),
    opId: v.string(),
    stepPatch: v.optional(
      v.object({
        stepId: v.string(),
        state: v.string(),
        opRef: v.optional(v.union(v.string(), v.null())),
        attempt: v.optional(v.number()),
        /** Consecutive unresolved discovery passes; `finished`/`done` resets it. */
        discoverAttempts: v.optional(v.number()),
        started: v.optional(v.boolean()),
        finished: v.optional(v.boolean()),
      }),
    ),
    addResources: v.optional(v.array(childResource)),
    addresses: v.optional(addresses),
    status: v.optional(v.string()),
    health: v.optional(v.string()),
    failure: v.optional(
      v.object({
        step: v.string(),
        code: v.optional(v.string()),
        status: v.optional(v.number()),
        detail: v.optional(v.string()),
      }),
    ),
    resourceDeleteState: v.optional(
      v.array(v.object({ resourceId: v.string(), deleteState: v.string() })),
    ),
    /** What the step waits on (a code), or null: it no longer waits on anything known. */
    waiting: v.optional(v.union(v.null(), v.object({ step: v.string(), code: v.string() }))),
  },
  handler: async (ctx, a) => {
    const edge = await ctx.db.get(a.edgeId);
    if (!edge) return { ok: false as const };
    if (!edge.currentOp || edge.currentOp.opId !== a.opId) return { ok: false as const };
    const now = Date.now();
    const patch: Partial<Edge> = { currentOp: undefined, updatedAt: now };
    if (a.stepPatch) {
      patch.steps = edge.steps.map((s) =>
        s.stepId === a.stepPatch!.stepId
          ? {
              ...s,
              state: a.stepPatch!.state as Step['state'],
              opRef: a.stepPatch!.opRef === null ? undefined : (a.stepPatch!.opRef ?? s.opRef),
              attempt: a.stepPatch!.attempt ?? s.attempt,
              discoverAttempts:
                a.stepPatch!.discoverAttempts ??
                (a.stepPatch!.state === 'done' || a.stepPatch!.state === 'pending'
                  ? undefined
                  : s.discoverAttempts),
              startedAt: a.stepPatch!.started ? (s.startedAt ?? now) : s.startedAt,
              finishedAt: a.stepPatch!.finished ? now : s.finishedAt,
            }
          : s,
      );
    }
    if (a.addResources && a.addResources.length > 0) {
      // A shared object this edge CREATED (the account's wildcard and its ACME
      // record) is remembered on the account: the proof that FCP ordered it,
      // which its removal requires (another edge's destroy never deletes it).
      const ordered = a.addResources
        .filter(
          (r) =>
            r.ownership === 'created' &&
            (r.meta as { shared?: unknown } | undefined)?.shared === true,
        )
        .map((r) => `${r.kind}:${r.resourceId}`);
      if (ordered.length > 0 && edge.accountId) {
        const acct = await ctx.db.get(edge.accountId);
        if (acct) {
          const was = acct.orderedSharedResources ?? [];
          const next = [...was.filter((x) => !ordered.includes(x)), ...ordered].slice(-50);
          await ctx.db.patch(acct._id, { orderedSharedResources: next });
        }
      }
      const known = new Set(edge.resources.map((r) => `${r.kind}:${r.resourceId}`));
      const stepId = a.stepPatch?.stepId ?? 'describe';
      const added: Resource[] = [];
      for (const r of a.addResources) {
        const key = `${r.kind}:${r.resourceId}`;
        if (known.has(key)) continue;
        known.add(key);
        added.push({
          stepId,
          kind: r.kind,
          resourceId: r.resourceId,
          ownership: r.ownership,
          deleteState: 'present',
          meta: r.meta !== undefined ? JSON.stringify(r.meta) : undefined,
        });
      }
      patch.resources = [...edge.resources, ...added];
    }
    if (a.addresses)
      patch.addresses = {
        v4: a.addresses.v4 ?? edge.addresses.v4,
        v6: a.addresses.v6 ?? edge.addresses.v6,
        hostname: a.addresses.hostname ?? edge.addresses.hostname,
      };
    // A run that ENDED (failed, cancelled) while this call was out is not
    // brought back to life by its settle: what the call built is recorded
    // above, and the edge stays where the reconcile destroys it.
    const ended = edge.status === 'failed' || edge.status === 'cancelled';
    if (a.status && a.status !== edge.status && !(ended && IN_PROGRESS.has(a.status))) {
      patch.status = a.status as Edge['status'];
      patch.statusChangedAt = now;
      if (a.status === 'destroyed') Object.assign(patch, destroyedPatch(now));
    }
    if (a.health) {
      patch.health = a.health as Edge['health'];
      patch.lastHealthAt = now;
    }
    if (a.failure) patch.failure = nextFailure(edge.failure, a.failure);
    // A step that settles any way but `requested` (done by discovery, a
    // thrown poll) no longer waits on what it was held up by.
    const settledOtherwise =
      a.stepPatch !== undefined &&
      a.stepPatch.state !== 'requested' &&
      edge.waiting?.step === a.stepPatch.stepId;
    if (a.waiting === null || (a.waiting === undefined && settledOtherwise))
      patch.waiting = undefined;
    else if (a.waiting) {
      const same = edge.waiting?.step === a.waiting.step && edge.waiting.code === a.waiting.code;
      patch.waiting = { ...a.waiting, since: same ? edge.waiting!.since : now };
    }
    if (a.resourceDeleteState) {
      const map = new Map(
        a.resourceDeleteState.map((r) => [r.resourceId, r.deleteState as Resource['deleteState']]),
      );
      patch.resources = (patch.resources ?? edge.resources).map((r) =>
        map.has(r.resourceId) ? { ...r, deleteState: map.get(r.resourceId)! } : r,
      );
    }
    await ctx.db.patch(a.edgeId, patch);
    return { ok: true as const };
  },
});

/**
 * An address that wants a name gets a pass the moment it is active with a
 * new IPv4 (made active, or re-addressed); the reconcile pass would get to it
 * within five minutes anyway.
 */
export async function scheduleNameOnAddress(
  ctx: { scheduler: import('./_generated/server').MutationCtx['scheduler'] },
  before: Pick<Edge, 'nameWanted' | 'status' | 'addresses'>,
  after: Pick<Edge, '_id' | 'nameWanted' | 'status' | 'addresses' | 'managed'>,
) {
  if (!after.nameWanted || !after.managed || after.status !== 'active' || !after.addresses.v4)
    return;
  if (before.status === 'active' && before.addresses.v4 === after.addresses.v4) return;
  await ctx.scheduler.runAfter(0, internal.edgeNameOps.work, { edgeId: after._id });
}

/** Status / publication changes outside an op (the rotation machine's advance path). */
export const patchEdge = internalMutation({
  args: {
    edgeId: v.id('edges'),
    status: v.optional(v.string()),
    publication: v.optional(v.string()),
    poolIndex: v.optional(v.union(v.number(), v.null())),
    drainUntil: v.optional(v.union(v.number(), v.null())),
    burnedAt: v.optional(v.number()),
    failure: v.optional(
      v.object({
        step: v.string(),
        code: v.optional(v.string()),
        status: v.optional(v.number()),
        detail: v.optional(v.string()),
      }),
    ),
    destroyAttemptsDelta: v.optional(v.number()),
    /** Consecutive unresolved confirms for the destroy walk's current resource (null = clear). */
    destroyConfirm: v.optional(
      v.union(v.object({ resourceId: v.string(), attempts: v.number() }), v.null()),
    ),
    stepStates: v.optional(v.array(v.object({ stepId: v.string(), state: v.string() }))),
    liveSnapshot: v.optional(v.string()),
    // The schema's own shape (it lands in edges.reachability as is).
    reachability: v.optional(probeReachabilitySummary),
  },
  handler: async (ctx, a) => {
    const edge = await ctx.db.get(a.edgeId);
    if (!edge) return null;
    const now = Date.now();
    const patch: Partial<Edge> = { updatedAt: now };
    if (a.status && a.status !== edge.status) {
      patch.status = a.status as Edge['status'];
      patch.statusChangedAt = now;
      if (a.status === 'destroyed') Object.assign(patch, destroyedPatch(now));
    }
    if (a.destroyConfirm !== undefined) patch.destroyConfirm = a.destroyConfirm ?? undefined;
    if (a.publication) patch.publication = a.publication as Edge['publication'];
    if (a.poolIndex !== undefined) patch.poolIndex = a.poolIndex ?? undefined;
    if (a.drainUntil !== undefined) patch.drainUntil = a.drainUntil ?? undefined;
    if (a.burnedAt !== undefined) patch.burnedAt = a.burnedAt;
    if (a.failure) patch.failure = nextFailure(edge.failure, a.failure);
    if (a.destroyAttemptsDelta)
      patch.destroyAttempts = edge.destroyAttempts + a.destroyAttemptsDelta;
    if (a.stepStates) {
      const m = new Map(a.stepStates.map((s) => [s.stepId, s.state as Step['state']]));
      patch.steps = edge.steps.map((s) =>
        m.has(s.stepId) ? { ...s, state: m.get(s.stepId)! } : s,
      );
    }
    if (a.liveSnapshot !== undefined) {
      patch.liveSnapshot = a.liveSnapshot.slice(0, 200_000);
      patch.liveAt = now;
    }
    if (a.reachability !== undefined) patch.reachability = a.reachability as Edge['reachability'];
    await ctx.db.patch(a.edgeId, patch);
    return null;
  },
});

/**
 * Record a describe() result: addresses, health, and any newly visible child
 * resources. A `gone` state is acted on only after GONE_OBSERVATIONS_REQUIRED
 * consecutive gone describes (an auth-shaped 404 or one blip must not drop a
 * published edge); when it acts, the pool drop + epoch bump happen in THIS
 * mutation together with the status transition, never in a second one.
 * Returns whether the edge was dropped from the published pool.
 */
const readinessState = v.union(
  v.literal('ready'),
  v.literal('pending'),
  v.literal('failed'),
  v.literal('unknown'),
);

/** The `front` readiness dimension: only a current, passing qualification is `ready`. */
function frontReadiness(edge: Edge, now: number): 'ready' | 'pending' | 'failed' | 'unknown' {
  const q = edge.frontQualification;
  if (!q) return 'unknown';
  if (!q.ok) return 'failed';
  return q.expiresAt > now ? 'ready' : 'pending';
}

export const recordDescribe = internalMutation({
  args: {
    edgeId: v.id('edges'),
    state: v.string(),
    addresses,
    health: v.string(),
    resources: v.optional(v.array(childResource)),
    /** L7 adapters only: the DNS + certificate dimensions they can observe. */
    readiness: v.optional(v.object({ dns: readinessState, certificate: readinessState })),
    /**
     * A new edge whose every step is done but whose certificate the provider
     * still waits on (a code from `L7_CERTIFICATE_CODES`), kept as `waiting`
     * like a step's; null clears it. Absent leaves it as it is.
     */
    waiting: v.optional(v.union(v.null(), v.object({ step: v.string(), code: v.string() }))),
    /**
     * The public port the provider gave the edge (a provider that picks it,
     * LocalToNet). An ACTIVE describe of a one-listener edge records it as
     * that listener's edge port: what members dial and what an operator's
     * test confirmed (a new port is a new endpoint to test).
     */
    edgePort: v.optional(v.number()),
  },
  handler: async (ctx, a) => {
    const edge = await ctx.db.get(a.edgeId);
    if (!edge) return null;
    const now = Date.now();
    const listenersNext =
      a.state === 'active' &&
      a.edgePort !== undefined &&
      Number.isInteger(a.edgePort) &&
      a.edgePort >= 1 &&
      a.edgePort <= 65535 &&
      edge.listeners.length === 1 &&
      edge.listeners[0]!.edgePort !== a.edgePort
        ? [{ ...edge.listeners[0]!, edgePort: a.edgePort }]
        : null;
    const known = new Set(edge.resources.map((r) => `${r.kind}:${r.resourceId}`));
    const added: Resource[] = [];
    for (const r of a.resources ?? []) {
      const key = `${r.kind}:${r.resourceId}`;
      if (known.has(key)) continue;
      known.add(key);
      added.push({
        stepId: 'describe',
        kind: r.kind,
        resourceId: r.resourceId,
        ownership: r.ownership,
        deleteState: 'present',
        meta: r.meta !== undefined ? JSON.stringify(r.meta) : undefined,
      });
    }
    // An ACTIVE describe is authoritative for the address set: a family the
    // provider no longer returns (detached floating IP, dropped v6) must stop
    // rendering. Pending/gone/unknown states keep the last known addresses
    // (still allocating, or kept for the ledger).
    //
    // Losing an address is as consequential as losing the whole edge (it stops
    // rendering and can unpublish it), so it takes the same TWO consecutive
    // observations a `gone` transition does: a single narrowed credential, a
    // truncated listing or one API blip must not wipe a published address. The
    // first such describe only counts; the second applies it.
    const known4 = edge.addresses.v4;
    const known6 = edge.addresses.v6;
    const knownName = edge.addresses.hostname;
    const losesAddress =
      a.state === 'active' &&
      ((!!known4 && !a.addresses.v4) ||
        (!!known6 && !a.addresses.v6) ||
        (!!knownName && !a.addresses.hostname));
    const addressLossObservations = losesAddress ? (edge.addressLossObservations ?? 0) + 1 : 0;
    const applyLoss = addressLossObservations >= ADDRESS_LOSS_OBSERVATIONS_REQUIRED;
    const keepKnown = losesAddress && !applyLoss;
    const reported =
      a.state === 'active' && !keepKnown
        ? { v4: a.addresses.v4, v6: a.addresses.v6, hostname: a.addresses.hostname }
        : {
            v4: a.addresses.v4 ?? known4,
            v6: a.addresses.v6 ?? known6,
            hostname: a.addresses.hostname ?? knownName,
          };
    // A family a confirmed L4 edge did not have is held apart until it is
    // tested (lib/edges/verification.ts `holdLearnedAddresses`); only an
    // active describe decides what is held, the others keep it.
    const held =
      a.state === 'active'
        ? holdLearnedAddresses(edge, reported)
        : { addresses: reported, learned: edge.learnedAddresses ?? undefined };
    const addressesNext = held.addresses;
    let resources = added.length > 0 ? [...edge.resources, ...added] : edge.resources;
    let transition: Partial<Edge> = {};
    const gone = a.state === 'gone' && edge.status !== 'destroyed';
    const goneObservations = gone ? (edge.goneObservations ?? 0) + 1 : 0;
    let dropped = false;
    let acted = false;
    if (gone && goneObservations >= GONE_OBSERVATIONS_REQUIRED) {
      const origin = await ctx.db.get(edge.relayId);
      // Nothing bypasses a quarantine, not even a drift drop: keep counting and
      // act once the operator has resolved it.
      if (origin && !origin.quarantine) {
        acted = true;
        // The load balancer itself is gone; its ledger entry is settled. Anything
        // else still `present` (a floating IP, a delegated address) is billable
        // and must go through the destroy path — only then is the edge destroyed.
        resources = resources.map((r) =>
          r.kind === 'lb' ? { ...r, deleteState: 'confirmed_gone' as const } : r,
        );
        const leftovers = resources.some((r) => r.deleteState !== 'confirmed_gone');
        transition = leftovers
          ? {
              status: 'destroying',
              destroyAttempts: 0,
              currentOp: undefined,
              statusChangedAt: now,
              publication: 'unpublished',
              poolIndex: undefined,
            }
          : destroyedPatch(now);
        // Same transaction: out of the pool / standby list, epoch bumped, audited.
        const r = await dropEdgeFromPool(ctx, origin, edge, { reason: 'provider_gone' });
        dropped = r.inPool && r.dropped;
      }
    }
    await ctx.db.patch(a.edgeId, {
      addresses: addressesNext,
      learnedAddresses: held.learned,
      health: a.health as Edge['health'],
      lastHealthAt: now,
      ...(resources !== edge.resources ? { resources } : {}),
      ...(listenersNext ? { listeners: listenersNext } : {}),
      goneObservations: acted || !gone ? undefined : goneObservations,
      addressLossObservations: keepKnown ? addressLossObservations : undefined,
      // `front` is not the adapter's to judge (DNS existence is not a working
      // front): it follows the stored end-to-end qualification.
      ...(a.readiness
        ? {
            readiness: {
              dns: a.readiness.dns,
              certificate: a.readiness.certificate,
              front: frontReadiness(edge, now),
              checkedAt: now,
            },
          }
        : {}),
      ...(a.waiting === null && edge.waiting ? { waiting: undefined } : {}),
      ...(a.waiting
        ? {
            waiting: {
              ...a.waiting,
              since:
                edge.waiting?.step === a.waiting.step && edge.waiting.code === a.waiting.code
                  ? edge.waiting.since
                  : now,
            },
          }
        : {}),
      ...transition,
      updatedAt: now,
    });
    await scheduleNameOnAddress(ctx, edge, {
      ...edge,
      addresses: addressesNext,
      ...(transition as Partial<Edge>),
    });
    // Gone at the provider: its address is released now, so its name goes at
    // once rather than at the next reconcile pass.
    if (acted && (await hasOpenName(ctx.db, a.edgeId)))
      await ctx.scheduler.runAfter(0, internal.edgeNameOps.work, { edgeId: a.edgeId });
    return {
      dropped,
      goneObservations: acted ? 0 : goneObservations,
      acted,
      addressLossObservations: keepKnown ? addressLossObservations : 0,
    };
  },
});

// --- external locks ---------------------------------------------------------------------
//
// `claimOp` serialises work on ONE edge. Some provider writes touch something
// SEVERAL edges share: a zone's rulesets, a service's version chain. Two edges
// provisioning at once would each read the shared object, each write it, and the
// second would silently replace the first's change. `externalLocks` is the claim
// on the shared thing, with the same unknown-outcome discipline as `currentOp`:
// an EXPIRED, unsettled lock is not stolen: the holder must re-observe what its
// write did first, so the second edge waits rather than writing over a result
// nobody has read.

/** How an expired lock surfaces to the caller (the rotation logs it and retries). */
export const LOCK_UNSETTLED = 'edge.lock_unsettled' as const;

export const claimExternalLock = internalMutation({
  args: {
    key: v.string(),
    edgeId: v.id('edges'),
    opId: v.string(),
    ttlMs: v.number(),
  },
  handler: async (ctx, { key, edgeId, opId, ttlMs }) => {
    const now = Date.now();
    const existing = await ctx.db
      .query('externalLocks')
      .withIndex('by_key', (q) => q.eq('key', key))
      .unique();
    if (existing) {
      // The holder re-entering its own claim extends it (one edge, one op).
      if (existing.holderEdgeId === edgeId) {
        await ctx.db.patch(existing._id, { opId, claimedAt: now, expiresAt: now + ttlMs });
        return { ok: true as const, opId };
      }
      if (existing.expiresAt > now) return { ok: false as const, code: 'edge.lock_busy' as const };
      // An account-level holder that never released (its action died): what it
      // did is re-read by the step that takes over, which finds the object or
      // orders it again, so an expired one is simply taken.
      if (!existing.holderEdgeId) {
        await ctx.db.patch(existing._id, {
          holderEdgeId: edgeId,
          holderAccountId: undefined,
          opId,
          claimedAt: now,
          expiresAt: now + ttlMs,
        });
        return { ok: true as const, opId };
      }
      // Expired and never settled: the previous holder's outcome is UNKNOWN.
      // Blocking here is the whole point: its discovery pass settles the lock.
      return { ok: false as const, code: LOCK_UNSETTLED };
    }
    await ctx.db.insert('externalLocks', {
      key,
      holderEdgeId: edgeId,
      opId,
      claimedAt: now,
      expiresAt: now + ttlMs,
    });
    return { ok: true as const, opId };
  },
});

/** Release a lock; only its holder (by opId) may, so a stale actor cannot free it. */
export const settleExternalLock = internalMutation({
  args: { key: v.string(), opId: v.string() },
  handler: async (ctx, { key, opId }) => {
    const row = await ctx.db
      .query('externalLocks')
      .withIndex('by_key', (q) => q.eq('key', key))
      .unique();
    if (!row || row.opId !== opId) return { ok: false as const };
    await ctx.db.delete(row._id);
    return { ok: true as const };
  },
});

/**
 * Release every lock an edge holds, whatever their opId: used when the edge's
 * own op is settled after a lost response (the outcome has been re-observed, so
 * the shared object is safe for the next writer) and when it is destroyed.
 */
export const releaseExternalLocksOf = internalMutation({
  args: { edgeId: v.id('edges'), keys: v.optional(v.array(v.string())) },
  handler: async (ctx, { edgeId, keys }) => {
    let released = 0;
    for (const key of keys ?? []) {
      const row = await ctx.db
        .query('externalLocks')
        .withIndex('by_key', (q) => q.eq('key', key))
        .unique();
      if (row && row.holderEdgeId === edgeId) {
        await ctx.db.delete(row._id);
        released++;
      }
    }
    return { released };
  },
});
