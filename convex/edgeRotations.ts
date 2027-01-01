/**
 * Origin ROTATION machine: the only path that provisions, publishes and replaces
 * edges with a template-Host flip. One rotation row per run; the origin holds
 * at most one active rotation.
 *
 *   select → provisioning → verifying → publishing → host_flipping → confirming → finalizing → done
 *                                                           ↘ rolling_back → rolled_back | quarantined
 *   (failed / cancelled from the early phases)
 *
 * Contract (see docs/edges.md):
 *  - every DB change is an isolate mutation guarded by `stepVersion`; the `step`
 *    action (isolate) does one bounded unit of work per invocation and NEVER
 *    schedules itself: the mutation that records its outcome schedules the next
 *    step (mutation scheduling is transactional), and the reconcile cron re-kicks
 *    a rotation whose `nextStepAt` went stale (crashed action).
 *  - every external write (provider step, Host PATCH) is bracketed by an
 *    operation claim on the edge / rotation; an unsettled claim is re-observed
 *    (discover / list Hosts) before anything allocating or destroying runs again.
 *  - Hosts are observe-then-write: the plan is captured from the live list at the
 *    start of the flip; a planned Host that disappears or changes transport is
 *    `hosts_changed`, which rolls back, never converges.
 *  - a rollback that cannot converge QUARANTINES the origin; nothing bypasses it.
 */
import {
  isOwnAddress,
  ownBudgetKey,
  ownBudgetPerDay,
  ownCodesOf,
  ownReplacesToday,
  withOwnReplace,
} from './lib/edges/ownPools';
import { ConvexError, v } from 'convex/values';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import type { ActionCtx, MutationCtx, QueryCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { sanitizeAuditPayload, writeAuditLog, type AuditEntry } from './lib/audit';
import { randomHex } from './lib/crypto';
import { appendRunEvent } from './lib/edges/setupRuns';
import { cloudFrontPolicyLockKey, fastlyCertificateLockKey } from './lib/edges/lockKeys';
import { assertNoRelayPanelClaim } from './lib/edges/relayGuards';
import {
  EDGE_PLUMBING,
  originPolicy,
  resolveEdgeConfig,
  edgeMs,
  type EdgeConfig,
} from './lib/edgeConfig';
import {
  checkPublishable,
  liveEdgesOfAccount,
  liveEdgesOfRelay,
  managedLiveOfAccount,
  poolAdmitOf,
  refreshTemplateEdges,
  scheduleMirrorRefresh,
  todayKey,
} from './relays';
import { insertPlannedEdge, scheduleNameOnAddress } from './edges';
import { moveNameBack, moveNameOnReplace } from './edgeNames';
import { accountTested, certificateRefusalFor, dayKey } from './edgeProviderAccounts';
import { edgeResourceName } from './lib/edges/accountSettings';
import {
  matchSlotHosts,
  planFromMatches,
  diffHosts,
  rollbackTargetFor,
  sameAddress,
  type HostTarget,
} from './lib/edges/hosts';
import type { BackendHost } from './lib/backends/types';
import {
  allocatePoolIndex,
  freeSlotCount,
  uncoveredListeners,
  withEdgeAt,
  withoutEdge,
} from './lib/edges/pool';
import {
  checkPickOptions,
  relayHasReality,
  resolveBuildFor,
  resolveTemplateFor,
} from './edgeTemplates';
import {
  deepMerge,
  parseOptionValues,
  splitChoices,
  type Values,
} from './lib/edges/providers/options';
import { contextProblems, optionFieldsOf } from './lib/edges/providers/templates';
import type { EdgeProviderId } from './lib/edgeProviderIds';
import {
  accountOptionDefaultsOf,
  builtForChoices,
  certificateDigest,
  certificateValuesFor,
} from './lib/edges/choices';
import {
  appendEvent,
  isTerminalPhase,
  progressPercent,
  pickStandby,
  pickAccount,
  pickAccountAny,
  pickLocation,
  pickSlot,
  accountsForSlot,
  l7SelectionAllowed,
  CANCELLABLE_PHASES,
  ROLLBACK_ON_CANCEL_PHASES,
  ROTATION_PHASES,
  TERMINAL_PHASES,
  createdEdgeIdOf,
  isSpareProvision,
  nextFailure,
  providerAnswerOf,
  CREATE_UNAUTHORIZED,
  PASSING_REFUSAL_DELAYS_MS,
  refusalMayPass,
  refusalWords,
  withProviderAnswer,
  type AccountCandidate,
  type RotationEvent,
  type SetLocationCandidate,
} from './lib/edges/rotation';
import {
  admissionOf,
  coolingOf,
  setPicksOf,
  setStateOf,
  slotsOf,
  withCooling,
} from './lib/edges/setState';
import { coverageDeficit } from './lib/edges/providerSet';
import {
  PASSING_REFUSAL_HOLD_MS,
  REFUSED_LOCATION_HOLD_MS,
  refusedLocationsOf,
  withoutRefusedLocation,
  withRefusedLocation,
} from './lib/edges/refusedLocations';
import { locationKeyOf } from './lib/edges/locations';
import {
  protocolIsHttpTransport,
  protocolTransport,
  protocolUsesSni,
  type ListenerProto,
} from './lib/edges/protocols';
import {
  hostTargetFor,
  listenerLayers,
  withOriginHost,
  zoneModeCarriesOrigin,
} from './lib/edges/layers';
import { L4_NOT_FOR_WEBSOCKET, l4BarredFor, websocketNodeOf } from './lib/edges/websocketNode';
import { SIZE_NOT_MULTICLOUD_WORDS, sizeCheckApplies, sizeProblemOf } from './lib/edges/sizeCheck';
import { activeNames, hostSniOf, listenerRemark, listenersOf } from './relayListeners';
// The freshness window the DETECTOR scores on is the one this gate accepts
// evidence on: one rule, imported, never a second copy of "two intervals".
import { probeStaleAfterMs } from './lib/edges/scoring';
import { edgeHostnameFor, labelOptionsOf } from './lib/edges/hostname';
import { publishAddressOf, hasPublishableAddress, l4OriginProblem } from './lib/edges/ip';
import { verificationCurrent } from './lib/edges/verification';
import {
  buildProvisionIntent,
  IntentError,
  parseIntent,
  type ProvisionIntent,
} from './lib/edges/intent';
import { qualificationBinding, qualificationVerdict } from './lib/edges/frontCheck/binding';
import { isAgentWaitCode, isL7CertificateCode } from '../src/shared/contracts/edgeCodes';
import {
  edgeLayerOf,
  edgeRoleOf,
  frontsAllowed,
  hostnameFromPool,
  locationEdgeCapOf,
  providerHealthSatisfies,
  provisionTimeoutMsOf,
  zoneModeGovernsOrigin,
} from './lib/edges/providers/capabilities';
import { hostnamePoolOf, poolHostnameFree, takenHostnamesOf } from './lib/edges/hostnamePool';
import type {
  StepOutcome,
  Discovery,
  EdgeDescription,
  ResourceStep,
} from './lib/edges/providers/types';
import { admitted, assertAdmission } from './lib/edges/maintenance';
import { verificationListenersOf, type VerifiableListener } from './lib/edges/verificationContext';
import {
  countFleetOpenReplace,
  countFleetRotation,
  fleetRotationsToday,
  readFleetBrake,
} from './lib/edges/fleet';
import { hostSecurityLayer } from './hostOps';
import {
  publicationAdmission,
  recordCandidateEdge,
  type PublicationAdmission,
} from './nodeActivation';
import type { PublicationShape } from './lib/backend/activation';
import { defaultLocationOf, liveCountForLocation, locationsOfAccount } from './edgeLocations';
import { SPEND_CAP_REACHED, capRefusal, edgeCostAt, spendOf } from './edgePlans';
import { atCap, passesCap, sizeKeyOf, sizeOf } from './lib/edges/pricing';
import {
  hostnamePoolProblemOf,
  l7PlaceOf,
  placeProblemOf,
  poolHostnameFor,
} from './lib/edges/l7Place';
import { networkPrefixes } from './edgeNetworks';
import { edgeNetworkVerdict, type NetworkPrefixes } from './lib/edges/networks';
import { clientCheckFailedNow, clientCheckReadiness, runClientCheck } from './edgeClientCheck';
import { assignedPicksOf, locationAssigned } from './lib/edges/assignedLocation';
import { replacementPlacement, replacementPolicyOf } from './lib/edges/replacementHolders';
import { isOpenLaneReplace, laneForPublish, openBudgetLeft, openReplacesToday } from './edgeLanes';
import { liveCountryState } from './lib/edges/country/group';
import { edgeLaneOf } from './lib/edges/lanes';
import { noteBlockedIn } from './edgeTrust';
import {
  CDN_REFUSED,
  TRANSPORT_BLOCKED,
  TRANSPORT_BLOCKED_HOLD_MS,
  countriesOfDetail,
  holdFor,
  holdLive,
  holdShown,
  isWholeTransportHold,
  transportBlockedIn,
  withCdnRefusedNote,
  withFreshNameHold,
  withTransportBlockedHold,
  withoutTransportBlocked,
} from './lib/edges/autoReplaceHolds';
import { cdnRefusedCountries } from './lib/edges/referenceSites';
import { domainBlockedInAll, zoneBaseDomainOf } from './lib/edges/probes/baseDomain';
import { frontBaseDomainOf, readProbeDomains } from './probeDomains';
import { audienceForPublish } from './edgeAudiences';
import {
  covers,
  locationTakes,
  onlyCodesOf,
  pickIntentFor,
  pickTakes,
  sameCodes,
} from './lib/edges/audience';

type Rotation = Doc<'edgeRotations'>;
type Edge = Doc<'edges'>;
type Origin = Doc<'relays'>;
type Phase = Rotation['phase'];

const MAX_STEP_RETRIES = 3;
const STALE_KICK_GRACE_MS = 30_000;
/** A step whose action began this long ago and never recorded an outcome is stale (Convex kills actions well before). */
const STALE_STARTED_MS = 10 * 60_000;
/** Unexpected throws in `step` before the run is failed / quarantined. */
export const MAX_STEP_ERRORS = 30;
/** Audit rows remembered per rotation (the trail also reads rows targeting the rotation itself). */
const MAX_AUDIT_IDS = 200;

/**
 * Every audit row a rotation produces goes through here: the allowlist is
 * applied exactly as in `writeAuditLog`, and the row id is remembered on the
 * rotation so `rotationAuditTrail` is complete instead of "the newest N rows".
 */
async function auditRotation(
  ctx: MutationCtx,
  rotationId: Id<'edgeRotations'>,
  entry: AuditEntry,
): Promise<void> {
  const { payload, ...rest } = entry;
  const id = await ctx.db.insert('auditLog', {
    ...rest,
    payload: sanitizeAuditPayload(entry.action, payload),
  });
  const r = await ctx.db.get(rotationId);
  if (!r) return;
  const ids = [...(r.auditIds ?? []), id];
  await ctx.db.patch(rotationId, {
    auditIds: ids.length > MAX_AUDIT_IDS ? ids.slice(ids.length - MAX_AUDIT_IDS) : ids,
  });
}

// --- row-field readers (with the event-log fallback for rows created before the fields) ----

/** Whether a forward Host write was ever CLAIMED (the backend may hold it even without a settle). */
function forwardWriteAttempted(r: Rotation): boolean {
  if (r.forwardWriteAttempted !== undefined) return r.forwardWriteAttempted;
  return !!r.flippedAt || r.events.some((e) => e.code === 'host_forward_written');
}

/** Whether the Host plan was captured from the live list (an empty captured plan is final). */
function hostPlanCaptured(r: Rotation): boolean {
  if (r.hostPlanCaptured !== undefined) return r.hostPlanCaptured;
  return r.hostPlan.length > 0 || r.events.some((e) => e.code === 'host_plan');
}

// --- admin mapping -----------------------------------------------------------------------

/** Whether a cancel request would be accepted now (`requestCancel`'s own rule, so the CMS never guesses). */
export function isCancellable(r: Pick<Rotation, 'phase' | 'cancelRequested'>): boolean {
  if (isTerminalPhase(r.phase) || r.cancelRequested) return false;
  return r.phase !== 'confirming' && r.phase !== 'finalizing' && r.phase !== 'rolling_back';
}

/** The key of the listener a run is for (null when it has none or the row is gone). */
export async function rotationListenerKey(
  db: QueryCtx['db'],
  r: Pick<Rotation, 'listenerId'>,
): Promise<string | null> {
  if (!r.listenerId) return null;
  return (await db.get(r.listenerId))?.listenerKey ?? null;
}

/** The pool refusals that end a publish with its edge still a standby, by event code. */
const STANDBY_REASONS = {
  pool_reserved_standby: 'pool_reserved',
  pool_full_standby: 'pool_full',
} as const;

/**
 * Why a run that should have put its edge in use ended with it still a
 * standby because of the pool (reserved allocation, or a full pool), or null.
 */
export function standbyReasonOf(
  r: Pick<Rotation, 'outcome' | 'events'>,
): (typeof STANDBY_REASONS)[keyof typeof STANDBY_REASONS] | null {
  if (r.outcome !== 'standby') return null;
  for (let i = r.events.length - 1; i >= 0; i--) {
    const code = r.events[i]!.code;
    if (code in STANDBY_REASONS) return STANDBY_REASONS[code as keyof typeof STANDBY_REASONS];
  }
  return null;
}

export function mapRotationAdmin(
  r: Rotation,
  edge: Edge | null,
  listenerKey: string | null = null,
) {
  const needsHostFlip =
    r.hostPlan.length > 0 || (r.previousBinding?.poolIndex === 0 && r.kind === 'replace');
  return {
    id: r._id as string,
    relayId: r.relayId as string,
    kind: r.kind,
    trigger: r.trigger,
    burn: r.burn,
    force: r.force,
    targetEdgeId: (r.targetEdgeId as string | undefined) ?? null,
    toEdgeId: (r.toEdgeId as string | undefined) ?? null,
    phase: r.phase,
    terminal: isTerminalPhase(r.phase),
    stepVersion: r.stepVersion,
    cancelRequested: r.cancelRequested,
    cancellable: isCancellable(r),
    listenerKey,
    outcome: r.outcome ?? null,
    reason: r.reason ?? null,
    standbyReason: standbyReasonOf(r),
    steps: (edge?.steps ?? []).map((s) => ({
      stepId: s.stepId,
      kind: s.kind,
      state: s.state,
      startedAt: s.startedAt ? new Date(s.startedAt).toISOString() : null,
      finishedAt: s.finishedAt ? new Date(s.finishedAt).toISOString() : null,
    })),
    progress: {
      done: (edge?.steps ?? []).filter((s) => s.state === 'done').length,
      total: edge?.steps.length ?? 0,
      percent: progressPercent({
        phase: r.phase,
        stepStates: edge?.steps.map((s) => s.state),
        needsHostFlip,
      }),
    },
    events: r.events.map((e) => ({
      ...e,
      at: new Date(e.at).toISOString(),
      detail: e.detail ?? null,
    })),
    edge: edge
      ? {
          id: edge._id as string,
          provider: edge.provider ?? null,
          addresses: { v4: edge.addresses.v4 ?? null, v6: edge.addresses.v6 ?? null },
          health: edge.health,
          status: edge.status,
        }
      : null,
    hostPlanSize: r.hostPlan.length,
    flipAttempts: r.flipAttempts,
    rollbackAttempts: r.rollbackAttempts,
    // A detector start: the countries it answers to, and whether a test block started it.
    affectedCountries: r.affectedCountries ?? null,
    simulated: r.simulationId !== undefined,
    startedAt: new Date(r.startedAt).toISOString(),
    provisionedAt: r.provisionedAt ? new Date(r.provisionedAt).toISOString() : null,
    flippedAt: r.flippedAt ? new Date(r.flippedAt).toISOString() : null,
    finishedAt: r.finishedAt ? new Date(r.finishedAt).toISOString() : null,
    updatedAt: new Date(r.updatedAt).toISOString(),
  };
}

// --- reads --------------------------------------------------------------------------------

export const get = internalQuery({
  args: { id: v.id('edgeRotations') },
  handler: (ctx, { id }) => ctx.db.get(id),
});

/**
 * Whether automatic upkeep holds off provisioning on this origin: its latest
 * AUTOMATIC provision failed less than `autoProvisionBackoffMs` ago. Every
 * attempt pays for what it built before the failing step, so a cause that
 * persists (a quota, a provider fault) is not paid for again on every tick; a
 * manual start is never held, and a manual run since (a spare added by hand,
 * a publish) does not lift the hold either: it says nothing about the cause.
 * Only runs started within the hold plus the longest a run lasts are read.
 */
export const autoProvisionBackingOff = internalQuery({
  args: { relayId: v.id('relays'), now: v.number() },
  handler: async (ctx, { relayId, now }): Promise<boolean> => {
    const since = now - EDGE_PLUMBING.autoProvisionBackoffMs;
    for await (const r of ctx.db
      .query('edgeRotations')
      .withIndex('by_relay', (q) =>
        q.eq('relayId', relayId).gt('startedAt', since - EDGE_PLUMBING.maxRotationMs),
      )
      .order('desc')) {
      if (r.kind !== 'provision' || r.trigger !== 'reconcile') continue;
      return r.phase === 'failed' && (r.finishedAt ?? r.updatedAt) > since;
    }
    return false;
  },
});

/**
 * Why upkeep must not start a provision on this origin now, read fresh, or
 * null: the run would buy nothing it could use, or fail at its selection.
 *  - `pool_reserved`: every free slot is held for what the node's set lacks
 *    and no location automatic work may use lowers it (the missing location
 *    is not trusted yet, or full): what selection would pick could only ever
 *    be a spare (docs/edges.md § "Provider sets").
 *  - `outside_approved_shape`: what the node lacks is in a location outside
 *    what the node was approved for; a new review is the way forward.
 *  - `account_spend_cap_reached`: one more address would pass the monthly
 *    cap of every account that could take it. Nothing is started, so nothing
 *    fails and no back-off holds the next pass: the first one with room under
 *    the cap (a drained address was destroyed, the cap was raised) starts it.
 */
export type UpkeepFillRefusal =
  'pool_reserved' | 'outside_approved_shape' | typeof SPEND_CAP_REACHED;

/** What `upkeepFillHoldOf` is asked about (the reconcile's own arguments). */
export interface UpkeepFillRequest {
  listenerId?: Id<'relayListeners'>;
  onlyLocationId?: Id<'edgeLocations'>;
  audience?: string[];
  /** False: a spare (it takes no slot, so nothing is reserved for it). Default true. */
  publishOnDone?: boolean;
  /**
   * No transport named: ask about the one upkeep's next fill names (the
   * reconcile's step 5a: the first transport with no address in use, while a
   * slot is free; else none, the origin-wide fill). The rows that say what
   * holds upkeep then judge the run upkeep would start, not another transport's.
   */
  firstFill?: boolean;
}

/** The transport the reconcile's listener-aware fill (step 5a) would name now, if any. */
async function firstFillListenerOf(
  ctx: { db: QueryCtx['db'] },
  origin: Origin,
): Promise<Id<'relayListeners'> | undefined> {
  if (freeSlotCount(origin.publishedEdgeIds, origin.desiredPublished) <= 0) return undefined;
  const rows = [...(await listenersOf(ctx, origin._id))].sort((a, b) =>
    a.listenerKey.localeCompare(b.listenerKey),
  );
  return uncoveredListeners(
    rows.map((l) => ({
      id: l._id,
      templateEdgeId: l.templateEdgeId ?? null,
      deployed: l.deployed,
      enabled: l.enabled,
      retired: l.retired,
    })),
  )[0]?.id;
}

/**
 * `upkeepFillRefusalOf` with where the cap refused (`capAt`: the first
 * location one more address would pass its account's cap in), for the rows
 * that count the cap in addresses.
 */
export async function upkeepFillHoldOf(
  ctx: { db: QueryCtx['db'] },
  origin: Origin,
  a: UpkeepFillRequest = {},
): Promise<{ code: UpkeepFillRefusal; capAt?: SelectionContext['capAt'] } | null> {
  const listenerId =
    a.listenerId ?? (a.firstFill ? await firstFillListenerOf(ctx, origin) : undefined);
  const sel = await selectionContext(
    ctx,
    {
      kind: 'provision',
      trigger: 'reconcile',
      publishOnDone: a.publishOnDone !== false,
      ...(listenerId ? { listenerId } : {}),
      ...(a.onlyLocationId ? { onlyLocationId: a.onlyLocationId } : {}),
      ...(a.audience?.length ? { audience: a.audience } : {}),
    },
    origin,
    null,
    await resolveEdgeConfig(ctx.db),
  );
  if (sel.account || sel.standbyId) return null;
  if (sel.accountFailure === SPEND_CAP_REACHED)
    return { code: SPEND_CAP_REACHED, ...(sel.capAt ? { capAt: sel.capAt } : {}) };
  // The two below are about a node's set and its approval.
  if (!origin.providerSet) return null;
  return sel.accountFailure === 'pool_reserved' || sel.accountFailure === 'outside_approved_shape'
    ? { code: sel.accountFailure }
    : null;
}

export async function upkeepFillRefusalOf(
  ctx: { db: QueryCtx['db'] },
  origin: Origin,
  a: UpkeepFillRequest = {},
): Promise<UpkeepFillRefusal | null> {
  return (await upkeepFillHoldOf(ctx, origin, a))?.code ?? null;
}

export const upkeepFillRefusal = internalQuery({
  args: {
    relayId: v.id('relays'),
    listenerId: v.optional(v.id('relayListeners')),
    onlyLocationId: v.optional(v.id('edgeLocations')),
    audience: v.optional(v.array(v.string())),
    publishOnDone: v.optional(v.boolean()),
  },
  handler: async (ctx, { relayId, ...a }): Promise<UpkeepFillRefusal | null> => {
    const origin = await ctx.db.get(relayId);
    return origin ? upkeepFillRefusalOf(ctx, origin, a) : null;
  },
});

/**
 * The re-block guard (docs/edges.md § "Replacing a blocked address without a
 * spare"): `edge` was put in use by a replace less than
 * `edge.replacement.reblockHours` ago, so a block now means the accounts that
 * received it burn every address it gets.
 */
export function reblockedSoon(
  edge: Pick<Edge, 'replacementOf' | 'publishedAt'>,
  cfg: { replacement: Pick<EdgeConfig['replacement'], 'reblockHours'> },
  now: number,
): boolean {
  if (!edge.replacementOf || cfg.replacement.reblockHours <= 0) return false;
  const since = edge.publishedAt ?? edge.replacementOf.at;
  return now - since < cfg.replacement.reblockHours * 3_600_000;
}

/**
 * The same guard for the one new address tried (`tryOne`): its wait is a day and
 * ends by itself, so a longer `reblockHours` must not renew it past that.
 */
function reblockedSoonFor(
  start: { tryOne?: boolean },
  edge: Pick<Edge, 'replacementOf' | 'publishedAt'>,
  cfg: { replacement: Pick<EdgeConfig['replacement'], 'reblockHours'> },
  now: number,
): boolean {
  if (!start.tryOne) return reblockedSoon(edge, cfg, now);
  const reblockHours = Math.min(
    cfg.replacement.reblockHours,
    TRANSPORT_BLOCKED_HOLD_MS / 3_600_000,
  );
  return reblockedSoon(edge, { replacement: { reblockHours } }, now);
}

/** The client gate's own progress on the run (attempts, clock, last code). */
export const recordClientGate = internalMutation({
  args: {
    rotationId: v.id('edgeRotations'),
    stepVersion: v.number(),
    attempts: v.number(),
    since: v.number(),
    lastCode: v.string(),
  },
  handler: async (ctx, a) => {
    const r = await guard(ctx, a.rotationId, a.stepVersion);
    if (!r || !r.clientCheckGate) return null;
    const now = Date.now();
    await ctx.db.patch(r._id, {
      clientCheckGate: { attempts: a.attempts, since: a.since, lastCode: a.lastCode },
      events: appendEvent(r.events, {
        at: now,
        level: a.lastCode === 'passed' || a.lastCode === 'passed_with_refusals' ? 'info' : 'warn',
        code: 'client_check',
        detail: a.lastCode,
      }),
      updatedAt: now,
    });
    return null;
  },
});

/**
 * Hold automatic replacement of the target's transport on its node: attention
 * `auto_replace_held` until the operator resumes it. Idempotent per transport.
 * The detector asks with `ifReblocked` whenever its start is refused, whatever
 * blocker the refusal names (a fleet brake or the daily cap can win over
 * `edge.replacement_reblocked`), so a rapid re-block is held all the same.
 */
export const holdAutoReplace = internalMutation({
  args: {
    relayId: v.id('relays'),
    edgeId: v.id('edges'),
    code: v.string(),
    ifReblocked: v.optional(v.boolean()),
    // The countries the refused start answered to: a fresh-name hold that
    // covers them already explains a re-block there (no second hold).
    affectedCountries: v.optional(v.array(v.string())),
    // Every address in use is blocked alike: a quick re-block then points at
    // the transport, so it waits a day by itself instead of for the operator.
    tryOne: v.optional(v.literal(true)),
  },
  handler: async (ctx, { relayId, edgeId, code, ifReblocked, affectedCountries, tryOne }) => {
    const origin = await ctx.db.get(relayId);
    const edge = await ctx.db.get(edgeId);
    if (!origin || !edge || edge.relayId !== relayId) return { held: false };
    const now = Date.now();
    // Expired fresh-name holds are dropped as the array is written again.
    const holds = (origin.autoReplaceHolds ?? []).filter((h) => holdShown(h, now));
    // Only a whole-transport hold already covers this; a fresh-name one holds
    // some countries for a while and is kept beside it.
    if (holds.some((h) => h.listenerId === edge.listenerId && isWholeTransportHold(h)))
      return { held: true };
    if (ifReblocked && holdFor(holds, edge.listenerId, affectedCountries ?? [], now))
      return { held: false };
    // An open address blocked again is expected: its budget bounds it, no hold.
    if (ifReblocked && isOpenLaneReplace(origin, edge)) return { held: false };
    if (
      ifReblocked &&
      (edge.publication !== 'published' ||
        !reblockedSoonFor({ tryOne }, edge, await resolveEdgeConfig(ctx.db), now))
    )
      return { held: false };
    if (tryOne && affectedCountries?.length) {
      await holdBlockedTransport(ctx, origin, edge, affectedCountries, 'reblocked', now);
      return { held: true };
    }
    await ctx.db.patch(relayId, {
      autoReplaceHolds: [...holds, { listenerId: edge.listenerId, code, at: now, edgeId }],
      updatedAt: now,
    });
    const listener = await ctx.db.get(edge.listenerId);
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'edge.auto_replace_held',
      targetType: 'relay',
      targetId: relayId,
      payload: { relaySlug: origin.slug, listenerKey: listener?.listenerKey ?? '', code, edgeId },
    });
    return { held: true };
  },
});

/**
 * The provider an automatic replace of `targetEdge` would build or publish
 * with now (a standby's, else the selected account's), or null when the
 * selection finds nothing (the run would fail anyway).
 */
async function selectedProviderOf(
  ctx: { db: QueryCtx['db'] },
  a: StartRotationArgs,
  origin: Origin,
  targetEdge: Edge,
  cfg: EdgeConfig,
): Promise<string | null> {
  const sel = await selectionContext(
    ctx,
    { ...a, listenerId: targetEdge.listenerId, requestedOptions: undefined },
    origin,
    targetEdge,
    cfg,
  );
  if (sel.standbyId) return (await ctx.db.get(sel.standbyId))?.provider ?? null;
  return sel.account?.provider ?? null;
}

/**
 * A detector replacement whose only candidates are under base domains every
 * country it answers to refuses: no spare and no zone under another domain
 * (the selection says `domain_blocked`), whether or not the target's own
 * domain is one of them. The selection runs only while some domain is refused
 * there, so any other start costs one small read.
 */
async function domainBlockedStart(
  ctx: { db: QueryCtx['db'] },
  a: StartRotationArgs,
  origin: Origin,
  targetEdge: Edge,
  cfg: EdgeConfig,
  affected: readonly string[],
  now: number,
): Promise<boolean> {
  const blocked = await blockedDomainsFor(
    ctx.db,
    { kind: 'replace', trigger: 'detector', affectedCountries: [...affected] },
    cfg,
    now,
  );
  if (blocked.size === 0) return false;
  const sel = await selectionContext(
    ctx,
    { ...a, listenerId: targetEdge.listenerId, requestedOptions: undefined },
    origin,
    targetEdge,
    cfg,
  );
  return !sel.standbyId && !sel.account && sel.accountFailure === 'domain_blocked';
}

/** The enabled reference sites (lib/edges/referenceSites.ts); operator-scale. */
async function referenceSitesOf(db: QueryCtx['db']) {
  return (
    await db
      .query('probeTargets')
      .withIndex('by_enabled', (q) => q.eq('enabled', true))
      .collect()
  )
    .filter((t) => !!t.referenceFor)
    .map((t) => ({
      referenceFor: t.referenceFor,
      enabled: t.enabled,
      byCountry: t.reachability?.byCountry ?? [],
    }));
}

/**
 * The countries among `countries` that refuse `provider` outright, by its
 * reference sites (lib/edges/referenceSites.ts). Nothing for a load balancer,
 * with probes off, or with no reference site of that provider.
 */
async function cdnRefusedFor(
  db: QueryCtx['db'],
  providerOf: () => Promise<string | null>,
  countries: readonly string[],
  cfg: EdgeConfig,
  now: number,
): Promise<{ provider: string | null; refused: string[] }> {
  const none = { provider: null, refused: [] };
  if (countries.length === 0 || !cfg.probe.enabled) return none;
  // Read first: with no reference site at all the selection is never asked.
  const sites = await referenceSitesOf(db);
  if (sites.length === 0) return none;
  const provider = await providerOf();
  if (!provider || edgeLayerOf(provider) !== 'l7') return none;
  if (!sites.some((s) => s.referenceFor === provider)) return none;
  return {
    provider,
    refused: cdnRefusedCountries(sites, provider, countries, now, probeStaleAfterMs(cfg.probe)),
  };
}

/**
 * The detector's start was refused with `edge.cdn_refused`: keep the note the
 * node page and the attention list show (lib/edges/autoReplaceHolds.ts
 * `withCdnRefusedNote`), with the countries refused now. It holds nothing (the
 * start re-reads the reference sites each pass) and ends two probe intervals
 * after the last refused pass. Audited when it first appears.
 */
export const noteCdnRefused = internalMutation({
  args: {
    relayId: v.id('relays'),
    edgeId: v.id('edges'),
    affectedCountries: v.array(v.string()),
  },
  handler: async (ctx, { relayId, edgeId, affectedCountries }) => {
    const origin = await ctx.db.get(relayId);
    const edge = await ctx.db.get(edgeId);
    if (!origin || !edge || edge.relayId !== relayId) return { noted: false };
    const now = Date.now();
    const cfg = await resolveEdgeConfig(ctx.db);
    const { provider, refused } = await cdnRefusedFor(
      ctx.db,
      () =>
        selectedProviderOf(
          ctx,
          {
            relayId,
            kind: 'replace',
            trigger: 'detector',
            targetEdgeId: edgeId,
            affectedCountries,
          },
          origin,
          edge,
          cfg,
        ),
      affectedCountries,
      cfg,
      now,
    );
    if (!provider || refused.length === 0) return { noted: false };
    const fresh = !(origin.autoReplaceHolds ?? []).some(
      (h) =>
        h.listenerId === edge.listenerId &&
        h.code === CDN_REFUSED &&
        h.provider === provider &&
        holdLive(h, now),
    );
    await ctx.db.patch(relayId, {
      autoReplaceHolds: withCdnRefusedNote(origin.autoReplaceHolds, {
        listenerId: edge.listenerId,
        countries: refused,
        provider,
        edgeId,
        at: now,
        // Two probe intervals: the freshness window of the evidence it rests on.
        until: now + probeStaleAfterMs(cfg.probe),
      }) as Origin['autoReplaceHolds'],
      updatedAt: now,
    });
    if (fresh) {
      const listener = await ctx.db.get(edge.listenerId);
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'edge.cdn_refused',
        targetType: 'relay',
        targetId: relayId,
        payload: {
          relaySlug: origin.slug,
          listenerKey: listener?.listenerKey ?? '',
          countries: refused.join(','),
          provider,
        },
      });
    }
    return { noted: true };
  },
});

/**
 * Every address in use is blocked alike and a new one was too: the transport
 * itself is probably blocked in `countries`, so evidence from there replaces
 * nothing on it for a day, then one new address is tried again
 * (lib/edges/autoReplaceHolds.ts). The addresses in use are left as they are.
 */
async function holdBlockedTransport(
  ctx: MutationCtx,
  origin: Origin,
  target: Edge,
  countries: readonly string[],
  why: 'blocked_before_use' | 'reblocked',
  now: number,
): Promise<void> {
  await ctx.db.patch(origin._id, {
    autoReplaceHolds: withTransportBlockedHold(origin.autoReplaceHolds, {
      listenerId: target.listenerId,
      countries,
      edgeId: target._id,
      at: now,
    }) as Origin['autoReplaceHolds'],
    updatedAt: now,
  });
  const listener = await ctx.db.get(target.listenerId);
  await writeAuditLog(ctx, {
    actorType: 'system',
    action: 'edge.transport_blocked',
    targetType: 'relay',
    targetId: origin._id,
    payload: {
      relaySlug: origin.slug,
      listenerKey: listener?.listenerKey ?? '',
      countries: [...countries].sort().join(','),
      code: why,
    },
  });
}

/** The one new address tried was blocked too (`tryOne`), before any member received it. */
async function recordTransportBlock(
  ctx: MutationCtx,
  r: Rotation,
  detail: string | undefined,
  now: number,
): Promise<void> {
  const origin = await ctx.db.get(r.relayId);
  const target = r.targetEdgeId ? await ctx.db.get(r.targetEdgeId) : null;
  const countries = countriesOfDetail(detail);
  if (!origin || !target || target.relayId !== origin._id || countries.length === 0) return;
  await holdBlockedTransport(ctx, origin, target, countries, 'blocked_before_use', now);
}

/**
 * Before deploying a build whose schema has no `edgeRotations.tryOne`: strip it
 * from the runs that carry it (a page at a time, in the background) and drop
 * the transport-blocked holds, which that build would show as something else.
 */
export const clearTriesForRollback = internalMutation({
  args: { cursor: v.optional(v.union(v.string(), v.null())) },
  handler: async (ctx, { cursor }) => {
    let cleared = 0;
    // Origins are operator-scale: their holds go with the first page.
    if (!cursor)
      for (const relay of await ctx.db.query('relays').collect()) {
        const left = (relay.autoReplaceHolds ?? []).filter((h) => h.code !== TRANSPORT_BLOCKED);
        if (left.length === (relay.autoReplaceHolds?.length ?? 0)) continue;
        await ctx.db.patch(relay._id, { autoReplaceHolds: left.length > 0 ? left : undefined });
        cleared++;
      }
    const page = await ctx.db
      .query('edgeRotations')
      .paginate({ cursor: cursor ?? null, numItems: 200 });
    for (const r of page.page)
      if (r.tryOne !== undefined) {
        await ctx.db.patch(r._id, { tryOne: undefined });
        cleared++;
      }
    if (!page.isDone)
      await ctx.scheduler.runAfter(0, internal.edgeRotations.clearTriesForRollback, {
        cursor: page.continueCursor,
      });
    return { cleared, done: page.isDone };
  },
});

/**
 * A detector replacement's new CDN name was blocked, in a country that
 * triggered it, before any member received it (`replacement_blocked`): the
 * block is not about our names, so automatic replacement of the transport
 * answering to those countries is held for `edge.replacement.freshBlockHours`
 * (lib/edges/autoReplaceHolds.ts). The address in use is left as it is: it is
 * neither burned nor drained, so apps that never refresh keep it. L7 only: a
 * fresh load-balancer address blocked before use is usually one the provider
 * recycled from a blocked customer, and the next one may well work. Whatever
 * lane the target was in: a name nobody held says nothing about who leaks.
 */
async function recordFreshNameBlock(
  ctx: MutationCtx,
  r: Rotation,
  detail: string | undefined,
  now: number,
): Promise<boolean> {
  if (r.trigger !== 'detector' || r.kind !== 'replace' || !r.targetEdgeId) return false;
  const newEdgeId = r.toEdgeId ?? createdEdgeId(r);
  const newEdge = newEdgeId ? await ctx.db.get(newEdgeId) : null;
  if (!newEdge || (newEdge.layer ?? 'l4') !== 'l7' || !newEdge.provider) return false;
  const countries = countriesOfDetail(detail);
  if (countries.length === 0) return false;
  const cfg = await resolveEdgeConfig(ctx.db);
  if (cfg.replacement.freshBlockHours <= 0) return false;
  const origin = await ctx.db.get(r.relayId);
  const target = await ctx.db.get(r.targetEdgeId);
  if (!origin || !target || target.relayId !== origin._id) return false;
  const until = now + cfg.replacement.freshBlockHours * 3_600_000;
  await ctx.db.patch(origin._id, {
    autoReplaceHolds: withFreshNameHold(origin.autoReplaceHolds, {
      listenerId: target.listenerId,
      countries,
      edgeId: target._id,
      provider: newEdge.provider,
      at: now,
      until,
    }) as Origin['autoReplaceHolds'],
    updatedAt: now,
  });
  const listener = await ctx.db.get(target.listenerId);
  await writeAuditLog(ctx, {
    actorType: 'system',
    action: 'edge.fresh_name_blocked',
    targetType: 'relay',
    targetId: origin._id,
    payload: {
      relaySlug: origin.slug,
      listenerKey: listener?.listenerKey ?? '',
      countries: countries.join(','),
      provider: newEdge.provider,
      hours: cfg.replacement.freshBlockHours,
      rotationId: r._id,
    },
  });
  return true;
}

/**
 * Drop every node's refused-location holds (`relays.refusedLocations`, origins
 * are operator-scale): the step before rolling back to a build without the
 * field (docs/edges.md § "Deploy notes"). Automatic work may use those
 * locations again at once.
 */
export const clearRefusedLocations = internalMutation({
  args: {},
  handler: async (ctx) => {
    let cleared = 0;
    for (const relay of await ctx.db.query('relays').collect())
      if (relay.refusedLocations !== undefined) {
        await ctx.db.patch(relay._id, { refusedLocations: undefined });
        cleared++;
      }
    return { cleared };
  },
});

/**
 * `POST relays/{id}/auto-replace/resume {listenerId?, scope?}`: the operator lifts
 * a hold (one transport, or all). `scope: 'fresh'` lifts only fresh-name pauses
 * and keeps a whole-transport re-block hold.
 */
export const resumeAutoReplace = internalMutation({
  args: {
    relayId: v.id('relays'),
    listenerId: v.optional(v.id('relayListeners')),
    scope: v.optional(v.literal('fresh')),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { relayId, listenerId, scope, actorAdminId }) => {
    const origin = await ctx.db.get(relayId);
    if (!origin) throw new ConvexError({ code: 'not_found', message: 'Origin not found' });
    const holds = origin.autoReplaceHolds ?? [];
    // A CDN-refused note holds nothing (each detector pass re-reads the
    // reference sites), so a resume never lifts it: lifting it would only hide
    // the warning until the next pass writes and audits it again.
    const kept = holds.filter(
      (h) =>
        h.code === CDN_REFUSED ||
        (listenerId !== undefined && h.listenerId !== listenerId) ||
        (scope === 'fresh' && isWholeTransportHold(h)),
    );
    const lifted = holds.length - kept.length;
    if (lifted > 0) {
      await ctx.db.patch(relayId, {
        autoReplaceHolds: kept.length > 0 ? kept : undefined,
        updatedAt: Date.now(),
      });
      await writeAuditLog(ctx, {
        actorType: actorAdminId ? 'admin' : 'system',
        actorId: actorAdminId ?? undefined,
        action: 'edge.auto_replace_resumed',
        targetType: 'relay',
        targetId: relayId,
        payload: { relaySlug: origin.slug, lifted },
      });
    }
    return { ok: true as const, lifted };
  },
});

export const getForAdmin = internalQuery({
  args: { id: v.id('edgeRotations') },
  handler: async (ctx, { id }) => {
    const r = await ctx.db.get(id);
    if (!r) return null;
    const edge = r.toEdgeId ? await ctx.db.get(r.toEdgeId) : null;
    return {
      ...mapRotationAdmin(r, edge, await rotationListenerKey(ctx.db, r)),
      audit: await rotationAuditTrail(ctx, r),
    };
  },
});

/**
 * Every audit row this rotation produced, oldest first: rows targeting the
 * rotation itself, plus the rows the run remembered by id (`auditIds`: the
 * operator's request, publish/unpublish, rotated, burned, quarantine and its
 * resolution). Rows created before `auditIds` existed fall back to scanning the
 * origin's and edges' newest rows for a matching `rotationId` payload
 * (`auditLog.payload` is untyped, so it cannot be indexed). `truncated`: a
 * bounded read came back full, so older rows may be missing. Shared by the
 * rotation drawer and the node Activity details (edgeOperator.timelineEvent).
 */
export async function rotationAuditRows(
  ctx: Pick<QueryCtx, 'db'>,
  r: Rotation,
): Promise<{ rows: Array<Doc<'auditLog'>>; truncated: boolean }> {
  const id = r._id as string;
  const own = await ctx.db
    .query('auditLog')
    .withIndex('by_target', (q) => q.eq('targetType', 'edge_rotation').eq('targetId', id))
    .order('desc')
    .take(100);
  let truncated = own.length === 100;
  const related: Array<Doc<'auditLog'>> = [];
  if (r.auditIds) {
    for (const auditId of r.auditIds) {
      const row = await ctx.db.get(auditId);
      if (row) related.push(row);
    }
  } else {
    const scan = async (targetType: string, targetId: string, take: number) => {
      const rows = await ctx.db
        .query('auditLog')
        .withIndex('by_target', (q) => q.eq('targetType', targetType).eq('targetId', targetId))
        .order('desc')
        .take(take);
      if (rows.length === take) truncated = true;
      for (const row of rows) {
        const p = row.payload as { rotationId?: unknown } | undefined;
        if (p && typeof p === 'object' && p.rotationId === id) related.push(row);
      }
    };
    await scan('relay', r.relayId as string, 300);
    for (const e of [r.toEdgeId, r.targetEdgeId]) if (e) await scan('edge', e as string, 100);
  }
  const seen = new Set<string>();
  const rows = [...own, ...related]
    .filter((row) => (seen.has(row._id) ? false : (seen.add(row._id), true)))
    .sort((a, b) => a._creationTime - b._creationTime);
  return { rows, truncated };
}

async function rotationAuditTrail(ctx: QueryCtx, r: Rotation) {
  const { rows: all } = await rotationAuditRows(ctx, r);
  return all.map((row) => ({
    id: row._id as string,
    actorType: row.actorType,
    actorId: row.actorId ?? null,
    action: row.action,
    targetType: row.targetType ?? null,
    targetId: row.targetId ?? null,
    payload: row.payload ?? null,
    requestId: row.requestId ?? null,
    createdAt: new Date(row._creationTime).toISOString(),
  }));
}

export const listByRelay = internalQuery({
  args: { relayId: v.id('relays'), take: v.optional(v.number()) },
  handler: async (ctx, { relayId, take }) => {
    const rows = await ctx.db
      .query('edgeRotations')
      .withIndex('by_relay', (q) => q.eq('relayId', relayId))
      .order('desc')
      .take(Math.min(take ?? 20, 100));
    const out = [];
    for (const r of rows)
      out.push(
        mapRotationAdmin(
          r,
          r.toEdgeId ? await ctx.db.get(r.toEdgeId) : null,
          await rotationListenerKey(ctx.db, r),
        ),
      );
    return out;
  },
});

export async function countActiveRotations(ctx: {
  db: import('./_generated/server').DatabaseReader;
}): Promise<number> {
  let n = 0;
  for (const phase of ROTATION_PHASES) {
    if ((TERMINAL_PHASES as readonly string[]).includes(phase)) continue;
    const rows = await ctx.db
      .query('edgeRotations')
      .withIndex('by_phase', (q) => q.eq('phase', phase))
      .take(200);
    n += rows.length;
  }
  return n;
}

/**
 * A rotation is stale when its step was scheduled more than the grace ago AND
 * never started (`stepStartedAt` predates the schedule), or when it started
 * more than STALE_STARTED_MS ago without recording an outcome (a crashed or
 * killed action). Rows without `stepStartedAt` (older runs) count as not started.
 */
export function isStaleRotation(
  r: Pick<Rotation, 'nextStepAt' | 'stepStartedAt'>,
  now: number,
): boolean {
  if (r.nextStepAt === undefined || r.nextStepAt >= now - STALE_KICK_GRACE_MS) return false;
  const started = r.stepStartedAt !== undefined && r.stepStartedAt >= r.nextStepAt;
  if (!started) return true;
  return r.stepStartedAt! < now - STALE_STARTED_MS;
}

/** Non-terminal rotations whose next step is overdue (crashed action): reconcile re-kicks them. */
export const listStale = internalQuery({
  args: { now: v.number() },
  handler: async (ctx, { now }) => {
    const out: Id<'edgeRotations'>[] = [];
    for (const phase of ROTATION_PHASES) {
      if ((TERMINAL_PHASES as readonly string[]).includes(phase)) continue;
      const rows = await ctx.db
        .query('edgeRotations')
        .withIndex('by_phase', (q) =>
          q.eq('phase', phase).lt('nextStepAt', now - STALE_KICK_GRACE_MS),
        )
        .take(50);
      for (const r of rows) if (isStaleRotation(r, now)) out.push(r._id);
    }
    return out;
  },
});

// --- start / cancel -----------------------------------------------------------------------

async function scheduleStep(ctx: MutationCtx, rotationId: Id<'edgeRotations'>, delayMs: number) {
  await ctx.scheduler.runAfter(delayMs, internal.edgeRotations.step, { rotationId });
  await ctx.db.patch(rotationId, { nextStepAt: Date.now() + delayMs });
}

const startArgs = {
  relayId: v.id('relays'),
  kind: v.union(v.literal('provision'), v.literal('publish'), v.literal('replace')),
  trigger: v.union(
    v.literal('manual'),
    v.literal('detector'),
    v.literal('api'),
    v.literal('reconcile'),
  ),
  burn: v.optional(v.boolean()),
  force: v.optional(v.boolean()),
  /** Waives ONLY the affected-country evidence gate (audited); never the transport proof. */
  forceGeoEvidence: v.optional(v.boolean()),
  targetEdgeId: v.optional(v.id('edges')),
  toEdgeId: v.optional(v.id('edges')),
  listenerId: v.optional(v.id('relayListeners')),
  publishOnDone: v.optional(v.boolean()),
  /** The explicit bootstrap provision (`test-provision`): a named account (+ template); may be unqualified. */
  requestedAccountId: v.optional(v.id('edgeProviderAccounts')),
  requestedTemplateId: v.optional(v.id('edgeTemplates')),
  allowUnqualified: v.optional(v.boolean()),
  /** An explicit provision's location (its account when `requestedAccountId` is absent); a replace's for an L7 front. */
  requestedLocationId: v.optional(v.id('edgeLocations')),
  /**
   * Upkeep filling one pick's address count (step 5W): selection picks among
   * the node's set as always (cooling, refused, trusted, cap) but only this
   * location. Unlike `requestedLocationId` it is no explicit request.
   */
  onlyLocationId: v.optional(v.id('edgeLocations')),
  /**
   * A provision for some countries' own addresses (a count's fill, step 5W, or
   * the operator's): made at a pick holding exactly these, and theirs
   * (`edges.audienceIntent`). Refused unless some pick holds them.
   */
  audience: v.optional(v.array(v.string())),
  /** A replace's explicit spare (L4): that tested spare of the same listener, or nothing. */
  requestedSpareEdgeId: v.optional(v.id('edges')),
  /**
   * Provider options for the one edge this start builds, instead of its pick's
   * (needs `requestedLocationId`, where they are checked). Such an edge is never
   * taken by automatic work afterwards: it was not built for its pick.
   */
  requestedOptions: v.optional(v.any()),
  reason: v.optional(v.string()),
  actorAdminId: v.optional(v.id('adminUsers')),
  /** The guided setup run starting this rotation (+ its generation, reported by the terminal hook). */
  setupRun: v.optional(v.object({ runId: v.id('edgeSetupRuns'), generation: v.number() })),
  /** `setup.complete`: a setup run finishing admitted work; passes a maintenance freeze (needs `setupRun`). */
  admission: v.optional(v.literal('setup.complete')),
  /** Detector starts only: the countries the evaluation's evidence named for the target (the L7 gate's snapshot). */
  affectedCountries: v.optional(v.array(v.string())),
  /** Detector starts only: every address in use is blocked alike, so this is the one new address tried. */
  tryOne: v.optional(v.literal(true)),
  /** Detector starts only: the test block this start answers (consumed by the caller in the same transaction). */
  simulationId: v.optional(v.id('edgeBlockSimulations')),
};

export interface StartRotationArgs {
  relayId: Id<'relays'>;
  kind: 'provision' | 'publish' | 'replace';
  trigger: 'manual' | 'detector' | 'api' | 'reconcile';
  burn?: boolean;
  force?: boolean;
  forceGeoEvidence?: boolean;
  targetEdgeId?: Id<'edges'>;
  toEdgeId?: Id<'edges'>;
  listenerId?: Id<'relayListeners'>;
  publishOnDone?: boolean;
  requestedAccountId?: Id<'edgeProviderAccounts'>;
  requestedTemplateId?: Id<'edgeTemplates'>;
  allowUnqualified?: boolean;
  requestedLocationId?: Id<'edgeLocations'>;
  onlyLocationId?: Id<'edgeLocations'>;
  audience?: string[];
  requestedSpareEdgeId?: Id<'edges'>;
  requestedOptions?: unknown;
  reason?: string;
  actorAdminId?: Id<'adminUsers'>;
  setupRun?: { runId: Id<'edgeSetupRuns'>; generation: number };
  admission?: 'setup.complete';
  affectedCountries?: string[];
  tryOne?: true;
  simulationId?: Id<'edgeBlockSimulations'>;
}

/** One reason a start is refused: the code `startRotation` throws (`edge.*`, `validation`, `not_found`) + its message. */
export interface StartBlocker {
  code: string;
  message: string;
}

/**
 * Every guard `startRotation` applies, evaluated WITHOUT throwing and without
 * writing: the preflight returns them all, a real start throws the first. The
 * order here IS the order the start checks in (a test pins that the first
 * blocker equals the thrown code). A check that depends on an earlier one that
 * failed is skipped rather than reported twice.
 */
/**
 * The node approval one edge publication needs (docs/servers.md "Node
 * lifecycle"), compared with what is being published: `unmanaged` for an
 * origin that is not an enrolled node; `committed` for a live node with no
 * activation running whose committed review this edge fits (a replacement
 * address in the approved shape); `candidate` for an edge of the node's one
 * running activation, in the shape it approved; `refused` with the reason
 * otherwise. A guided setup run checks the same function before it starts
 * its publish, and parks instead of failing.
 */
export async function publicationApproval(
  ctx: { db: QueryCtx['db'] },
  origin: Origin,
  to: Edge,
): Promise<PublicationAdmission> {
  if (origin.origin.kind !== 'panel-node' || !origin.backendServerId) return { kind: 'unmanaged' };
  const listener = await ctx.db.get(to.listenerId);
  const certificate = certificateDigest(
    to.provider,
    parseIntent(to.provisionIntent) as unknown as Values | null,
  );
  return publicationAdmission(ctx, origin.backendServerId, origin.origin.nodeName, {
    listenerKey: listener?.listenerKey ?? '',
    accountId: to.accountId ? String(to.accountId) : null,
    locationId: to.locationId ? String(to.locationId) : null,
    templateHash: to.templateHash ?? null,
    ...(certificate !== undefined ? { certificate } : {}),
  });
}

export async function collectStartBlockers(
  ctx: { db: QueryCtx['db'] },
  a: StartRotationArgs,
  opts: { now?: number } = {},
): Promise<{
  blockers: StartBlocker[];
  origin: Origin | null;
  cfg: EdgeConfig | null;
  targetEdge: Edge | null;
  listenerId: Id<'relayListeners'> | undefined;
  /** A publish's node approval (null for any other kind). */
  approval: PublicationAdmission | null;
  /**
   * A replace of an OPEN address on a node with lanes (convex/edgeLanes.ts):
   * the open lane's own budget, never the node's or the fleet's daily cap,
   * the cooldown or the re-block hold, which stay whole for trusted ones.
   */
  openLane: boolean;
  /**
   * A replace of an address made for a country cut over on this node
   * (convex/edgeOwnPools.ts): that country's own budget, never the node's or
   * the fleet's daily cap or the cooldown.
   */
  ownPool: boolean;
}> {
  const blockers: StartBlocker[] = [];
  const push = (code: string, message: string) => blockers.push({ code, message });
  let approval: PublicationAdmission | null = null;
  const origin = await ctx.db.get(a.relayId);
  if (!origin) {
    push('not_found', 'Origin not found');
    return {
      blockers,
      origin: null,
      cfg: null,
      targetEdge: null,
      listenerId: a.listenerId,
      approval,
      openLane: false,
      ownPool: false,
    };
  }
  const cfg = await resolveEdgeConfig(ctx.db);
  const now = opts.now ?? Date.now();
  const force = a.force ?? false;
  // A WebSocket node: no load balancer fronts its transports (lib/edges/websocketNode.ts).
  const websocketNode = await websocketNodeOf(ctx.db, origin.origin);
  // Admission gate: a start of ANY kind is new work; completion paths (step,
  // rekick, rollback, cancel, unpublish, destroy) never route through here.
  if (!(await admitted(ctx.db))) push('edge.maintenance', 'Edges are in maintenance');
  if (origin.quarantine) push('edge.quarantined', 'Origin is quarantined; resolve it first');
  // A restore workflow's raw-body checks assume the pool holds still: no start
  // of any kind while it runs (the same rule every pool / listener write applies).
  if (origin.restore)
    push('edge.restore_in_progress', 'A restore workflow is running on this origin');
  // A guided setup owns the origin until go-live: only the run's own starts
  // (`setupRun`) touch its pool; a manual publish / replace / burn meanwhile
  // would change the endpoint under the run's hides and rehearsal.
  if (origin.setupOwned && !a.setupRun)
    push('edge.setup_owned', 'A guided setup owns this origin; let it finish or cancel it');
  if (origin.deleting) push('edge.deleting', 'Origin is being deleted');
  if (origin.activeRotationId) {
    const active = await ctx.db.get(origin.activeRotationId);
    if (active && !isTerminalPhase(active.phase))
      push('edge.busy', 'A rotation is already running');
  }
  if (a.trigger === 'detector' && !(cfg.enabled && cfg.autoRotate && origin.autoRotate)) {
    push('edge.auto_rotate_disabled', 'Automatic rotation is not enabled for this origin');
  }
  // A replace of an open address on a node with lanes: its own budget below.
  const early = a.kind === 'replace' && a.targetEdgeId ? await ctx.db.get(a.targetEdgeId) : null;
  // A replace of a cut-over country's own address: its own budget below.
  const ownPool = !!early && early.relayId === a.relayId && isOwnAddress(early, ownCodesOf(origin));
  const openLane =
    !ownPool && !!early && early.relayId === a.relayId && isOpenLaneReplace(origin, early);
  // The fleet guards (lib/edges/fleet.ts), read in the same transaction that
  // would start the rotation: a mass block holds every automatic rotation, and
  // the fleet's daily cap bounds them together. Never applied to a manual start.
  if (a.trigger === 'detector') {
    if ((await readFleetBrake(ctx.db)).engaged)
      push('edge.fleet_brake', 'Automatic rotation is held fleet-wide: many origins look blocked');
    if (
      !openLane &&
      !ownPool &&
      (await fleetRotationsToday(ctx.db, now)) >= cfg.detect.fleetRotationsPerDay
    )
      push('edge.fleet_daily_cap', 'The fleet-wide daily cap on automatic rotations is reached');
  }
  if ((await countActiveRotations(ctx)) >= cfg.maxConcurrentRotations) {
    push('edge.concurrency', 'Too many rotations in flight');
  }
  let targetEdge: Edge | null = null;
  let listenerId: Id<'relayListeners'> | undefined = a.listenerId;
  if (a.kind === 'replace') {
    if (!a.targetEdgeId) push('validation', 'targetEdgeId is required');
    else {
      targetEdge = await ctx.db.get(a.targetEdgeId);
      if (
        !targetEdge ||
        targetEdge.relayId !== a.relayId ||
        targetEdge.publication !== 'published'
      ) {
        push('edge.target_not_published', 'The target edge is not published on this origin');
        targetEdge = null;
      }
    }
    // Automatic replacement of a transport the operator holds, or of an
    // address that was itself a replacement and is judged blocked again soon
    // after going into use: the same accounts would receive the next address
    // too (lib/edges/replacementHolders.ts), so FCP stops instead of cycling.
    // The detector records the hold on the second refusal (`holdAutoReplace`).
    // An operator's own replace is never held.
    // A fresh-name hold (a new name was blocked before anyone received it)
    // covers only the countries it names, so a detector start answering to
    // other countries goes on, and a reconcile run (no country) is never held
    // by one (lib/edges/autoReplaceHolds.ts).
    if (targetEdge && (a.trigger === 'detector' || a.trigger === 'reconcile')) {
      const edge = targetEdge;
      const affected = a.affectedCountries ?? [];
      // The provider the replacement would use, read once and only when needed.
      let selected: string | null | undefined;
      const provider = async () =>
        selected === undefined
          ? (selected = await selectedProviderOf(ctx, a, origin, edge, cfg))
          : selected;
      let hold = holdFor(origin.autoReplaceHolds, edge.listenerId, affected, now);
      // A fresh-name hold is about one CDN provider: a replacement that would
      // go elsewhere (another CDN, a load balancer) is not held by it.
      if (hold && !isWholeTransportHold(hold))
        hold = holdFor(origin.autoReplaceHolds, edge.listenerId, affected, now, await provider());
      // Every country this detector start answers to refuses the provider the
      // replacement would use outright (its reference site fails there too,
      // while other countries reach it): a new name would fail the same way,
      // so none is spent (lib/edges/referenceSites.ts). Re-read each pass.
      const { refused } =
        !hold && a.trigger === 'detector'
          ? await cdnRefusedFor(ctx.db, provider, affected, cfg, now)
          : { refused: [] as string[] };
      if (hold && !isWholeTransportHold(hold))
        push(
          'edge.fresh_name_blocked',
          `A new name was blocked in ${(hold.countries ?? []).join(', ')} before anyone received it; automatic replacement for there waits`,
        );
      else if (hold && isWholeTransportHold(hold))
        push(
          'edge.auto_replace_held',
          'Automatic replacement of this transport is held; resume it on the node page',
        );
      else if (refused.length > 0 && refused.length === new Set(affected).size)
        push(
          'edge.cdn_refused',
          `${refused.join(', ')} refuses this CDN outright (its reference site fails there too); a new name would not get through`,
        );
      else if (
        a.trigger === 'detector' &&
        (await domainBlockedStart(ctx, a, origin, edge, cfg, affected, now))
      )
        push(
          'edge.domain_blocked',
          `${[...new Set(affected)].sort().join(', ')} refuses this front's whole domain; a new name under it would not get through`,
        );
      else if (
        a.trigger === 'detector' &&
        affected.length > 0 &&
        affected.every((c) =>
          transportBlockedIn(origin.autoReplaceHolds, now)[edge.listenerId]?.includes(c),
        )
      )
        push(
          'edge.transport_blocked',
          `A new address of this transport was just blocked in ${[...new Set(affected)].sort().join(', ')} too; one is tried again when the wait ends`,
        );
      else if (!openLane && reblockedSoonFor(a, targetEdge, cfg, now))
        push(
          'edge.replacement_reblocked',
          'This address replaced a blocked one and looks blocked again already',
        );
    }
    if (targetEdge) {
      if (origin.hostMode === 'operator' && (await isTemplateEdge(ctx, targetEdge)) && !force) {
        push(
          'edge.hosts_operator_managed',
          'The operator manages this origin\u2019s backend Hosts; replacing a template edge needs force',
        );
      }
    }
    if (!force) {
      if (ownPool) {
        // A cut-over country's own addresses: its own daily budget (an
        // operator's replace is counted, never refused by it).
        if (a.trigger !== 'manual' && early) {
          const key = ownBudgetKey(early.audience!, early.listenerId);
          if (
            ownReplacesToday(origin, key, todayKey(now)) >=
            ownBudgetPerDay(origin, early.audience!, cfg.audience)
          )
            push(
              'edge.audience_budget',
              'This country\u2019s own addresses used today\u2019s replacement budget on this node; they are replaced again tomorrow',
            );
        }
      } else if (openLane) {
        // Open addresses are expected to be blocked: their own small budget,
        // so they can never use up what trusted ones need (docs/edges.md
        // "Address enumeration").
        if (!(await openBudgetLeft(ctx.db, origin, cfg, now)))
          push(
            'edge.open_lane_budget',
            'The open addresses used today\u2019s replacement budget; they are replaced again tomorrow',
          );
      } else {
        if (origin.cooldownUntil && origin.cooldownUntil > now)
          push('edge.cooldown', 'Origin is cooling down');
        const today = todayKey(now);
        const used = origin.rotationsDayKey === today ? origin.rotationsToday : 0;
        if (used >= originPolicy(origin, cfg).maxRotationsPerDay)
          push('edge.daily_cap', 'Daily rotation cap reached');
      }
    }
    if (targetEdge) listenerId = targetEdge.listenerId;
    // The one new address tried must be tested from the affected countries. A
    // load balancer cannot be without the checks from each country, so the
    // selection offers none then: with no CDN front to try, nothing is started.
    if (targetEdge && a.tryOne && !countryTestsOn(cfg)) {
      const sel = await selectionContext(
        ctx,
        { ...a, listenerId: targetEdge.listenerId, requestedOptions: undefined },
        origin,
        targetEdge,
        cfg,
      );
      if (!sel.standbyId && !sel.account)
        push(
          'edge.protocol_level_untested',
          'No new address could be tested from the affected countries; turn on the checks from each country',
        );
    }
    // Replacing an L4 edge switches to an already-tested spare, unless FCP's
    // own client check can prove the replacement (below): otherwise a freshly
    // provisioned L4 candidate could never pass the publication gate (an L4
    // endpoint needs a confirmation, lib/edges/verification.ts), so a replace
    // that would have to provision is refused here instead of paying for a
    // doomed candidate. An L7 replace keeps its proof-based path.
    // Not waived by `force`: verification is evidence, not a guard. When the
    // listener can be fronted at L7 and the selection may pick an L7 account,
    // the replacement may be a NEW front proven by its own session, so the
    // start is not refused; an L4 pick then lands as an untested spare
    // (`unverified_standby` in applyPublish), never in the pool.
    if (targetEdge && (targetEdge.layer ?? edgeLayerOf(targetEdge.provider)) !== 'l7') {
      const targetListener = await ctx.db.get(targetEdge.listenerId);
      const couldGoL7 =
        !!targetListener &&
        listenerLayers(targetListener, { websocketNode }).layers.includes('l7') &&
        (a.trigger === 'manual' || l7SelectionAllowed(cfg) || (await setHasL7Pick(ctx.db, origin)));
      const automatic = a.trigger === 'detector' || a.trigger === 'reconcile';
      if (!couldGoL7 && !(await verifiedSpareFor(ctx, origin, targetEdge, cfg, automatic, a))) {
        // FCP may make the replacement itself and prove it with its own client
        // check, in a location an operator assigned to the node (docs/edges.md
        // § "Replacing a blocked address without a spare"). The start asks the
        // same selection the run will, so it is not waived for nothing.
        const ready = (await clientCheckReadiness(ctx.db, cfg, now)) === 'ready';
        const sel = ready
          ? await selectionContext(
              ctx,
              { ...a, listenerId: targetEdge.listenerId, requestedOptions: undefined },
              origin,
              targetEdge,
              cfg,
            )
          : null;
        if (!sel || (!sel.standbyId && !sel.account)) {
          if (sel?.accountFailure === 'no_assigned_location')
            push(
              'edge.no_assigned_location',
              'No location assigned to this node can take the replacement; add one to its locations',
            );
          else if (sel?.accountFailure === 'locations_refused')
            push(
              'edge.locations_refused',
              'Every location that could take the replacement refused to create an address for this node recently',
            );
          else if (!sel || sel.accountFailure !== 'outside_approved_shape')
            push(
              'edge.no_verified_spare',
              'No tested spare address exists for this listener; test a spare first',
            );
        }
      }
    }
  }
  if (a.kind === 'publish') {
    if (!a.toEdgeId) push('validation', 'toEdgeId is required');
    else {
      const to = await ctx.db.get(a.toEdgeId);
      if (!to || to.relayId !== a.relayId) push('not_found', 'Edge not found on this origin');
      else {
        const check = await checkPublishable(ctx, to, false);
        if (!check.ok) push(`edge.${check.code}`, `Edge cannot be published: ${check.code}`);
        listenerId = to.listenerId;
        // The node's approval (docs/servers.md "Node lifecycle"): an enrolled
        // node's edge is published under its committed approval, or as a
        // candidate of its one activating run; never while it is unapproved,
        // under maintenance or retiring, nor in a shape nobody approved.
        // Manual, reconcile and setup publishes all pass through here.
        approval = await publicationApproval(ctx, origin, to);
        if (approval.kind === 'refused')
          push(
            approval.code,
            approval.code === 'servers.node_not_approved'
              ? 'The node behind this origin is not approved for delivery'
              : `The node behind this origin cannot take this edge now (${approval.code})`,
          );
      }
    }
  }
  if (a.kind === 'provision' && (a.requestedAccountId || a.requestedLocationId) && !a.listenerId) {
    push('validation', 'listenerId is required for an explicit account');
  }
  // An explicitly named account whose front could get no certificate (the
  // zone's CAA records forbid its CA, its shared wildcard failed) is refused
  // before anything is planned or allocated.
  if (a.kind === 'provision' && (a.requestedAccountId || a.requestedLocationId)) {
    const named = a.requestedLocationId ? await ctx.db.get(a.requestedLocationId) : null;
    const accountId = a.requestedAccountId ?? named?.accountId;
    const acct = accountId ? await ctx.db.get(accountId) : null;
    // The zone it would be planned in: the named one, else the account's
    // default, with the certificate this front would ask for there.
    const zone = named ?? (acct ? await defaultLocationOf(ctx.db, acct) : null);
    const choices =
      zone && origin
        ? await choicesFor(
            ctx,
            {
              setupRun: a.setupRun,
              requestedOptions:
                a.requestedOptions !== undefined ? JSON.stringify(a.requestedOptions) : undefined,
            },
            origin,
            zone._id,
          )
        : null;
    const certificate = acct ? certificateRefusalFor(acct, zone, choices) : null;
    if (certificate)
      push(
        `edge.${certificate}`,
        certificate === 'caa_forbids_ca'
          ? 'The zone’s CAA records do not let the account’s certificate authority issue'
          : certificate === 'shared_certificate_failed'
            ? 'The account’s shared certificate failed to issue'
            : 'The zone’s wildcard is covered by a certificate this account would not order',
      );
    // The size it would build with (template, regional values, the node's
    // options): one that takes only the provider's own servers is refused
    // here, never paid for and then refused at the backend step.
    // And an account with a monthly cap that this edge would pass (the
    // budget guard) is refused the same way.
    const capped = typeof acct?.cost?.monthlyCap === 'number';
    if (acct && zone && (sizeCheckApplies(acct.provider) || capped)) {
      const built = await resolveBuildFor(
        ctx,
        acct.provider,
        a.requestedTemplateId ?? null,
        acct.defaultTemplateId ?? null,
        acct._id,
        zone,
        choices,
      );
      const size = sizeCheckApplies(acct.provider)
        ? sizeProblemOf(acct.provider, built.params, zone.inventorySnapshot)
        : null;
      if (size) push(`edge.${size}`, SIZE_NOT_MULTICLOUD_WORDS);
      const each = (await edgeCostAt(ctx.db, acct, zone._id, sizeOf(acct.provider, built.params)))
        .cost;
      if (capped && (await capRefusal(ctx, acct, each)))
        push(`edge.${SPEND_CAP_REACHED}`, 'The account would pass its monthly spend cap');
    }
  }
  if (listenerId) {
    const listener = await ctx.db.get(listenerId);
    if (!listener || listener.relayId !== a.relayId || listener.retired) {
      push(
        'edge.listener_not_found',
        'The requested listener does not exist on this origin or is retired',
      );
    } else {
      // A name-free HTTP-transport listener is usable: behind an L7 front the
      // member presents the edge HOSTNAME. It is only L4 that needs one of the
      // listener's own names, and `listenerLayers` already excludes L4 for it.
      const usable =
        listener.deployed &&
        listener.enabled &&
        (!protocolUsesSni(listener) ||
          protocolIsHttpTransport(listener) ||
          activeNames(listener).length > 0);
      if (!usable) {
        push(
          'edge.listener_unusable',
          'The listener is not deployed, is disabled, or has no server name',
        );
      }
      // A load balancer named for a WebSocket node's transport (an account, a
      // location, a spare) is refused here, never paid for and then refused.
      if (l4BarredFor(listener, websocketNode)) {
        const named = a.requestedLocationId ? await ctx.db.get(a.requestedLocationId) : null;
        const accountId = a.requestedAccountId ?? named?.accountId;
        const acct = accountId ? await ctx.db.get(accountId) : null;
        const spare = a.requestedSpareEdgeId ? await ctx.db.get(a.requestedSpareEdgeId) : null;
        if (
          (acct && edgeLayerOf(acct.provider) === 'l4') ||
          (spare && (spare.layer ?? edgeLayerOf(spare.provider)) === 'l4')
        )
          push('edge.l4_not_for_websocket', L4_NOT_FOR_WEBSOCKET);
      }
      // A load balancer (or a spare one) named for an origin it cannot forward
      // to: a private address (the management address of a node FCP does not
      // manage), or a name where every provider takes an IP.
      const l4Problem = l4OriginProblem(origin.originAddress);
      if (l4Problem) {
        const named = a.requestedLocationId ? await ctx.db.get(a.requestedLocationId) : null;
        const accountId = a.requestedAccountId ?? named?.accountId;
        const acct = accountId ? await ctx.db.get(accountId) : null;
        // A spare named for a replace, or the address a publish names.
        const namedEdgeId =
          a.requestedSpareEdgeId ?? (a.kind === 'publish' ? a.toEdgeId : undefined);
        const spare = namedEdgeId ? await ctx.db.get(namedEdgeId) : null;
        if (
          (acct && edgeLayerOf(acct.provider) === 'l4') ||
          (spare && (spare.layer ?? edgeLayerOf(spare.provider)) === 'l4')
        )
          push(
            `edge.${l4Problem}`,
            l4Problem === 'origin_not_ip'
              ? "The node's address is a name, and a load balancer forwards to an IP address"
              : "The node's address is private, so a load balancer cannot reach it",
          );
      }
      // An L7-ONLY listener cannot be answered automatically while the L7 gate
      // is off: the run would have nothing compatible to pick, and silently
      // routing it to an L4 account would front a plaintext origin with a raw
      // forwarder. The veto is explicit so the operator sees why nothing happened.
      if (a.trigger === 'detector') {
        const layers = listenerLayers(listener, { websocketNode }).layers;
        if (
          layers.length === 1 &&
          layers[0] === 'l7' &&
          !l7SelectionAllowed(cfg) &&
          !(await setHasL7Pick(ctx.db, origin))
        ) {
          push(
            'edge.l7_auto_select_disabled',
            'Automatic selection of L7 edges is disabled; publish this listener by hand',
          );
        }
      }
    }
  }
  // A new CDN hostname is not a new frontend IP (shared anycast), so repeated
  // automatic L7 replacements on one origin are bounded per day.
  if (a.trigger === 'detector' && a.kind === 'replace' && targetEdge && !force) {
    if ((targetEdge.layer ?? 'l4') === 'l7') {
      const used =
        origin.l7ReplacementsDayKey === todayKey(now) ? (origin.l7ReplacementsToday ?? 0) : 0;
      if (used >= cfg.l7.maxSameProviderReplacementsPerDay) {
        push('edge.l7_replacement_cap', 'Daily cap on L7 replacements for this origin reached');
      }
    }
  }
  // An automatic run that would publish on an enrolled node and can only pick
  // outside the node's approved shape is refused at the start, not left to
  // fail at selection every tick (a new review is what it needs).
  if (
    blockers.length === 0 &&
    (a.trigger === 'reconcile' || a.trigger === 'detector') &&
    publishesUnderApproval(a) &&
    origin.origin.kind === 'panel-node'
  ) {
    // Automatic starts carry no options of their own: the picks' apply.
    const sel = await selectionContext(
      ctx,
      { ...a, listenerId, requestedOptions: undefined },
      origin,
      targetEdge,
      cfg,
    );
    if (sel.accountFailure === 'outside_approved_shape')
      push(
        'edge.outside_approved_shape',
        'Nothing fits what the node was approved for; review and approve it again',
      );
  }
  return { blockers, origin, cfg, targetEdge, listenerId, approval, openLane, ownPool };
}

export const start = internalMutation({
  args: startArgs,
  handler: (ctx, a) => startRotation(ctx, a),
});

/**
 * Whether the node's provider set holds a usable CDN pick: a set pick is the
 * operator's own choice (D4), so automatic work on that node may use it even
 * with `edge.l7.autoSelect` off.
 */
async function setHasL7Pick(db: QueryCtx['db'], origin: Origin): Promise<boolean> {
  const picks = await setPicksOf(db, origin);
  return !!picks?.some((p) => p.usable && edgeLayerOf(p.account.provider) === 'l7');
}

/**
 * Whether the target's listener holds a spare the machine could switch to
 * WITHOUT provisioning: an active, unpublished edge on the same listener that
 * passes the whole publication gate (for an L4 edge that includes a current
 * operator confirmation). Read-only; the selection applies the same rule
 * through `standbyEligible`.
 */
async function verifiedSpareFor(
  ctx: { db: QueryCtx['db'] },
  origin: Origin,
  targetEdge: Edge,
  cfg: EdgeConfig,
  automatic = false,
  start: Pick<SelectionRequest, 'tryOne' | 'affectedCountries'> = {},
): Promise<boolean> {
  const edges = await liveEdgesOfRelay(ctx.db, origin._id);
  // Automatic work takes the spares the selection may take: inside the
  // node's provider set and outside a cooling pick (`selectionContext`).
  const cooling = coolingOf(origin);
  const inSet = origin.providerSet
    ? new Set(origin.providerSet.map((p) => p.locationId as string))
    : null;
  for (const e of edges) {
    if (e._id === targetEdge._id || e.listenerId !== targetEdge.listenerId) continue;
    if (e.status !== 'active' || e.publication !== 'unpublished') continue;
    const loc = (e.locationId as string | undefined) ?? null;
    if (automatic && loc && (cooling.has(loc) || (inSet && !inSet.has(loc)))) continue;
    // The same health rule `pickStandby` applies (an observe-only import with
    // no provider is not a candidate the selection would take).
    if (!providerHealthSatisfies(e.provider, e.health, cfg.requireProviderHealth)) continue;
    if (triedInVain(start, e, Date.now())) continue;
    if (!(await edgeFitsPick(ctx, {}, origin, e))) continue;
    if ((await checkPublishable(ctx, e, cfg.requireProviderHealth)).ok) return true;
  }
  return false;
}

/** Whether a new load balancer address can be tested from each checked country (`countryGate`). */
function countryTestsOn(cfg: EdgeConfig): boolean {
  return cfg.country.enabled && cfg.probe.enabled;
}

/**
 * A spare the one new address tried (`tryOne`) must not be: it is already known
 * blocked in a country the try answers to, so trying it would tell nothing.
 */
function triedInVain(
  start: Pick<SelectionRequest, 'tryOne' | 'affectedCountries'>,
  spare: Edge,
  now: number,
): boolean {
  if (!start.tryOne) return false;
  return liveCountryState(spare.countryState?.byCountry, now).some(
    (c) => c.state === 'blocked' && !!start.affectedCountries?.includes(c.country),
  );
}

/**
 * The publication gate's verification rule applied to a standby candidate: an
 * L7 edge is judged by its proof at publish time; an L4 edge is a candidate
 * only with a CURRENT operator confirmation (an untested spare is never picked
 * over provisioning, and never published by a rotation).
 */
function standbyEligible(edge: Edge, listener: VerifiableListener | undefined): boolean {
  if ((edge.layer ?? edgeLayerOf(edge.provider)) === 'l7') return true;
  return !!listener && verificationCurrent(edge, listener);
}

/** Whether some listener's backend Host / plan points at this edge. */
async function isTemplateEdge(ctx: { db: QueryCtx['db'] }, edge: Edge): Promise<boolean> {
  const listener = await ctx.db.get(edge.listenerId);
  return !!listener && listener.templateEdgeId === edge._id;
}

/**
 * Whether publishing `to` (replacing `target`, when given) must flip the backend
 * Host: FCP owns the Hosts AND `to` becomes its listener's template edge (the
 * listener has none yet, or its current one is the edge being replaced).
 */
async function needsHostFlipFor(
  ctx: { db: MutationCtx['db'] },
  origin: Origin,
  to: Edge,
  target: Edge | null,
): Promise<boolean> {
  if (origin.hostMode !== 'fcp') return false;
  const listener = await ctx.db.get(to.listenerId);
  if (!listener) return false;
  if (!listener.templateEdgeId) return true;
  if (listener.templateEdgeId === to._id) return true;
  return !!target && listener.templateEdgeId === target._id;
}

/**
 * The countries an address this run makes at `locationId` is for (its
 * `audienceIntent`), from the node's pick there: a count's fill takes the entry
 * holding exactly its countries; a replacement of a contained address takes an
 * entry covering every country it served. Null = everyone's (as before).
 */
async function audienceIntentOf(
  db: QueryCtx['db'],
  r: Doc<'edgeRotations'>,
  origin: Origin,
  locationId: Id<'edgeLocations'> | null,
): Promise<string[] | null> {
  if (!locationId) return null;
  const pick = origin.providerSet?.find((p) => p.locationId === locationId);
  if (!pick?.audiences?.length) return null;
  if (r.audience?.length) return pickIntentFor(pick, r.audience, 'exact');
  if (r.kind !== 'replace' || !r.targetEdgeId) return null;
  const target = await db.get(r.targetEdgeId);
  return pickIntentFor(pick, target?.audience, 'covers');
}

/**
 * The ONLY way a rotation row comes into being (the `start` mutation and the
 * reconcile cron's standby publish both call this): every guard — quarantine,
 * deleting, one rotation per origin, the global concurrency cap, publishability,
 * slot usability — applies to every caller.
 */
export async function startRotation(
  ctx: MutationCtx,
  a: StartRotationArgs,
): Promise<{ rotationId: Id<'edgeRotations'> }> {
  const now = Date.now();
  const force = a.force ?? false;
  const g = await collectStartBlockers(ctx, a, { now });
  // A guided setup run finishing admitted work (its stage-5 publish, `setupRun`
  // + `admission: 'setup.complete'`) maps the maintenance refusal through the
  // completion kind: `assertAdmission` admits it while frozen, so the blocker
  // is dropped and the other guards still apply. Any other start keeps the
  // refusal (and its dated message).
  const setupCompletion = a.admission === 'setup.complete' && !!a.setupRun;
  let blockers = g.blockers;
  if (setupCompletion && blockers.some((b) => b.code === 'edge.maintenance')) {
    await assertAdmission(ctx.db, 'setup.complete');
    blockers = blockers.filter((b) => b.code !== 'edge.maintenance');
  }
  if (blockers.length > 0) {
    const first = blockers[0];
    // The maintenance gate throws its own (dated) message.
    if (first.code === 'edge.maintenance') await assertAdmission(ctx.db, 'rotation.start');
    throw new ConvexError({ code: first.code, message: first.message });
  }
  const origin = g.origin!;
  // Not waived by anything: a server change holds this origin's listeners still.
  await assertNoRelayPanelClaim(ctx.db, origin);
  // An edge published for an activating node is one of that run's candidate
  // resources: members never see it before the delivery commit.
  if (a.kind === 'publish' && a.toEdgeId && g.approval?.kind === 'candidate')
    await recordCandidateEdge(ctx, g.approval.run, a.toEdgeId);
  const listenerId = g.listenerId;
  // The evidence snapshot belongs to a detector start; nothing else answers to countries.
  if (
    (a.affectedCountries !== undefined || a.simulationId !== undefined || a.tryOne) &&
    a.trigger !== 'detector'
  )
    throw new ConvexError({
      code: 'validation',
      message: 'Only a detector start carries affected countries or a test block',
    });
  // Options for this one edge: checked where the edge will build.
  let requestedOptions: string | undefined;
  if (a.requestedOptions !== undefined && a.kind !== 'publish') {
    const where = a.requestedLocationId ? await ctx.db.get(a.requestedLocationId) : null;
    const owner = where ? await ctx.db.get(where.accountId) : null;
    if (!where || !owner)
      throw new ConvexError({
        code: 'validation',
        message: 'Options for one address need the location it is built in',
      });
    // The one edge's transport: a load balancer only where it may front it.
    const forListener = listenerId ? await ctx.db.get(listenerId) : null;
    const checked = await checkPickOptions(ctx, where, owner, a.requestedOptions, {
      realityL4: await relayHasReality(ctx.db, a.relayId),
      l4Barred:
        !!forListener && l4BarredFor(forListener, await websocketNodeOf(ctx.db, origin.origin)),
    });
    if (!checked.ok)
      throw new ConvexError({
        code: checked.code,
        message: checked.issues.join('; ') || checked.code,
      });
    requestedOptions = JSON.stringify(checked.options);
  }
  // Some countries' own addresses: a provision, for countries a pick holds.
  const audience = a.audience?.length ? [...new Set(a.audience)].sort() : undefined;
  if (audience) {
    if (a.kind !== 'provision')
      throw new ConvexError({
        code: 'validation',
        message: 'Only a new address can be made for some countries',
      });
    const held = (origin.providerSet ?? []).some(
      (p) =>
        (!a.requestedLocationId || p.locationId === a.requestedLocationId) &&
        pickIntentFor(p, audience, 'exact') !== null,
    );
    if (!held)
      throw new ConvexError({
        code: 'edge.audience_not_picked',
        message: 'No location of this node keeps addresses for those countries',
      });
  }
  const id = await ctx.db.insert('edgeRotations', {
    relayId: a.relayId,
    kind: a.kind,
    trigger: a.trigger,
    burn: a.burn ?? false,
    force,
    ...(g.openLane ? { openLane: true } : {}),
    ...(g.ownPool ? { ownPool: true as const } : {}),
    forceGeoEvidence: a.forceGeoEvidence === true ? true : undefined,
    publishOnDone: a.kind === 'provision' ? (a.publishOnDone ?? false) : undefined,
    targetEdgeId: a.targetEdgeId,
    toEdgeId: a.kind === 'publish' ? a.toEdgeId : undefined,
    listenerId,
    requestedAccountId: a.kind === 'provision' ? a.requestedAccountId : undefined,
    requestedTemplateId: a.kind === 'provision' ? a.requestedTemplateId : undefined,
    allowUnqualified: a.kind === 'provision' && a.allowUnqualified ? true : undefined,
    requestedLocationId:
      a.kind === 'provision' || a.kind === 'replace' ? a.requestedLocationId : undefined,
    onlyLocationId: a.kind === 'provision' ? a.onlyLocationId : undefined,
    ...(audience ? { audience } : {}),
    requestedSpareEdgeId: a.kind === 'replace' ? a.requestedSpareEdgeId : undefined,
    requestedOptions,
    affectedCountries: a.affectedCountries?.slice(0, 20),
    ...(a.tryOne ? { tryOne: true as const } : {}),
    simulationId: a.simulationId,
    setupRun: a.setupRun,
    viaStandby: a.kind === 'publish' ? true : undefined,
    phase: 'select',
    stepVersion: 1,
    cancelRequested: false,
    reason: a.reason?.slice(0, 200),
    hostPlan: [],
    hostPlanCaptured: false,
    forwardWriteAttempted: false,
    flipAttempts: 0,
    rollbackAttempts: 0,
    pollAttempts: 0,
    stepErrors: 0,
    auditIds: [],
    events: [{ at: now, level: 'info', code: 'started', detail: `${a.kind} (${a.trigger})` }],
    actorAdminId: a.actorAdminId,
    startedAt: now,
    updatedAt: now,
  });
  // The open lane counts against its own budget only (convex/edgeLanes.ts).
  if (g.openLane) await countFleetOpenReplace(ctx.db, now);
  else if (a.trigger === 'detector' && !g.ownPool) await countFleetRotation(ctx.db, now);
  const today = todayKey(now);
  const ownTarget = g.ownPool ? g.targetEdge : null;
  await ctx.db.patch(a.relayId, {
    activeRotationId: id,
    ...(ownTarget
      ? {
          audienceReplaces: withOwnReplace(
            origin,
            ownBudgetKey(ownTarget.audience!, ownTarget.listenerId),
            today,
          ),
        }
      : {}),
    ...(a.kind === 'replace' && !g.openLane && !g.ownPool
      ? {
          rotationsDayKey: today,
          rotationsToday: (origin.rotationsDayKey === today ? origin.rotationsToday : 0) + 1,
        }
      : {}),
    ...(g.openLane
      ? { openReplaces: { day: today, count: openReplacesToday(origin, now) + 1 } }
      : {}),
    updatedAt: now,
  });
  // An operator's "address is blocked": judged blocked for suspicion now
  // (convex/edgeTrust.ts; the detector's own burns are judged in its pass).
  if (a.kind === 'replace' && a.burn && a.trigger !== 'detector' && a.targetEdgeId)
    await noteBlockedIn(ctx, a.targetEdgeId, now, now);
  if (
    a.kind === 'provision' &&
    a.allowUnqualified &&
    (a.requestedAccountId || a.requestedLocationId)
  ) {
    // The explicit bootstrap provision: audited by name, never by credential.
    const loc = a.requestedLocationId ? await ctx.db.get(a.requestedLocationId) : null;
    const accountId = a.requestedAccountId ?? loc?.accountId;
    const account = accountId ? await ctx.db.get(accountId) : null;
    const listener = listenerId ? await ctx.db.get(listenerId) : null;
    await auditRotation(ctx, id, {
      actorType: a.actorAdminId ? 'admin' : 'system',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.edge.test_provision',
      targetType: 'relay',
      targetId: a.relayId,
      payload: {
        slug: origin.slug,
        listenerKey: listener?.listenerKey,
        accountName: account?.name,
        provider: account?.provider,
        rotationId: id,
      },
    });
  } else {
    await auditRotation(ctx, id, {
      actorType: a.actorAdminId ? 'admin' : 'system',
      actorId: a.actorAdminId ?? undefined,
      action:
        a.kind === 'replace'
          ? a.burn
            ? 'admin.edge.burn'
            : 'admin.edge.rotate'
          : a.kind === 'publish'
            ? 'admin.edge.publish'
            : 'admin.edge.provision',
      targetType: 'relay',
      targetId: a.relayId,
      payload: {
        slug: origin.slug,
        trigger: a.trigger,
        force,
        forceGeoEvidence: a.forceGeoEvidence === true,
        rotationId: id,
        edgeId: a.kind === 'publish' ? a.toEdgeId : undefined,
        // The options keys an operator set for this one address (values stay on the rotation).
        optionKeys: requestedOptions
          ? Object.keys(parseOptionValues(requestedOptions)).sort()
          : undefined,
      },
    });
  }
  await scheduleStep(ctx, id, 0);
  return { rotationId: id };
}

/**
 * Reconcile: a non-terminal rotation whose next step never ran (crashed action).
 * Bumps the step version so a stale actor that is somehow still alive has every
 * later write ignored by `guard` (fencing), then schedules a fresh step.
 */
export const rekick = internalMutation({
  args: { rotationId: v.id('edgeRotations') },
  handler: async (ctx, { rotationId }) => {
    const r = await ctx.db.get(rotationId);
    if (!r || isTerminalPhase(r.phase)) return null;
    const now = Date.now();
    await ctx.db.patch(rotationId, {
      stepVersion: r.stepVersion + 1,
      stepStartedAt: undefined,
      events: appendEvent(r.events, { at: now, level: 'warn', code: 'rekicked' }),
      updatedAt: now,
    });
    await scheduleStep(ctx, rotationId, 0);
    return null;
  },
});

/** The step action stamps its start so `listStale` can tell "never started" from "started and hung". */
export const markStepStarted = internalMutation({
  args: { rotationId: v.id('edgeRotations'), stepVersion: v.number() },
  handler: async (ctx, { rotationId, stepVersion }) => {
    const r = await ctx.db.get(rotationId);
    if (!r || r.stepVersion !== stepVersion || isTerminalPhase(r.phase)) return null;
    await ctx.db.patch(rotationId, { stepStartedAt: Date.now() });
    return null;
  },
});

export const requestCancel = internalMutation({
  args: { rotationId: v.id('edgeRotations'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { rotationId, actorAdminId }) => {
    const r = await ctx.db.get(rotationId);
    if (!r) throw new ConvexError({ code: 'not_found', message: 'Rotation not found' });
    if (isTerminalPhase(r.phase)) return { ok: true as const, phase: r.phase, deferred: false };
    if (r.phase === 'confirming' || r.phase === 'finalizing') {
      throw new ConvexError({
        code: 'edge.too_late',
        message: 'The rotation is past the point of cancellation',
      });
    }
    const now = Date.now();
    const origin = await ctx.db.get(r.relayId);
    if (r.phase === 'rolling_back') {
      // A rollback is never aborted half-way (the backend Host must land on the
      // previous binding), but the request is RECORDED and audited so the
      // operator is not locked out silently: the rollback finishes on its own
      // (rolled_back) or parks the origin (quarantined) within its attempt caps.
      await ctx.db.patch(rotationId, {
        cancelRequested: true,
        events: appendEvent(r.events, {
          at: now,
          level: 'warn',
          code: 'cancel_requested',
          detail: 'recorded; a rollback completes or quarantines, it is not aborted',
        }),
        updatedAt: now,
      });
      await auditRotation(ctx, rotationId, {
        actorType: 'admin',
        actorId: actorAdminId ?? undefined,
        action: 'admin.edge.cancel',
        targetType: 'relay',
        targetId: r.relayId,
        payload: { slug: origin?.slug ?? '', rotationId, deferred: true },
      });
      return { ok: true as const, phase: r.phase, deferred: true };
    }
    await ctx.db.patch(rotationId, {
      cancelRequested: true,
      events: appendEvent(r.events, { at: now, level: 'warn', code: 'cancel_requested' }),
      updatedAt: now,
    });
    await auditRotation(ctx, rotationId, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.edge.cancel',
      targetType: 'relay',
      targetId: r.relayId,
      payload: { slug: origin?.slug ?? '', rotationId, deferred: false },
    });
    await scheduleStep(ctx, rotationId, 0);
    return { ok: true as const, phase: r.phase, deferred: false };
  },
});

// --- transitions ---------------------------------------------------------------------------

/**
 * The listener's persisted Host intent (`relayListeners.host.intended`, owned
 * by convex/hostOps.ts) follows what this rotation wrote on the listener's
 * Host: the flip's target once it converged, the plan's old tuple once a
 * rollback restored it. The intent is read after the rotation: the server-name
 * resync writes its address and port back onto the Host (`hostOps.resyncSni`),
 * so an intent left at the address the Host was CREATED at would point the
 * Host at an edge that is long gone. Only the Host the plan captured, and only
 * an intent that exists (a Host the plan found that FCP never created carries
 * none); an SNI or Host header the target leaves `undefined` keeps its value.
 */
async function followHostIntent(
  ctx: MutationCtx,
  r: Rotation,
  targetFor: (entry: Rotation['hostPlan'][number]) => HostTarget | null,
  now: number,
): Promise<void> {
  if (!r.listenerId) return;
  const l = await ctx.db.get(r.listenerId);
  const st = l?.host;
  if (!l || !st?.intended || !st.uuid) return;
  const entry = r.hostPlan.find((p) => p.uuid === st.uuid);
  const t = entry ? targetFor(entry) : null;
  if (!t) return;
  await ctx.db.patch(l._id, {
    host: {
      ...st,
      intended: {
        ...st.intended,
        address: t.address,
        port: t.port,
        sni: t.sni === undefined ? st.intended.sni : t.sni,
        host: t.host === undefined ? st.intended.host : t.host,
      },
    },
    updatedAt: now,
  });
}

const advanceEvent = v.union(
  v.object({
    type: v.literal('selected'),
    toEdgeId: v.id('edges'),
    viaStandby: v.boolean(),
    clientCheck: v.optional(v.boolean()),
  }),
  v.object({
    type: v.literal('progress'),
    delayMs: v.number(),
    detail: v.optional(v.string()),
    countPoll: v.optional(v.boolean()),
    countError: v.optional(v.boolean()),
    /**
     * What the new edge's step now waits on (a code from `L7_CERTIFICATE_CODES`),
     * sent only when it CHANGED: the rotation's log, and a guided run's, get
     * one warning per change instead of one per poll.
     */
    waitCode: v.optional(v.string()),
  }),
  v.object({ type: v.literal('provisioned') }),
  v.object({ type: v.literal('verified') }),
  v.object({
    type: v.literal('host_converged'),
    flipped: v.number(),
    /** The tuple the planned Host now carries (the flip's target): the listener's intent follows it. */
    target: v.optional(
      v.object({
        address: v.string(),
        port: v.number(),
        sni: v.optional(v.union(v.string(), v.null())),
        host: v.optional(v.union(v.string(), v.null())),
      }),
    ),
  }),
  v.object({ type: v.literal('reflip') }),
  v.object({ type: v.literal('confirmed') }),
  v.object({
    type: v.literal('fail'),
    code: v.string(),
    detail: v.optional(v.string()),
    rollback: v.boolean(),
    /**
     * The provider refused the new edge's create for good (`refusedCreate`):
     * its location is held on the node for automatic work. `nothingBuilt`:
     * the ledger is empty, so the edge is closed instead of needing an operator.
     * `mayPass`: refused on every try, but not over the request itself
     * (`refusalMayPass`), so the location is held for a shorter while.
     */
    refused: v.optional(
      v.object({
        status: v.optional(v.number()),
        nothingBuilt: v.boolean(),
        mayPass: v.optional(v.boolean()),
      }),
    ),
  }),
  v.object({ type: v.literal('rolled_back') }),
  v.object({ type: v.literal('quarantine'), reason: v.string() }),
  v.object({ type: v.literal('cancelled') }),
);

async function guard(
  ctx: MutationCtx,
  rotationId: Id<'edgeRotations'>,
  stepVersion: number,
): Promise<Rotation | null> {
  const r = await ctx.db.get(rotationId);
  if (!r || r.stepVersion !== stepVersion || isTerminalPhase(r.phase)) return null;
  return r;
}

/**
 * Every terminal transition passes through here (the 5 call sites: failed,
 * rolled_back, quarantined, cancelled, done). A rotation a guided setup run
 * started reports its outcome to the run through the terminal hook, carrying
 * the generation STORED on the rotation row: a run retried since then ignores
 * it (edgeSetupRuns.onRotationTerminal). Scheduled from the same transaction,
 * so a terminal rotation never goes unreported.
 */
async function releaseOrigin(ctx: MutationCtx, r: Rotation, patch: Partial<Origin> = {}) {
  const origin = await ctx.db.get(r.relayId);
  if (origin) {
    await ctx.db.patch(r.relayId, {
      ...(origin.activeRotationId === r._id ? { activeRotationId: undefined } : {}),
      ...patch,
      updatedAt: Date.now(),
    });
  }
  if (r.setupRun) {
    await ctx.scheduler.runAfter(0, internal.edgeSetupRuns.onRotationTerminal, {
      runId: r.setupRun.runId,
      rotationId: r._id,
      generation: r.setupRun.generation,
    });
  }
}

async function auditFailure(
  ctx: MutationCtx,
  r: Rotation,
  phase: Phase,
  outcome: string,
  code: string,
) {
  const origin = await ctx.db.get(r.relayId);
  // What the run was (a spare is not a replacement) and what the provider said
  // during THIS run (a standby's older answer is not this failure's).
  const current = (await ctx.db.get(r._id)) ?? r;
  const created = createdEdgeId(current);
  const answer = providerAnswerOf(
    current.events,
    created ? (await ctx.db.get(created))?.failure : null,
  );
  await auditRotation(ctx, r._id, {
    actorType: 'system',
    action: 'edge.rotation_failed',
    targetType: 'edge_rotation',
    targetId: r._id,
    payload: {
      relaySlug: origin?.slug ?? '',
      trigger: r.trigger,
      kind: r.kind,
      spare: isSpareProvision(r),
      phase,
      outcome,
      step: phase,
      code,
      ...(answer ? { answer } : {}),
      rotationId: r._id,
    },
  });
}

/**
 * The new edge this rotation created (never a pre-existing standby / publish
 * target). Read from the row (`createdEdgeId` / `viaStandby`); rows created
 * before those fields existed fall back to the event log.
 */
function createdEdgeId(r: Rotation): Id<'edges'> | null {
  return createdEdgeIdOf(r);
}

/**
 * Give an allocation back when a provision failed BEFORE any provider call
 * (nothing was created, so the day's budget was not spent). Only when every
 * step is still pending and the ledger is empty; same-day only. `refused`: the
 * provider refused the first create for good, so a step was sent but nothing
 * was created either.
 */
async function refundAllocation(
  ctx: MutationCtx,
  edge: Edge,
  opts: { refused?: boolean } = {},
): Promise<boolean> {
  if (!edge.accountId) return false;
  if (edge.resources.length > 0) return false;
  if (
    edge.steps.some(
      (s) => s.state !== 'pending' || (!opts.refused && (s.attempt > 0 || s.startedAt)),
    )
  )
    return false;
  const acct = await ctx.db.get(edge.accountId);
  if (!acct || acct.allocationsDayKey !== dayKey() || acct.allocationsToday <= 0) return false;
  await ctx.db.patch(acct._id, {
    allocationsToday: acct.allocationsToday - 1,
    updatedAt: Date.now(),
  });
  return true;
}

/**
 * Put `edgeId` at `index` of the published pool. An UNEXPECTED occupant (not
 * the edge itself) is evicted explicitly — unpublished, audited with this
 * rotation's id, returned so the caller can list it as a standby — rather than
 * silently overwritten.
 */
async function placeAt(
  ctx: MutationCtx,
  origin: Origin,
  published: readonly (Id<'edges'> | null)[],
  index: number,
  edgeId: Id<'edges'>,
  rotationId: Id<'edgeRotations'>,
  now: number,
): Promise<{ published: (Id<'edges'> | null)[]; evicted: Id<'edges'> | null }> {
  const occupant = published[index] ?? null;
  if (!occupant || occupant === edgeId) {
    return { published: withEdgeAt(published, index, edgeId), evicted: null };
  }
  const occ = await ctx.db.get(occupant);
  if (occ && occ.publication === 'published') {
    await ctx.db.patch(occ._id, {
      publication: 'unpublished',
      poolIndex: undefined,
      updatedAt: now,
    });
  }
  await auditRotation(ctx, rotationId, {
    actorType: 'system',
    action: 'edge.unpublished',
    targetType: 'edge',
    targetId: occupant,
    payload: {
      relaySlug: origin.slug,
      edgeId: occupant,
      poolIndex: index,
      epoch: origin.publicationEpoch + 1,
      rotationId,
    },
  });
  return {
    published: withEdgeAt(withoutEdge(published, occupant), index, edgeId),
    evicted: occ && occ.status !== 'destroyed' ? occupant : null,
  };
}

/**
 * A guided run waiting on this rotation hears what its new edge waits on (one
 * event per change), so its progress line says why it is still waiting. Only
 * the run's own generation, and only while it is waiting on THIS rotation.
 */
async function noteRunWaiting(ctx: MutationCtx, r: Rotation, code: string, now: number) {
  if (!r.setupRun) return;
  const run = await ctx.db.get(r.setupRun.runId);
  if (!run || run.generation !== r.setupRun.generation || run.state !== 'waiting') return;
  if (run.expect?.rotationId !== r._id) return;
  await ctx.db.patch(run._id, {
    events: appendRunEvent(run.events, { at: now, level: 'warn', code }),
    updatedAt: now,
  });
}

export const advance = internalMutation({
  args: { rotationId: v.id('edgeRotations'), stepVersion: v.number(), event: advanceEvent },
  handler: async (ctx, { rotationId, stepVersion, event }) => {
    const r = await guard(ctx, rotationId, stepVersion);
    if (!r) return { ok: false as const };
    const now = Date.now();
    const next = stepVersion + 1;
    const ev = (level: RotationEvent['level'], code: string, detail?: string) =>
      appendEvent(r.events, { at: now, level, code, detail });
    const poll = EDGE_PLUMBING.pollMs;
    switch (event.type) {
      case 'selected': {
        await ctx.db.patch(rotationId, {
          toEdgeId: event.toEdgeId,
          viaStandby: event.viaStandby,
          ...(event.clientCheck ? { clientCheckGate: { attempts: 0 } } : {}),
          createdEdgeId: event.viaStandby ? undefined : event.toEdgeId,
          phase: event.viaStandby ? 'verifying' : 'provisioning',
          stepVersion: next,
          events: ev('info', event.viaStandby ? 'selected_standby' : 'selected_provision'),
          updatedAt: now,
        });
        if (!event.viaStandby)
          await ctx.db.patch(event.toEdgeId, {
            status: 'provisioning',
            statusChangedAt: now,
            updatedAt: now,
          });
        await scheduleStep(ctx, rotationId, 0);
        return { ok: true as const };
      }
      case 'progress': {
        let events = event.detail
          ? ev(event.countError ? 'warn' : 'info', 'progress', event.detail)
          : r.events;
        if (event.waitCode) {
          events = appendEvent(events, { at: now, level: 'warn', code: event.waitCode });
          await noteRunWaiting(ctx, r, event.waitCode, now);
        }
        await ctx.db.patch(rotationId, {
          stepVersion: next,
          pollAttempts: event.countPoll ? r.pollAttempts + 1 : r.pollAttempts,
          stepErrors: event.countError ? (r.stepErrors ?? 0) + 1 : r.stepErrors,
          events,
          updatedAt: now,
        });
        await scheduleStep(ctx, rotationId, event.delayMs);
        return { ok: true as const };
      }
      case 'provisioned': {
        if (r.toEdgeId) {
          await ctx.db.patch(r.toEdgeId, {
            status: 'verifying',
            statusChangedAt: now,
            updatedAt: now,
          });
          // A create that succeeded where the provider refused one before (an
          // operator's own provision, or the hold ran out): the quota or the
          // setting was fixed, so automatic work may come back at once.
          const to = await ctx.db.get(r.toEdgeId);
          const origin = to?.locationId ? await ctx.db.get(r.relayId) : null;
          const lifted =
            origin && to?.locationId
              ? withoutRefusedLocation(origin.refusedLocations, to.locationId, now)
              : null;
          if (origin && lifted)
            await ctx.db.patch(origin._id, { refusedLocations: lifted, updatedAt: now });
        }
        await ctx.db.patch(rotationId, {
          phase: 'verifying',
          stepVersion: next,
          pollAttempts: 0,
          provisionedAt: now,
          events: ev('info', 'provisioned'),
          updatedAt: now,
        });
        await scheduleStep(ctx, rotationId, 0);
        return { ok: true as const };
      }
      case 'verified': {
        if (r.toEdgeId) {
          const e = await ctx.db.get(r.toEdgeId);
          if (e && e.status !== 'active') {
            await ctx.db.patch(r.toEdgeId, {
              status: 'active',
              statusChangedAt: now,
              updatedAt: now,
            });
            await scheduleNameOnAddress(ctx, e, { ...e, status: 'active' });
          }
        }
        await ctx.db.patch(rotationId, {
          phase: 'publishing',
          stepVersion: next,
          events: ev('info', 'verified'),
          updatedAt: now,
        });
        await scheduleStep(ctx, rotationId, 0);
        return { ok: true as const };
      }
      case 'host_converged': {
        await ctx.db.patch(rotationId, {
          phase: 'confirming',
          stepVersion: next,
          flippedAt: event.flipped > 0 ? now : r.flippedAt,
          events: ev('info', 'hosts_converged', `${event.flipped} host(s)`),
          updatedAt: now,
        });
        const target = event.target;
        if (target) await followHostIntent(ctx, r, () => target, now);
        await scheduleStep(ctx, rotationId, poll);
        return { ok: true as const };
      }
      case 'reflip': {
        await ctx.db.patch(rotationId, {
          phase: 'host_flipping',
          stepVersion: next,
          events: ev('warn', 'hosts_drifted_reflip'),
          updatedAt: now,
        });
        await scheduleStep(ctx, rotationId, 0);
        return { ok: true as const };
      }
      case 'confirmed': {
        await ctx.db.patch(rotationId, {
          phase: 'finalizing',
          stepVersion: next,
          events: ev('info', 'confirmed'),
          updatedAt: now,
        });
        await scheduleStep(ctx, rotationId, 0);
        return { ok: true as const };
      }
      case 'fail': {
        // A new CDN name blocked before members got it: hold, do not try again.
        // Not after the flip (a roll-back): members may already have had it.
        const explained =
          event.code === 'replacement_blocked' &&
          !event.rollback &&
          (await recordFreshNameBlock(ctx, r, event.detail, now));
        // The one new address tried was blocked too, and no pause of its CDN
        // explains it: the transport waits a day.
        if (event.code === 'replacement_blocked' && r.tryOne && !explained)
          await recordTransportBlock(ctx, r, event.detail, now);
        if (event.rollback) {
          await ctx.db.patch(rotationId, {
            phase: 'rolling_back',
            stepVersion: next,
            outcome: event.code,
            events: ev('error', event.code, event.detail),
            updatedAt: now,
          });
          await scheduleStep(ctx, rotationId, 0);
          return { ok: true as const };
        }
        const created = createdEdgeId(r);
        let refunded = false;
        let refusedAt: Id<'edgeLocations'> | null = null;
        if (created) {
          const e = await ctx.db.get(created);
          // A create the provider refused for good: the node's automatic work
          // keeps out of that location for a while (lib/edges/refusedLocations.ts).
          if (event.refused && e?.locationId) refusedAt = e.locationId;
          if (e && !['needs_operator', 'destroyed'].includes(e.status)) {
            // The template changed under a provision that had not called the
            // provider yet, or the provider refused its first create: nothing
            // exists, so the day's allocation is given back.
            if (event.code === 'template_changed') refunded = await refundAllocation(ctx, e);
            else if (event.refused?.nothingBuilt)
              refunded = await refundAllocation(ctx, e, { refused: true });
            await ctx.db.patch(created, {
              status: 'failed',
              statusChangedAt: now,
              // The provider's last answer stays (`nextFailure`): it is why the
              // run ended. A refusal's own record (its step, status and words)
              // stands as the step wrote it.
              failure:
                event.refused && e.failure
                  ? e.failure
                  : nextFailure(e.failure, { step: r.phase, code: event.code }),
              // A failed edge waits on nothing any more (the code is the failure now).
              waiting: undefined,
              updatedAt: now,
            });
          }
        }
        await ctx.db.patch(rotationId, {
          phase: 'failed',
          stepVersion: next,
          outcome: event.code,
          finishedAt: now,
          nextStepAt: undefined,
          events: appendEvent(
            refusedAt
              ? appendEvent(ev('error', event.code, event.detail), {
                  at: now,
                  level: 'warn',
                  code: 'location_held',
                })
              : ev('error', event.code, event.detail),
            { at: now, level: 'info', code: refunded ? 'allocation_refunded' : 'failed' },
          ),
          updatedAt: now,
        });
        const origin = refusedAt || r.tryOne ? await ctx.db.get(r.relayId) : null;
        // A replacement FCP's own check found not working is not bought again
        // at once: the cooldown holds the next automatic try (a manual replace
        // can force), and the address still in use keeps serving meanwhile.
        await releaseOrigin(ctx, r, {
          ...(event.code === 'client_check_failed'
            ? { cooldownUntil: now + CLIENT_CHECK_FAIL_COOLDOWN_MS }
            : {}),
          // Nor the one new address tried, when no answer came from the
          // affected countries: that says nothing about the transport, so it
          // is tried again after the usual cooldown (and within the daily cap).
          ...(event.code === 'qualification_inconclusive' &&
          r.tryOne &&
          !r.openLane &&
          !r.ownPool &&
          origin
            ? {
                cooldownUntil:
                  now + originPolicy(origin, await resolveEdgeConfig(ctx.db)).cooldownMs,
              }
            : {}),
          ...(refusedAt && origin
            ? {
                refusedLocations: withRefusedLocation(
                  origin.refusedLocations,
                  {
                    locationId: refusedAt,
                    code: event.code,
                    ...(event.refused?.status !== undefined
                      ? { status: event.refused.status }
                      : {}),
                    at: now,
                    until:
                      now +
                      (event.refused?.mayPass ? PASSING_REFUSAL_HOLD_MS : REFUSED_LOCATION_HOLD_MS),
                  },
                  now,
                ),
              }
            : {}),
        });
        await auditFailure(ctx, r, r.phase, 'failed', event.code);
        return { ok: true as const };
      }
      case 'rolled_back': {
        await ctx.db.patch(rotationId, {
          phase: 'rolled_back',
          stepVersion: next,
          finishedAt: now,
          nextStepAt: undefined,
          events: ev('warn', 'rolled_back'),
          updatedAt: now,
        });
        // The rollback wrote the plan's old tuple back (or nothing was written).
        if (forwardWriteAttempted(r)) await followHostIntent(ctx, r, rollbackTargetFor, now);
        await releaseOrigin(ctx, r);
        const origin = await ctx.db.get(r.relayId);
        await auditRotation(ctx, r._id, {
          actorType: 'system',
          action: 'edge.rolled_back',
          targetType: 'edge_rotation',
          targetId: r._id,
          payload: { relaySlug: origin?.slug ?? '', hosts: r.hostPlan.length },
        });
        await auditFailure(ctx, r, 'rolling_back', 'rolled_back', r.outcome ?? 'unknown');
        return { ok: true as const };
      }
      case 'quarantine': {
        await ctx.db.patch(rotationId, {
          phase: 'quarantined',
          stepVersion: next,
          finishedAt: now,
          nextStepAt: undefined,
          events: ev('error', 'quarantined', event.reason),
          updatedAt: now,
        });
        if (r.toEdgeId) {
          const e = await ctx.db.get(r.toEdgeId);
          if (e && e.status !== 'destroyed')
            await ctx.db.patch(r.toEdgeId, {
              status: 'quarantined',
              statusChangedAt: now,
              updatedAt: now,
            });
        }
        await releaseOrigin(ctx, r, {
          quarantine: { rotationId, since: now, reason: event.reason },
        });
        const origin = await ctx.db.get(r.relayId);
        await auditRotation(ctx, r._id, {
          actorType: 'system',
          action: 'edge.quarantined',
          targetType: 'relay',
          targetId: r.relayId,
          payload: { relaySlug: origin?.slug ?? '', rotationId, reason: event.reason },
        });
        return { ok: true as const };
      }
      case 'cancelled': {
        const created = createdEdgeId(r);
        if (created) {
          const e = await ctx.db.get(created);
          if (e && !['destroyed', 'needs_operator'].includes(e.status)) {
            await ctx.db.patch(created, {
              status: 'cancelled',
              statusChangedAt: now,
              updatedAt: now,
            });
          }
        }
        await ctx.db.patch(rotationId, {
          phase: 'cancelled',
          stepVersion: next,
          outcome: 'cancelled',
          finishedAt: now,
          nextStepAt: undefined,
          events: ev('warn', 'cancelled'),
          updatedAt: now,
        });
        await releaseOrigin(ctx, r);
        return { ok: true as const };
      }
    }
  },
});

/** Commit a fresh-provision selection: reserves capacity/budget + inserts the planned edge. */
export const commitSelection = internalMutation({
  args: {
    rotationId: v.id('edgeRotations'),
    stepVersion: v.number(),
    listenerId: v.id('relayListeners'),
    accountId: v.id('edgeProviderAccounts'),
    locationId: v.optional(v.id('edgeLocations')),
    templateId: v.optional(v.union(v.id('edgeTemplates'), v.null())),
    templateHash: v.string(),
    /** The location's own template hash, and the pick's choices (JSON), when the pick has options. */
    baseTemplateHash: v.optional(v.string()),
    choices: v.optional(v.string()),
    nameNonce: v.string(),
    /** A front named from the account's pool: the name the plan took (checked again here). */
    hostname: v.optional(v.string()),
    listeners: v.array(
      v.object({
        edgePort: v.number(),
        originAddress: v.string(),
        originPort: v.number(),
        transport: v.optional(v.union(v.literal('tcp'), v.literal('udp'))),
      }),
    ),
    steps: v.array(
      v.object({
        id: v.string(),
        kind: v.string(),
        resourceName: v.string(),
        discoverability: v.union(v.literal('by_name'), v.literal('by_tag'), v.literal('none')),
      }),
    ),
    /** The EFFECTIVE rendered template params (adapter defaults applied), frozen into the intent. */
    templateParams: v.optional(v.any()),
    /** The run proves the new L4 address with FCP's own client check. */
    clientCheck: v.optional(v.boolean()),
  },
  handler: async (ctx, a) => {
    const r = await guard(ctx, a.rotationId, a.stepVersion);
    if (!r) return { ok: false as const, code: 'stale' as const };
    const origin = await ctx.db.get(r.relayId);
    const account = await ctx.db.get(a.accountId);
    const listener = await ctx.db.get(a.listenerId);
    if (!origin || !account || !listener) return { ok: false as const, code: 'missing' as const };
    const layer = edgeLayerOf(account.provider);
    // Freeze the intent HERE, before any provider call: from this point on, an
    // operator editing the account's certificate authority or the template no
    // longer moves this edge (the location's zone, DNS account and TLS
    // configuration never change). Everything the remaining steps, discovery,
    // describe and destroy need is on the row.
    let provisionIntent: ProvisionIntent | null = null;
    let poolHostname: string | undefined;
    if (layer === 'l7') {
      const location = a.locationId
        ? await ctx.db.get(a.locationId)
        : await defaultLocationOf(ctx.db, account);
      const place = await l7PlaceOf(ctx.db, account, location);
      const dnsAccount = place.dnsAccountId
        ? await ctx.db.get(place.dnsAccountId as Id<'edgeProviderAccounts'>)
        : null;
      if (place.dnsAccountId && !dnsAccount)
        return { ok: false as const, code: 'dns_account_missing' as const };
      // A disabled DNS account stops NEW allocations (reconciliation and
      // destroy keep working through it, which is why this is the only gate).
      if (dnsAccount && !dnsAccount.enabled)
        return { ok: false as const, code: 'dns_account_disabled' as const };
      // A pool name is taken once: checked here, in the mutation that records
      // it, so two runs planned at the same moment cannot both take it.
      if (hostnameFromPool(account.provider)) {
        if (
          !a.hostname ||
          !place.zoneName ||
          !poolHostnameFree(
            a.hostname,
            hostnamePoolOf(account.settings as Record<string, unknown>),
            place.zoneName,
            takenHostnamesOf(account.hostnamesTaken),
          )
        )
          return { ok: false as const, code: 'hostname_pool_empty' as const };
        poolHostname = a.hostname;
      }
      try {
        provisionIntent = buildProvisionIntent({
          account: {
            id: account._id as string,
            provider: account.provider,
            settings: account.settings as Record<string, unknown>,
          },
          place,
          // The certificate the node's pick asks for (the account's defaults otherwise).
          certificate: certificateValuesFor(
            account.provider,
            accountOptionDefaultsOf(account),
            a.choices !== undefined ? parseOptionValues(a.choices) : null,
          ),
          specName: edgeResourceName(origin.slug, a.nameNonce),
          templateParams: (a.templateParams as Record<string, unknown>) ?? {},
          templateHash: a.templateHash,
          listener,
          ...(poolHostname ? { hostnameOverride: poolHostname } : {}),
        });
      } catch (err) {
        return {
          ok: false as const,
          code: err instanceof IntentError ? err.code : 'intent_failed',
        };
      }
    }
    let inserted: { id: Id<'edges'>; name: string };
    try {
      inserted = await insertPlannedEdge(ctx, {
        relayId: r.relayId,
        listenerId: a.listenerId,
        accountId: a.accountId,
        locationId: a.locationId ?? null,
        templateId: a.templateId,
        templateHash: a.templateHash,
        ...(a.choices !== undefined
          ? { choices: a.choices, baseTemplateHash: a.baseTemplateHash }
          : {}),
        listeners: a.listeners,
        steps: a.steps,
        nameNonce: a.nameNonce,
        layer,
        provisionIntent,
        planSize: sizeOf(account.provider, a.templateParams as Record<string, unknown> | undefined),
        audienceIntent: await audienceIntentOf(ctx.db, r, origin, a.locationId ?? null),
      });
    } catch (err) {
      const code =
        err instanceof ConvexError
          ? String((err.data as { code?: string }).code ?? 'insert_failed')
          : 'insert_failed';
      return { ok: false as const, code };
    }
    if (poolHostname)
      await ctx.db.patch(account._id, {
        hostnamesTaken: [...takenHostnamesOf(account.hostnamesTaken), poolHostname],
      });
    const now = Date.now();
    await ctx.db.patch(a.rotationId, {
      toEdgeId: inserted.id,
      createdEdgeId: inserted.id,
      viaStandby: false,
      ...(a.clientCheck ? { clientCheckGate: { attempts: 0 } } : {}),
      phase: 'provisioning',
      stepVersion: a.stepVersion + 1,
      events: appendEvent(r.events, {
        at: now,
        level: 'info',
        code: 'selected_provision',
        detail: inserted.name,
      }),
      updatedAt: now,
    });
    await ctx.db.patch(inserted.id, {
      status: 'provisioning',
      statusChangedAt: now,
      updatedAt: now,
    });
    await scheduleStep(ctx, a.rotationId, 0);
    return { ok: true as const, edgeId: inserted.id };
  },
});

/**
 * Publishing: swap the published pool in ONE transaction. Replace keeps the
 * target's pool index (the old edge goes to draining); provision/publish take
 * the lowest free index. Decides whether a template-Host flip follows.
 */
export const applyPublish = internalMutation({
  args: { rotationId: v.id('edgeRotations'), stepVersion: v.number() },
  handler: async (ctx, { rotationId, stepVersion }) => {
    const r = await guard(ctx, rotationId, stepVersion);
    if (!r || !r.toEdgeId) return { ok: false as const, code: 'stale' as const };
    const cfg = await resolveEdgeConfig(ctx.db);
    const origin = await ctx.db.get(r.relayId);
    const to = await ctx.db.get(r.toEdgeId);
    if (!origin || !to) return { ok: false as const, code: 'missing' as const };
    const now = Date.now();
    const next = stepVersion + 1;
    let published = origin.publishedEdgeIds;
    let poolIndex: number | null = null;
    let previousBinding: Rotation['previousBinding'] = undefined;
    // The address a replace swaps out: the new one takes its lane (lib/edges/lanes.ts).
    let replaced: Edge | null = null;
    if (r.kind === 'provision' && !r.publishOnDone) {
      // Standby provision: verified, paid for, deliberately not rendered — it is
      // finalized whatever its publishability right now (a profile disabled
      // mid-run must not destroy a freshly provisioned edge).
      await ctx.db.patch(rotationId, {
        phase: 'finalizing',
        stepVersion: next,
        events: appendEvent(r.events, { at: now, level: 'info', code: 'standby' }),
        updatedAt: now,
      });
      await ctx.db.patch(r.relayId, {
        standbyEdgeIds: [...origin.standbyEdgeIds.filter((e) => e !== to._id), to._id],
        updatedAt: now,
      });
      await scheduleStep(ctx, rotationId, 0);
      return { ok: true as const, poolIndex: null, needsHostFlip: false };
    }
    const check = await checkPublishable(ctx, to, cfg.requireProviderHealth);
    if (!check.ok && check.code === 'unverified_endpoint' && !r.viaStandby) {
      // A freshly provisioned L4 edge is paid for and healthy but not yet
      // confirmed by the operator: keep it as a SPARE (attention
      // `spare_untested`) rather than failing the run and destroying it. The
      // target of a replace stays published.
      await ctx.db.patch(rotationId, {
        phase: 'finalizing',
        stepVersion: next,
        events: appendEvent(r.events, { at: now, level: 'warn', code: 'unverified_standby' }),
        updatedAt: now,
      });
      await ctx.db.patch(r.relayId, {
        standbyEdgeIds: [...origin.standbyEdgeIds.filter((e) => e !== to._id), to._id],
        updatedAt: now,
      });
      await scheduleStep(ctx, rotationId, 0);
      return { ok: true as const, poolIndex: null, needsHostFlip: false };
    }
    if (!check.ok) return { ok: false as const, code: check.code ?? 'not_publishable' };
    // The node's approval, checked again where the result is published: the
    // selection picked within the approved shape, but the node may have moved
    // since (a new review, maintenance, retirement). Out of shape, the paid-for
    // edge stays a standby and a replace leaves its target published; as a
    // candidate of the node's running activation it is recorded as one, so
    // members never see it before the commit.
    if (publishesUnderApproval(r)) {
      const approval = await publicationApproval(ctx, origin, to);
      // A replace needs a replacement members can be served at once: a
      // candidate (hidden until its activation commits) would leave the
      // swapped-out slot dark, so it stays a standby like a refused one.
      if (approval.kind === 'refused' || (r.kind === 'replace' && approval.kind === 'candidate')) {
        await ctx.db.patch(rotationId, {
          phase: 'finalizing',
          stepVersion: next,
          events: appendEvent(r.events, {
            at: now,
            level: 'warn',
            code: 'outside_approved_shape',
            detail: approval.kind === 'refused' ? approval.code : 'activation_running',
          }),
          updatedAt: now,
        });
        await ctx.db.patch(r.relayId, {
          standbyEdgeIds: [...origin.standbyEdgeIds.filter((e) => e !== to._id), to._id],
          updatedAt: now,
        });
        await scheduleStep(ctx, rotationId, 0);
        return { ok: true as const, poolIndex: null, needsHostFlip: false };
      }
      if (approval.kind === 'candidate') await recordCandidateEdge(ctx, approval.run, to._id);
    }
    // Its audience, fixed now at its first publication (docs/edges.md
    // "Addresses only for some countries"): at an only location an address that
    // cannot take it stays a spare, and a replace leaves its target published.
    const swappingOut =
      r.kind === 'replace' && r.targetEdgeId ? await ctx.db.get(r.targetEdgeId) : null;
    const audience = await audienceForPublish(ctx.db, to, swappingOut);
    if ('refused' in audience) {
      await ctx.db.patch(rotationId, {
        phase: 'finalizing',
        stepVersion: next,
        events: appendEvent(r.events, {
          at: now,
          level: 'warn',
          code: 'audience_standby',
          detail: audience.refused,
        }),
        updatedAt: now,
      });
      await ctx.db.patch(r.relayId, {
        standbyEdgeIds: [...origin.standbyEdgeIds.filter((e) => e !== to._id), to._id],
        updatedAt: now,
      });
      await scheduleStep(ctx, rotationId, 0);
      return { ok: true as const, poolIndex: null, needsHostFlip: false };
    }
    // Contained now or before (republished): never the template either way.
    const contained = audience.contained;
    // Nor is it ever a transport's first address (the backend's Host and every
    // raw body follow that one): with none in use for everyone it stays a spare.
    if (contained && !(await ctx.db.get(to.listenerId))?.templateEdgeId) {
      await ctx.db.patch(rotationId, {
        phase: 'finalizing',
        stepVersion: next,
        events: appendEvent(r.events, {
          at: now,
          level: 'warn',
          code: 'audience_standby',
          detail: 'audience_first_address',
        }),
        updatedAt: now,
      });
      await ctx.db.patch(r.relayId, {
        standbyEdgeIds: [...origin.standbyEdgeIds.filter((e) => e !== to._id), to._id],
        updatedAt: now,
      });
      await scheduleStep(ctx, rotationId, 0);
      return { ok: true as const, poolIndex: null, needsHostFlip: false };
    }
    if (r.kind === 'replace') {
      const target = r.targetEdgeId ? await ctx.db.get(r.targetEdgeId) : null;
      if (!target || target.publication !== 'published' || target.poolIndex === undefined)
        return { ok: false as const, code: 'target_gone' as const };
      replaced = target;
      // Who receives the replacement: ONE decision (lib/edges/replacementHolders.ts).
      poolIndex = replacementPlacement({
        policy: replacementPolicyOf(origin),
        target: { poolIndex: target.poolIndex },
      }).poolIndex;
      previousBinding = {
        edgeId: target._id,
        listenerId: target.listenerId,
        poolIndex: target.poolIndex,
      };
      await ctx.db.patch(target._id, {
        publication: 'draining',
        status: 'draining',
        poolIndex: undefined,
        drainUntil: now + originPolicy(origin, cfg).drainMs,
        statusChangedAt: now,
        updatedAt: now,
      });
      published = withoutEdge(published, target._id);
    } else {
      // Reserved allocation: a free slot is held for a listener with no
      // template edge; an extra copy for a covered listener stays a standby.
      const alloc = allocatePoolIndex(
        published,
        origin.desiredPublished,
        await poolAdmitOf(ctx.db, origin, to),
      );
      if ('refused' in alloc) {
        // Pool full (or its free slots reserved): keep the edge as a standby and
        // finish, said on the run (`standbyReason`) and in the activity.
        await ctx.db.patch(rotationId, {
          phase: 'finalizing',
          stepVersion: next,
          events: appendEvent(r.events, {
            at: now,
            level: 'warn',
            code: alloc.refused === 'pool_full' ? 'pool_full_standby' : 'pool_reserved_standby',
          }),
          updatedAt: now,
        });
        await ctx.db.patch(r.relayId, {
          standbyEdgeIds: [...origin.standbyEdgeIds.filter((e) => e !== to._id), to._id],
          updatedAt: now,
        });
        await auditRotation(ctx, rotationId, {
          actorType: 'system',
          action: 'edge.publish_held',
          targetType: 'edge',
          targetId: to._id,
          payload: { relaySlug: origin.slug, edgeId: to._id, code: alloc.refused, rotationId },
        });
        await scheduleStep(ctx, rotationId, 0);
        return { ok: true as const, poolIndex: null, needsHostFlip: false };
      }
      poolIndex = alloc.index;
    }
    // Its lane, fixed now at its first publication (before `publishedAt` is set).
    const lane = await laneForPublish(ctx.db, origin, to, replaced, { contained });
    await ctx.db.patch(to._id, {
      publication: 'published',
      poolIndex,
      ...lane,
      ...audience.patch,
      publishedAt: now,
      // The re-block guard reads where a replacement came from.
      ...(previousBinding
        ? { replacementOf: { edgeId: previousBinding.edgeId, at: now, trigger: r.trigger } }
        : {}),
      updatedAt: now,
    });
    // The replaced address's name serves the new one, where it may move
    // (edgeNames.ts `moveNameOnReplace`): members holding it need no refresh.
    if (replaced)
      await moveNameOnReplace(ctx, {
        from: replaced,
        to,
        toLane: edgeLaneOf({ lane: lane.lane ?? to.lane }),
        toAudience: audience.patch.audience ?? to.audience,
        now,
        rotationId,
      });
    const epoch = origin.publicationEpoch + 1;
    await ctx.db.patch(r.relayId, {
      publishedEdgeIds: withEdgeAt(published, poolIndex, to._id),
      standbyEdgeIds: origin.standbyEdgeIds.filter((e) => e !== to._id),
      publicationEpoch: epoch,
      updatedAt: now,
    });
    await auditRotation(ctx, rotationId, {
      actorType: 'system',
      action: 'edge.published',
      targetType: 'edge',
      targetId: to._id,
      payload: { relaySlug: origin.slug, edgeId: to._id, poolIndex, epoch, rotationId },
    });
    if (previousBinding) {
      await auditRotation(ctx, rotationId, {
        actorType: 'system',
        action: 'edge.unpublished',
        targetType: 'edge',
        targetId: previousBinding.edgeId,
        payload: {
          relaySlug: origin.slug,
          edgeId: previousBinding.edgeId,
          poolIndex,
          epoch,
          rotationId,
        },
      });
    }
    // Each listener's template edge follows the pool it now describes, BEFORE
    // the flip decision reads it: a stale pointer (at a drained edge) would
    // otherwise let a replace of the real template edge skip the Host flip.
    await refreshTemplateEdges(ctx, origin);
    // A contained address never becomes the template: no Host follows it.
    const needsHostFlip =
      !contained &&
      (await needsHostFlipFor(
        ctx,
        origin,
        to,
        r.kind === 'replace' && r.targetEdgeId ? await ctx.db.get(r.targetEdgeId) : null,
      ));
    await ctx.db.patch(rotationId, {
      phase: needsHostFlip ? 'host_flipping' : 'finalizing',
      stepVersion: next,
      previousBinding,
      events: appendEvent(r.events, {
        at: now,
        level: 'info',
        code: 'published',
        detail: `pool index ${poolIndex}${needsHostFlip ? ', backend Host flip follows' : origin.hostMode === 'operator' ? ', Host left to the operator' : origin.hostMode === 'none' ? ', no backend Host' : ''}`,
      }),
      updatedAt: now,
    });
    await scheduleStep(ctx, rotationId, 0);
    return { ok: true as const, poolIndex, needsHostFlip };
  },
});

/** Persist the observed Host plan (captured once, at the start of the flip). */
export const setHostPlan = internalMutation({
  args: {
    rotationId: v.id('edgeRotations'),
    stepVersion: v.number(),
    hostPlan: v.array(
      v.object({
        listenerKey: v.optional(v.string()),
        uuid: v.string(),
        oldAddress: v.string(),
        oldPort: v.number(),
        inboundUuid: v.optional(v.string()),
        // Version 2 also captured the previous SNI / Host header, so a rollback
        // can restore the whole tuple, clears included. A plan without it is a
        // LEGACY one (rotation in flight at deploy time): its historical names
        // are unknown, and unknown is never written back as "clear".
        snapshotVersion: v.optional(v.number()),
        oldSni: v.optional(v.union(v.string(), v.null())),
        oldHost: v.optional(v.union(v.string(), v.null())),
      }),
    ),
    listenerId: v.id('relayListeners'),
    templateHostUuid: v.optional(v.union(v.string(), v.null())),
  },
  handler: async (ctx, a) => {
    const r = await guard(ctx, a.rotationId, a.stepVersion);
    if (!r) return { ok: false as const };
    const now = Date.now();
    await ctx.db.patch(a.rotationId, {
      hostPlan: a.hostPlan,
      hostPlanCaptured: true,
      stepVersion: a.stepVersion + 1,
      events: appendEvent(r.events, {
        at: now,
        level: 'info',
        code: 'host_plan',
        detail: `${a.hostPlan.length} host(s)`,
      }),
      updatedAt: now,
    });
    if (a.templateHostUuid) {
      // The plan found the listener's Host on the backend: it is present and, if
      // FCP had not created it, adopted.
      const l = await ctx.db.get(a.listenerId);
      if (l)
        await ctx.db.patch(a.listenerId, {
          host: {
            ...(l.host ?? { state: 'present' as const }),
            state: 'present',
            uuid: a.templateHostUuid,
            ownership: l.host?.ownership ?? 'adopted',
            op: undefined,
          },
          updatedAt: now,
        });
    }
    await scheduleStep(ctx, a.rotationId, 0);
    return { ok: true as const, stepVersion: a.stepVersion + 1 };
  },
});

/** Claim the single in-flight Host write; counts flip / rollback attempts against their caps. */
export const claimHostOp = internalMutation({
  args: {
    rotationId: v.id('edgeRotations'),
    stepVersion: v.number(),
    hostUuid: v.string(),
    direction: v.union(v.literal('forward'), v.literal('rollback')),
  },
  handler: async (ctx, a) => {
    const r = await guard(ctx, a.rotationId, a.stepVersion);
    if (!r) return { ok: false as const, code: 'stale' as const };
    const now = Date.now();
    if (r.currentOp && r.currentOp.expiresAt > now)
      return { ok: false as const, code: 'op_busy' as const };
    const attempts = a.direction === 'forward' ? r.flipAttempts + 1 : r.rollbackAttempts + 1;
    const cap =
      a.direction === 'forward' ? EDGE_PLUMBING.maxFlipAttempts : EDGE_PLUMBING.maxRollbackAttempts;
    if (attempts > cap) return { ok: false as const, code: 'max_attempts' as const };
    const op = {
      opId: randomHex(8),
      kind: 'host_write' as const,
      hostUuid: a.hostUuid,
      direction: a.direction,
      attempt: attempts,
      claimedAt: now,
      expiresAt: now + EDGE_PLUMBING.opClaimMs,
    };
    await ctx.db.patch(a.rotationId, {
      currentOp: op,
      // Set with the claim, not the settle: a PATCH that lands but times out
      // before its settle still counts as "the backend may hold the new address".
      ...(a.direction === 'forward'
        ? { flipAttempts: attempts, forwardWriteAttempted: true }
        : { rollbackAttempts: attempts }),
      updatedAt: now,
    });
    return { ok: true as const, opId: op.opId };
  },
});

export const settleHostOp = internalMutation({
  args: {
    rotationId: v.id('edgeRotations'),
    opId: v.string(),
    ok: v.boolean(),
    detail: v.optional(v.string()),
  },
  handler: async (ctx, a) => {
    const r = await ctx.db.get(a.rotationId);
    if (!r || !r.currentOp || r.currentOp.opId !== a.opId) return { ok: false as const };
    const now = Date.now();
    await ctx.db.patch(a.rotationId, {
      currentOp: undefined,
      events: appendEvent(r.events, {
        at: now,
        level: a.ok ? 'info' : 'warn',
        code: a.ok
          ? `host_${r.currentOp.direction}_written`
          : `host_${r.currentOp.direction}_write_failed`,
        detail: a.detail,
      }),
      updatedAt: now,
    });
    return { ok: true as const };
  },
});

/**
 * Rollback, DB half (idempotent): restore the complete previous binding
 * (previous edge back to published at its pool index; the new edge back to an
 * unpublished standby). Host writes follow in the step action.
 */
export const applyRollbackBinding = internalMutation({
  args: { rotationId: v.id('edgeRotations') },
  handler: async (ctx, { rotationId }) => {
    const r = await ctx.db.get(rotationId);
    if (!r) return { ok: false as const };
    const origin = await ctx.db.get(r.relayId);
    if (!origin) return { ok: false as const };
    const now = Date.now();
    let published = origin.publishedEdgeIds;
    let changed = false;
    if (r.toEdgeId) {
      const to = await ctx.db.get(r.toEdgeId);
      if (to && to.publication === 'published') {
        await ctx.db.patch(to._id, {
          publication: 'unpublished',
          poolIndex: undefined,
          updatedAt: now,
        });
        published = withoutEdge(published, to._id);
        changed = true;
      }
    }
    let evicted: Id<'edges'> | null = null;
    if (r.previousBinding) {
      const prev = await ctx.db.get(r.previousBinding.edgeId);
      // Only an edge that still serves (draining since the publish, or active)
      // goes back: one being destroyed, failed or parked for an operator would
      // hand members an address whose resources are going or gone.
      if (
        prev &&
        (prev.status === 'draining' || prev.status === 'active') &&
        prev.publication !== 'published'
      ) {
        await ctx.db.patch(prev._id, {
          publication: 'published',
          status: 'active',
          poolIndex: r.previousBinding.poolIndex,
          drainUntil: undefined,
          statusChangedAt: now,
          updatedAt: now,
        });
        if (r.toEdgeId) await moveNameBack(ctx, { current: r.toEdgeId, previous: prev._id, now });
        const placed = await placeAt(
          ctx,
          origin,
          published,
          r.previousBinding.poolIndex,
          prev._id,
          rotationId,
          now,
        );
        published = placed.published;
        evicted = placed.evicted;
        changed = true;
      }
    }
    if (changed) {
      const standbys = origin.standbyEdgeIds.filter((e) => e !== r.toEdgeId && e !== evicted);
      if (r.toEdgeId) standbys.push(r.toEdgeId);
      if (evicted) standbys.push(evicted);
      await ctx.db.patch(r.relayId, {
        publishedEdgeIds: published,
        standbyEdgeIds: standbys,
        publicationEpoch: origin.publicationEpoch + 1,
        updatedAt: now,
      });
      await refreshTemplateEdges(ctx, origin);
      const latest = (await ctx.db.get(rotationId)) ?? r;
      await ctx.db.patch(rotationId, {
        events: appendEvent(
          evicted
            ? appendEvent(latest.events, {
                at: now,
                level: 'warn',
                code: 'occupant_evicted',
                detail: `pool index ${r.previousBinding?.poolIndex ?? '?'}`,
              })
            : latest.events,
          { at: now, level: 'warn', code: 'binding_restored' },
        ),
        updatedAt: now,
      });
      await scheduleMirrorRefresh(ctx);
    }
    return { ok: true as const, changed };
  },
});

export const finalize = internalMutation({
  args: { rotationId: v.id('edgeRotations'), stepVersion: v.number() },
  handler: async (ctx, { rotationId, stepVersion }) => {
    const r = await guard(ctx, rotationId, stepVersion);
    if (!r) return { ok: false as const };
    const cfg = await resolveEdgeConfig(ctx.db);
    const origin = await ctx.db.get(r.relayId);
    if (!origin) return { ok: false as const };
    const now = Date.now();
    const to = r.toEdgeId ? await ctx.db.get(r.toEdgeId) : null;
    let from: Edge | null = null;
    // A replace drains its target only when the publish actually SWAPPED it out
    // (`previousBinding`). One that ended with its new edge as a standby (not
    // tested yet, or outside the node's approved shape) left the target in
    // the pool: draining it now would darken that slot while it stays counted.
    const swapped = r.kind === 'replace' && !!r.previousBinding;
    if (swapped && r.targetEdgeId) {
      from = await ctx.db.get(r.targetEdgeId);
      if (from && from.status !== 'destroyed') {
        await ctx.db.patch(from._id, {
          publication: 'draining',
          status: 'draining',
          drainUntil: now + (r.burn ? edgeMs.burnedDrain(cfg) : originPolicy(origin, cfg).drainMs),
          ...(r.burn ? { burnedAt: now } : {}),
          statusChangedAt: from.status === 'draining' ? from.statusChangedAt : now,
          updatedAt: now,
        });
      }
    }
    const published = to?.publication === 'published';
    await ctx.db.patch(rotationId, {
      phase: 'done',
      stepVersion: stepVersion + 1,
      outcome: published ? 'published' : 'standby',
      finishedAt: now,
      nextStepAt: undefined,
      events: appendEvent(r.events, { at: now, level: 'info', code: 'done' }),
      updatedAt: now,
    });
    // A detector-triggered L7 replacement that SUCCEEDED on the same provider
    // counts against the origin's daily bound exactly like a blocked one: the
    // new hostname very probably resolves to the same shared anycast frontend,
    // so a censor that blocked the address is not answered by it. A
    // replacement that moved to another provider, or to another layer, is a
    // genuinely new frontend address and is not counted.
    const sameProviderL7 =
      r.trigger === 'detector' &&
      r.kind === 'replace' &&
      !!from &&
      !!to &&
      (from.layer ?? 'l4') === 'l7' &&
      (to.layer ?? 'l4') === 'l7' &&
      !!from.provider &&
      from.provider === to.provider;
    const today = todayKey(now);
    const usedToday = origin.l7ReplacementsDayKey === today ? (origin.l7ReplacementsToday ?? 0) : 0;
    await releaseOrigin(ctx, r, {
      // The one new address tried works there: the transport is not blocked.
      ...(r.tryOne && origin.autoReplaceHolds
        ? {
            autoReplaceHolds: withoutTransportBlocked(
              origin.autoReplaceHolds,
              r.listenerId ?? '',
              r.affectedCountries ?? [],
            ),
          }
        : {}),
      ...(sameProviderL7
        ? { l7ReplacementsDayKey: today, l7ReplacementsToday: usedToday + 1 }
        : {}),
      // An open-lane replace, and one of a cut-over country's own addresses, set
      // no cooldown: it would hold the replacements of everyone's addresses back.
      ...(r.kind === 'replace'
        ? {
            lastRotatedAt: now,
            ...(r.openLane || r.ownPool
              ? {}
              : { cooldownUntil: now + originPolicy(origin, cfg).cooldownMs }),
          }
        : {}),
      // A detector burn: the burned address's pick cools on this origin (D6),
      // so no automatic path allocates, provisions or publishes into it until then.
      ...(r.kind === 'replace' && r.burn && r.trigger === 'detector' && from?.locationId
        ? {
            cooling: withCooling(
              origin.cooling,
              from.locationId,
              now + originPolicy(origin, cfg).cooldownMs,
              now,
            ),
          }
        : {}),
      // Standby bookkeeping for a provision that did not publish. Only an edge
      // that could actually be published later belongs on the list: a destroyed
      // or failed one would sit there forever and be offered to every
      // `autoPublishStandby` pass, which then refuses it again.
      ...(to && !published
        ? {
            standbyEdgeIds:
              to.status === 'active'
                ? [...origin.standbyEdgeIds.filter((e) => e !== to._id), to._id]
                : origin.standbyEdgeIds.filter((e) => e !== to._id),
          }
        : {}),
    });
    if (swapped) {
      await auditRotation(ctx, r._id, {
        actorType: 'system',
        action: 'edge.rotated',
        targetType: 'relay',
        targetId: r.relayId,
        payload: {
          relaySlug: origin.slug,
          trigger: r.trigger,
          kind: r.kind,
          fromProvider: from?.provider ?? null,
          toProvider: to?.provider ?? null,
          fromEdgeId: from?._id ?? null,
          toEdgeId: to?._id ?? null,
          poolIndex: to?.poolIndex ?? null,
          hostsFlipped: r.hostPlan.length,
          durationMs: now - r.startedAt,
          rotationId: r._id,
        },
      });
      if (r.burn && from) {
        await auditRotation(ctx, r._id, {
          actorType: 'system',
          action: 'edge.burned',
          targetType: 'edge',
          targetId: from._id,
          payload: {
            relaySlug: origin.slug,
            trigger: r.trigger,
            edgeId: from._id,
            rotationId: r._id,
          },
        });
      }
    }
    if (published && cfg.refreshMirrorsAfterFlip) await scheduleMirrorRefresh(ctx);
    return { ok: true as const };
  },
});

export const resolveQuarantine = internalMutation({
  args: {
    relayId: v.id('relays'),
    keep: v.union(v.literal('current'), v.literal('previous')),
    /** The operator's justification (short; audited). */
    reason: v.optional(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { relayId, keep, reason, actorAdminId }) => {
    const origin = await ctx.db.get(relayId);
    if (!origin) throw new ConvexError({ code: 'not_found', message: 'Origin not found' });
    if (!origin.quarantine) return { ok: true as const };
    const rotation = await ctx.db.get(origin.quarantine.rotationId);
    const now = Date.now();
    const standbys = [...origin.standbyEdgeIds];
    const standbyAdd = (id: Id<'edges'> | null) => {
      if (id && !standbys.includes(id)) standbys.push(id);
    };
    const standbyDrop = (id: Id<'edges'>) => {
      const i = standbys.indexOf(id);
      if (i >= 0) standbys.splice(i, 1);
    };
    if (keep === 'previous' && rotation) {
      // DB half of the rollback; the operator has fixed the backend Hosts by hand.
      let published = origin.publishedEdgeIds;
      if (rotation.toEdgeId) {
        const to = await ctx.db.get(rotation.toEdgeId);
        if (to && to.status !== 'destroyed') {
          await ctx.db.patch(to._id, {
            publication: 'unpublished',
            status: 'active',
            poolIndex: undefined,
            statusChangedAt: now,
            updatedAt: now,
          });
          published = withoutEdge(published, to._id);
          standbyAdd(to._id);
        }
      }
      if (rotation.previousBinding) {
        const prev = await ctx.db.get(rotation.previousBinding.edgeId);
        if (prev && prev.status !== 'destroyed') {
          await ctx.db.patch(prev._id, {
            publication: 'published',
            status: 'active',
            poolIndex: rotation.previousBinding.poolIndex,
            drainUntil: undefined,
            statusChangedAt: now,
            updatedAt: now,
          });
          if (rotation.toEdgeId)
            await moveNameBack(ctx, { current: rotation.toEdgeId, previous: prev._id, now });
          const placed = await placeAt(
            ctx,
            origin,
            published,
            rotation.previousBinding.poolIndex,
            prev._id,
            rotation._id,
            now,
          );
          published = placed.published;
          standbyAdd(placed.evicted);
          standbyDrop(prev._id);
        }
      }
      await ctx.db.patch(relayId, {
        publishedEdgeIds: published,
        standbyEdgeIds: standbys,
        updatedAt: now,
      });
    } else if (rotation?.toEdgeId) {
      // Keep the CURRENT edge: the rolling_back pass already restored the
      // previous binding in the DB (previous published, new unpublished), so
      // this is the inverse — the operator aligned the backend Host with the new
      // edge by hand, and FCP's pool must say the same: new edge published at
      // the saved pool index, previous edge draining.
      const to = await ctx.db.get(rotation.toEdgeId);
      if (to && to.status !== 'destroyed') {
        const cfg = await resolveEdgeConfig(ctx.db);
        let published = origin.publishedEdgeIds;
        const poolIndex = rotation.previousBinding?.poolIndex ?? to.poolIndex ?? 0;
        // The new edge must still be publishable (slot deployed, profile enabled
        // with a name to present, provider/account match, health): the check runs
        // on the edge as it will be — active and unpublished — since the
        // quarantine itself parked its status.
        if (!(to.publication === 'published' && to.poolIndex === poolIndex)) {
          const check = await checkPublishable(
            ctx,
            { ...to, status: 'active', publication: 'unpublished' },
            cfg.requireProviderHealth,
          );
          if (!check.ok) {
            throw new ConvexError({
              code: `edge.${check.code}`,
              message: `The current edge cannot be kept: ${check.code}`,
            });
          }
        }
        if (rotation.previousBinding && rotation.previousBinding.edgeId !== to._id) {
          const prev = await ctx.db.get(rotation.previousBinding.edgeId);
          if (prev && prev.status !== 'destroyed') {
            await ctx.db.patch(prev._id, {
              publication: 'draining',
              status: 'draining',
              poolIndex: undefined,
              drainUntil:
                now + (rotation.burn ? edgeMs.burnedDrain(cfg) : originPolicy(origin, cfg).drainMs),
              ...(rotation.burn ? { burnedAt: now } : {}),
              statusChangedAt: now,
              updatedAt: now,
            });
            published = withoutEdge(published, prev._id);
            standbyDrop(prev._id);
          }
        }
        await ctx.db.patch(to._id, {
          publication: 'published',
          status: 'active',
          poolIndex,
          publishedAt: to.publishedAt ?? now,
          drainUntil: undefined,
          statusChangedAt: now,
          updatedAt: now,
        });
        const placed = await placeAt(ctx, origin, published, poolIndex, to._id, rotation._id, now);
        published = placed.published;
        standbyAdd(placed.evicted);
        standbyDrop(to._id);
        await ctx.db.patch(relayId, {
          publishedEdgeIds: published,
          standbyEdgeIds: standbys,
          lastRotatedAt: now,
          updatedAt: now,
        });
      }
    }
    await ctx.db.patch(relayId, {
      quarantine: undefined,
      publicationEpoch: origin.publicationEpoch + 1,
      updatedAt: now,
    });
    await refreshTemplateEdges(ctx, origin);
    if (rotation) {
      const latest = (await ctx.db.get(rotation._id)) ?? rotation;
      await ctx.db.patch(rotation._id, {
        outcome: `quarantine_resolved:${keep}`,
        events: appendEvent(latest.events, {
          at: now,
          level: 'info',
          code: 'quarantine_resolved',
          detail: keep,
        }),
        updatedAt: now,
      });
    }
    const entry: AuditEntry = {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'edge.quarantine_resolved',
      targetType: 'relay',
      targetId: relayId,
      payload: {
        relaySlug: origin.slug,
        keep,
        rotationId: rotation?._id ?? null,
        reason: reason?.slice(0, 200),
      },
    };
    if (rotation) await auditRotation(ctx, rotation._id, entry);
    else await writeAuditLog(ctx, entry);
    await scheduleMirrorRefresh(ctx);
    return { ok: true as const };
  },
});

// --- L7 gate state -------------------------------------------------------------------------

/**
 * Whether the L7 front is proven for what THIS rotation would publish, and
 * which countries (if any) must additionally be shown to reach it. The binding
 * is re-derived from the live slot/profile/intent, so a configuration written
 * while the session ran is not silently accepted as proof.
 */
export const l7GateState = internalQuery({
  args: { rotationId: v.id('edgeRotations'), edgeId: v.id('edges') },
  handler: async (ctx, { rotationId, edgeId }) => {
    const r = await ctx.db.get(rotationId);
    const edge = await ctx.db.get(edgeId);
    if (!r || !edge) return null;
    const listener = await ctx.db.get(edge.listenerId);
    const intent = parseIntent(edge.provisionIntent);
    const q = edge.frontQualification;
    const qualified =
      !!listener &&
      !!intent &&
      qualificationVerdict(
        q,
        qualificationBinding({ listener, intent, params: listener.transportParams ?? {} }),
        Date.now(),
      ) === 'ok';
    // Evidence is required only for a replacement the DETECTOR asked for: a
    // manual or reconcile run has no "affected countries" to answer to.
    const needsGeoEvidence = r.trigger === 'detector' && r.forceGeoEvidence !== true;
    // The countries the START answered (snapshotted from the evaluation that
    // started it): later detector passes rewrite the origin's suspicion, and a
    // replacement that outlives one pass must still be proven where the block
    // was seen. A row written before the snapshot existed reads the suspicion.
    const countries = new Set<string>(r.affectedCountries ?? []);
    if (r.affectedCountries === undefined) {
      const relay = await ctx.db.get(r.relayId);
      const target = r.targetEdgeId;
      for (const e of relay?.suspicion?.edgeEvidence ?? []) {
        if (target && e.edgeId !== target) continue;
        for (const c of e.countries) countries.add(c);
      }
    }
    return {
      qualified,
      qualificationCode: q?.code ?? (q?.ok === false ? 'failed' : null),
      needsGeoEvidence,
      affectedCountries: [...countries],
    };
  },
});

/**
 * The stored per-country verdicts for an edge, WITH their freshness. `absent` =
 * no row yet (nothing measured); `stale` = a row older than the detector's
 * freshness window (two probe intervals), which says nothing about the edge now
 * and is therefore never accepted as evidence in either direction. The caller
 * asks for a fresh round instead.
 */
export const edgeReachability = internalQuery({
  args: { edgeId: v.id('edges'), countries: v.array(v.string()) },
  handler: async (
    ctx,
    { edgeId, countries },
  ): Promise<Array<{ country: string; verdict: string; lastAt: number | null }>> => {
    const edge = await ctx.db.get(edgeId);
    const cfg = await resolveEdgeConfig(ctx.db);
    const rows = edge?.reachability?.byCountry ?? [];
    const now = Date.now();
    const staleAfter = probeStaleAfterMs(cfg.probe);
    return countries.map((country) => {
      const row = rows.find((c) => c.country === country);
      if (!row) return { country, verdict: 'absent', lastAt: null };
      const fresh = now - row.lastAt <= staleAfter;
      return { country, verdict: fresh ? row.verdict : 'stale', lastAt: row.lastAt };
    });
  },
});

/**
 * Count one same-provider L7 replacement against the origin's daily bound.
 * Minting another CDN hostname does not guarantee a different frontend IP, so
 * a block that survives the replacement must not turn into an allocation loop.
 */
export const countL7Replacement = internalMutation({
  args: { rotationId: v.id('edgeRotations') },
  handler: async (ctx, { rotationId }) => {
    const r = await ctx.db.get(rotationId);
    if (!r) return null;
    const origin = await ctx.db.get(r.relayId);
    if (!origin) return null;
    const today = todayKey();
    const used = origin.l7ReplacementsDayKey === today ? (origin.l7ReplacementsToday ?? 0) : 0;
    await ctx.db.patch(origin._id, {
      l7ReplacementsDayKey: today,
      l7ReplacementsToday: used + 1,
      updatedAt: Date.now(),
    });
    return null;
  },
});

// --- step context ------------------------------------------------------------------------------

export const stepContext = internalQuery({
  args: { rotationId: v.id('edgeRotations') },
  handler: async (ctx, { rotationId }) => {
    const rotation = await ctx.db.get(rotationId);
    if (!rotation) return null;
    const origin = await ctx.db.get(rotation.relayId);
    if (!origin) return null;
    const cfg = await resolveEdgeConfig(ctx.db);
    const toEdge = rotation.toEdgeId ? await ctx.db.get(rotation.toEdgeId) : null;
    const targetEdge = rotation.targetEdgeId ? await ctx.db.get(rotation.targetEdgeId) : null;
    const listenerId = toEdge?.listenerId ?? targetEdge?.listenerId ?? null;
    const listener = listenerId ? await ctx.db.get(listenerId) : null;
    const prevEdge = rotation.previousBinding
      ? await ctx.db.get(rotation.previousBinding.edgeId)
      : null;
    let selection: SelectionContext | null = null;
    if (rotation.phase === 'select')
      selection = await selectionContext(ctx, rotation, origin, targetEdge, cfg);
    return { rotation, origin, cfg, toEdge, targetEdge, listener, prevEdge, selection };
  },
});

/** What selection needs to know about the run (a rotation row satisfies it; the preflight builds one). */
export interface SelectionRequest {
  kind: 'provision' | 'publish' | 'replace';
  trigger: 'manual' | 'detector' | 'api' | 'reconcile';
  listenerId?: Id<'relayListeners'>;
  reason?: string;
  publishOnDone?: boolean;
  requestedAccountId?: Id<'edgeProviderAccounts'>;
  requestedTemplateId?: Id<'edgeTemplates'>;
  allowUnqualified?: boolean;
  /** An explicit location (the operator's pick); its account is implied. */
  requestedLocationId?: Id<'edgeLocations'>;
  /** Upkeep filling one pick's count: the set's selection, at this location only. */
  onlyLocationId?: Id<'edgeLocations'>;
  /** A provision for some countries' own addresses: only at picks holding exactly them. */
  audience?: string[];
  /** A replace's explicit spare: that one or nothing. */
  requestedSpareEdgeId?: Id<'edges'>;
  /** Started by a guided setup run (the operator chose its account). */
  setupRun?: { runId: Id<'edgeSetupRuns'>; generation: number };
  /** Options for this one edge instead of its pick's (JSON, `parseOptionValues`). */
  requestedOptions?: string;
  /**
   * The countries a detector start answers to: a front's base domain refused
   * in every one of them takes no new name (`blockedDomainsFor`).
   */
  affectedCountries?: string[];
  /** The one new address tried: never a spare already known blocked where it must work. */
  tryOne?: true;
}

/**
 * The fronts' base domains refused in EVERY country a detector replacement
 * answers to (lib/edges/probes/baseDomain.ts `domainBlockedInAll`): a new
 * name under one would fail there the same way, so the selection takes no
 * spare and no zone under it. Empty for any other start, with probes off, or
 * with no country to answer to.
 */
export async function blockedDomainsFor(
  db: QueryCtx['db'],
  rotation: Pick<SelectionRequest, 'kind' | 'trigger' | 'affectedCountries'>,
  cfg: EdgeConfig,
  now: number,
): Promise<Set<string>> {
  const affected = rotation.affectedCountries ?? [];
  const out = new Set<string>();
  if (
    rotation.kind !== 'replace' ||
    rotation.trigger !== 'detector' ||
    affected.length === 0 ||
    !cfg.probe.enabled
  )
    return out;
  const staleAfterMs = probeStaleAfterMs(cfg.probe);
  for (const row of (await readProbeDomains(db)).values())
    if (domainBlockedInAll(row.reachability?.byCountry, affected, now, staleAfterMs))
      out.add(row.domain);
  return out;
}

/**
 * What a node's pick at `locationId` asks its edges to be built with
 * (lib/edges/providers/options.ts): a run's own pick while it runs, else the
 * node's provider set. `null` = a pick from before options (or no pick): the
 * template and the account's defaults. An operator's options for one edge win.
 */
export async function choicesFor(
  ctx: { db: QueryCtx['db'] },
  rotation: Pick<SelectionRequest, 'setupRun' | 'requestedOptions'>,
  origin: Pick<Origin, 'providerSet'>,
  locationId: Id<'edgeLocations'> | string,
): Promise<Values | null> {
  if (rotation.requestedOptions !== undefined) return parseOptionValues(rotation.requestedOptions);
  if (rotation.setupRun) {
    const run = await ctx.db.get(rotation.setupRun.runId);
    const p = run?.picks?.find((x) => (x.locationId as string) === (locationId as string));
    if (p) return p.options !== undefined ? parseOptionValues(p.options) : null;
  }
  const p = origin.providerSet?.find((x) => (x.locationId as string) === (locationId as string));
  return p?.options !== undefined ? parseOptionValues(p.options) : null;
}

/**
 * Whether an edge was built with what its node's pick asks for NOW
 * (lib/edges/choices.ts). Automatic work never takes a spare built for other
 * choices; a template edit is not a choice and keeps today's rule.
 */
export async function edgeFitsPick(
  ctx: { db: QueryCtx['db'] },
  rotation: Pick<SelectionRequest, 'setupRun' | 'requestedOptions'>,
  origin: Pick<Origin, 'providerSet'>,
  edge: Edge,
): Promise<boolean> {
  if (!edge.locationId) return true;
  const wanted = await choicesFor(ctx, rotation, origin, edge.locationId);
  if (wanted === null && edge.choices === undefined) return true;
  const account = edge.accountId ? await ctx.db.get(edge.accountId) : null;
  return builtForChoices(
    {
      provider: edge.provider,
      choices: edge.choices,
      intent: parseIntent(edge.provisionIntent) as unknown as Values | null,
    },
    wanted,
    account ? accountOptionDefaultsOf(account) : {},
    (json) => parseOptionValues(json),
  );
}

export interface SelectionContext {
  listener: Doc<'relayListeners'> | null;
  standbyId: Id<'edges'> | null;
  /**
   * With `account_spend_cap_reached` from the automatic pick: the first
   * location one more address would pass its account's monthly cap in.
   */
  capAt?: { accountId: Id<'edgeProviderAccounts'>; locationId: Id<'edgeLocations'> };
  account: {
    id: Id<'edgeProviderAccounts'>;
    /** Where the new edge is created (frozen on it at plan time). */
    locationId: Id<'edgeLocations'>;
    provider: string;
    defaultTemplateId: Id<'edgeTemplates'> | null;
    /** L7: the DNS zone the hostname is minted under (this account's, or its DNS account's). */
    zoneName: string | null;
    /** L7: the zone's OBSERVED encryption mode (null = the account was never tested). */
    zoneSslMode: string | null;
    /** The plan of the zone its DNS records go to, as its test read it (null = unknown). */
    zonePlan?: string | null;
    /**
     * A provider whose fronts are named from the account's pool: the name the
     * new front takes (null = none left under the zone).
     */
    poolHostname?: string | null;
  } | null;
  accountFailure: string | null;
  /** The run proves its L4 candidate with FCP's own client check (`clientCheckGate`). */
  clientCheck?: boolean;
  template: {
    id: Id<'edgeTemplates'> | null;
    /** What the edge builds with: the template, with the pick's tuning choices laid over it. */
    params: Record<string, unknown>;
    hash: string;
    /** The location's own effective template hash. */
    baseHash: string;
    /** The pick's choices as stored (null = a pick from before options). */
    choices: Values | null;
    /** Provider rules the choices break once laid over the template. */
    invalid: string[] | null;
  } | null;
}

/**
 * Whether a run publishes its own result under the NODE's approval: a replace
 * or a provision that publishes when done, outside a guided setup run (whose
 * own publish is admitted by its activation, `startStageRotation`).
 */
export function publishesUnderApproval(r: {
  kind: SelectionRequest['kind'];
  publishOnDone?: boolean;
  setupRun?: SelectionRequest['setupRun'];
}): boolean {
  return !r.setupRun && (r.kind === 'replace' || (r.kind === 'provision' && !!r.publishOnDone));
}

/**
 * Whether an edge of this shape (listener, account, template) could be
 * published on the origin's node now (`publicationAdmission`): always for an
 * origin that is not an enrolled node.
 */
async function shapeAdmitted(
  ctx: { db: QueryCtx['db'] },
  origin: Origin,
  pub: PublicationShape,
  opts: { replace: boolean },
): Promise<boolean> {
  if (origin.origin.kind !== 'panel-node' || !origin.backendServerId) return true;
  const a = await publicationAdmission(ctx, origin.backendServerId, origin.origin.nodeName, pub);
  // A replace swaps a served edge out: its replacement must be servable at
  // once, so a CANDIDATE of a running activation (hidden until the commit)
  // would darken the slot. Only a committed fit (or no enrolled node) will do.
  return opts.replace ? a.kind === 'committed' || a.kind === 'unmanaged' : a.kind !== 'refused';
}

export async function selectionContext(
  ctx: { db: QueryCtx['db'] },
  rotation: SelectionRequest,
  origin: Origin,
  targetEdge: Edge | null,
  cfg: EdgeConfig,
): Promise<SelectionContext> {
  // A result this run publishes by itself must fit what the node was approved
  // for (docs/servers.md "Node lifecycle"): a standby or an account outside
  // that shape is never picked, rather than paid for and then refused.
  const underApproval = publishesUnderApproval(rotation);
  const edges = await liveEdgesOfRelay(ctx.db, origin._id);
  const publishedProviders = edges
    .filter((e) => e.publication === 'published' && e.provider)
    .map((e) => e.provider as string);
  // With the enrolled node's auth revision: a standby's tick binds to it.
  const slotRows = await verificationListenersOf(
    ctx.db,
    origin,
    await listenersOf(ctx, origin._id),
  );
  let slot: Doc<'relayListeners'> | null = null;
  // A requested slot (the row field; `reason` carried it before the field
  // existed) is binding: a retired or vanished one FAILS the run instead of
  // silently falling back to another slot.
  const requestedSlotId: string | null =
    (rotation.listenerId as string | undefined) ??
    (rotation.reason?.startsWith('slot:') ? rotation.reason.slice(5) : null);
  if (rotation.kind === 'replace' && targetEdge)
    slot = slotRows.find((s) => s._id === targetEdge.listenerId) ?? null;
  else if (requestedSlotId) {
    slot = slotRows.find((s) => (s._id as string) === requestedSlotId && !s.retired) ?? null;
    if (!slot)
      return {
        listener: null,
        standbyId: null,
        account: null,
        accountFailure: 'listener_not_found',
        template: null,
      };
  }
  if (!slot) {
    const pick = pickSlot(
      slotRows.map((s) => ({
        slotId: s._id,
        slotKey: s.listenerKey,
        proto: protoOf(s),
        provider: s.providerScope?.provider ?? '',
        deployed: s.deployed,
        retired: s.retired,
        profileEnabled: s.enabled,
        activeSnis: activeNames(s).length,
      })),
      publishedProviders,
      cfg.render.preferDistinctProviders,
      origin.providerPreference ?? null,
    );
    slot = pick ? (slotRows.find((s) => s._id === pick.slotId) ?? null) : null;
  }
  if (!slot)
    return {
      listener: null,
      standbyId: null,
      account: null,
      accountFailure: 'no_compatible_listener',
      template: null,
    };
  const listener = slot;
  // A WebSocket node's transport takes no load balancer: none is offered,
  // named or reused as a spare (lib/edges/websocketNode.ts).
  const websocketNode = await websocketNodeOf(ctx.db, origin.origin);
  const barred = l4BarredFor(listener, websocketNode);
  // A load balancer forwards to the origin address, an IP: a private one (the
  // management address of a node FCP does not manage) is out of its reach and
  // a name is none, so none is created, named or reused for it, whoever asks.
  // Nor is one the address tried (`tryOne`) while it could not be tested first.
  const l4Problem =
    l4OriginProblem(origin.originAddress) ??
    (rotation.tryOne && !countryTestsOn(cfg) ? 'untested' : null);
  const fitsApproval = async (
    accountId: string | null,
    locationId: string | null,
    templateHash: string | null,
    certificate: string | undefined,
  ) =>
    !underApproval ||
    (await shapeAdmitted(
      ctx,
      origin,
      {
        listenerKey: listener.listenerKey,
        accountId,
        locationId,
        templateHash,
        ...(certificate !== undefined ? { certificate } : {}),
      },
      { replace: rotation.kind === 'replace' },
    ));
  // The certificate a new edge at a location will freeze (the pick's, else the account's defaults).
  const certificateAt = async (
    account: Doc<'edgeProviderAccounts'>,
    locationId: Id<'edgeLocations'>,
  ) =>
    certificateDigest(
      account.provider,
      certificateValuesFor(
        account.provider,
        accountOptionDefaultsOf(account),
        await choicesFor(ctx, rotation, origin, locationId),
      ),
    );
  // Automatic work (the detector, upkeep) stays inside the node's provider set
  // and out of a pick that cools (D6); an operator's own request is not held.
  const automatic = rotation.trigger === 'detector' || rotation.trigger === 'reconcile';
  const now = Date.now();
  const cooling = coolingOf(origin, now);
  // Nor (automatic work only) into a location whose provider just refused to
  // create one of this node's addresses: the same request would be refused the
  // same way, so the next location is taken (lib/edges/refusedLocations.ts).
  const refused = automatic ? refusedLocationsOf(origin, now) : new Set<string>();
  // Nor (a detector replacement) under a base domain every country it answers
  // to refuses: a new name there would fail the same way (blockedDomainsFor).
  const blockedDomains = await blockedDomainsFor(ctx.db, rotation, cfg, now);
  const underBlockedDomain = (e: Edge) =>
    blockedDomains.size > 0 && blockedDomains.has(frontBaseDomainOf(e) ?? '');
  const zoneBlocked = (provider: string, loc: Doc<'edgeLocations'>) =>
    blockedDomains.size > 0 &&
    edgeLayerOf(provider) === 'l7' &&
    blockedDomains.has(zoneBaseDomainOf((loc.placement as { zoneName?: string }).zoneName) ?? '');
  // FCP's own client check on and answering: a replace of an L4 address, and a
  // provision outside a guided setup run (upkeep, a count fill, an operator's
  // own), make L4 addresses only in a location an operator assigned to the
  // node (lib/edges/assignedLocation.ts), take an untested L4 spare there or
  // buy a NEW load balancer there, and prove it with the check in `verifying`
  // before anything is published (docs/edges.md § "Replacing a blocked address
  // without a spare"). No person tests it first. A setup run checks its own
  // addresses at its "Try it" stage.
  const clientCheckReady = (await clientCheckReadiness(ctx.db, cfg, now)) === 'ready';
  const clientCheckMode =
    clientCheckReady &&
    ((rotation.kind === 'replace' &&
      !!targetEdge &&
      (targetEdge.layer ?? edgeLayerOf(targetEdge.provider)) !== 'l7') ||
      (rotation.kind === 'provision' && !rotation.setupRun));
  const assignedPicks = await assignedPicksOf(ctx.db, origin);
  const assignedCache = new Map<string, boolean>();
  const assignedAt = async (locationId: Id<'edgeLocations'> | string | null | undefined) => {
    if (!locationId) return false;
    const key = locationId as string;
    if (!assignedCache.has(key))
      assignedCache.set(
        key,
        locationAssigned(await ctx.db.get(locationId as Id<'edgeLocations'>), assignedPicks),
      );
    return assignedCache.get(key)!;
  };
  const isL4 = (e: Edge) => (e.layer ?? edgeLayerOf(e.provider)) !== 'l7';
  // A confirmation FCP wrote counts only on the terms it was written on (the
  // switch on, the location still assigned); the publication gate says the same.
  const eligibleSpare = async (e: Edge, l: VerifiableListener | undefined) =>
    standbyEligible(e, l) &&
    (e.verification?.method !== 'client_check' ||
      (cfg.clientCheck.enabled && (await assignedAt(e.locationId))));
  // An untested spare the run checks itself; never one whose latest check
  // found the address itself at fault (a later passing check lifts that).
  const checkableSpare = async (e: Edge, l: VerifiableListener | undefined) =>
    clientCheckMode && isL4(e) && !clientCheckFailedNow(e, l) && (await assignedAt(e.locationId));
  const inSet = origin.providerSet
    ? new Set(origin.providerSet.map((p) => p.locationId as string))
    : null;
  const skipLocations = new Set<string>();
  /** Only locations that may take this target (a contained replacement, a count fill). */
  const fitsAudience = new Set<string>();
  const standbyCandidates = [];
  // A transport scoped to a network takes a spare only from it (docs/edges.md "Networks").
  const rangesOf = new Map<string, NetworkPrefixes | null>();
  const onItsNetwork = async (e: Doc<'edges'>, l: Doc<'relayListeners'> | undefined) => {
    if (!l?.networkId) return true;
    const key = l.networkId as string;
    if (!rangesOf.has(key)) rangesOf.set(key, await networkPrefixes(ctx.db, l.networkId));
    return edgeNetworkVerdict(e.addresses, rangesOf.get(key)) === 'on';
  };
  // An only location takes only a contained replacement it covers, or its own
  // count's fill (lib/edges/audience.ts `locationTakes`); a spare there is no
  // one else's, unless the operator named it. A node's pick that holds
  // countries of its own takes their fill, and one serving its countries only
  // takes nothing everyone may be handed (`pickTakes`).
  const pickAt = (locationId: string) =>
    origin.providerSet?.find((p) => (p.locationId as string) === locationId) ?? null;
  const takesAt = new Map<string, boolean>();
  const locationTakesHere = async (locationId: string): Promise<boolean> => {
    if (!takesAt.has(locationId)) {
      const l = await ctx.db.get(locationId as Id<'edgeLocations'>);
      takesAt.set(
        locationId,
        locationTakes(l?.forCountries ?? null, {
          audience: targetEdge?.audience ?? null,
          countFillHere: rotation.onlyLocationId === locationId,
        }) &&
          pickTakes(pickAt(locationId), {
            fillFor: rotation.audience ?? null,
            audience: targetEdge?.audience ?? null,
          }),
      );
    }
    return takesAt.get(locationId)!;
  };
  // What an address made at a pick for this run is for (as `audienceIntentOf`).
  const intentAt = (locationId: string): string[] | null =>
    rotation.audience?.length
      ? pickIntentFor(pickAt(locationId), rotation.audience, 'exact')
      : rotation.kind === 'replace'
        ? pickIntentFor(pickAt(locationId), targetEdge?.audience, 'covers')
        : null;
  // A spare made for some countries is theirs: it fills their count, or
  // replaces an address of theirs; never anything everyone is handed.
  const spareFitsAudience = (e: Edge): boolean => {
    const made = e.audienceIntent;
    if (rotation.audience?.length) return !!made?.length && sameCodes(made, rotation.audience);
    if (!made?.length) return true;
    return !!targetEdge?.audience?.length && covers(made, targetEdge.audience);
  };
  for (const e of edges) {
    const slotOfEdge = slotRows.find((s) => s._id === e.listenerId);
    const loc = (e.locationId as string | undefined) ?? null;
    if (automatic && loc && (cooling.has(loc) || (inSet && !inSet.has(loc))))
      skipLocations.add(loc);
    if (loc && !rotation.requestedSpareEdgeId && !(await locationTakesHere(loc)))
      skipLocations.add(loc);
    standbyCandidates.push({
      id: e._id,
      slotId: e.listenerId,
      provider: e.provider ?? null,
      accountId: e.accountId ?? null,
      locationId: loc,
      locationKey: e.provider && e.placeKey ? locationKeyOf(e.provider, e.placeKey) : null,
      status: e.status,
      publication: e.publication,
      health: e.health,
      // An untested L4 spare is not a candidate (lib/edges/verification.ts),
      // nor one outside the node's approved shape, nor the spare of a DNS
      // account set to DNS only.
      hasAddress:
        hasPublishableAddress(e) &&
        !underBlockedDomain(e) &&
        !triedInVain(rotation, e, now) &&
        spareFitsAudience(e) &&
        ((await eligibleSpare(e, slotOfEdge)) || (await checkableSpare(e, slotOfEdge))) &&
        (await onItsNetwork(e, slotOfEdge)) &&
        // A load balancer the node already had is left as it is, never reused.
        !((barred || l4Problem) && (e.layer ?? edgeLayerOf(e.provider)) === 'l4') &&
        (edgeRoleOf(e.provider) !== 'dns' ||
          frontsAllowed(e.accountId ? await ctx.db.get(e.accountId) : null)) &&
        // Built with what its pick asks for now (the operator's named spare excepted).
        (e._id === rotation.requestedSpareEdgeId ||
          (await edgeFitsPick(ctx, rotation, origin, e))) &&
        (e.listenerId !== slot._id ||
          e.status !== 'active' ||
          e.publication !== 'unpublished' ||
          (await fitsApproval(
            e.accountId ? String(e.accountId) : null,
            e.locationId ? String(e.locationId) : null,
            e.templateHash ?? null,
            certificateDigest(
              e.provider,
              parseIntent(e.provisionIntent) as unknown as Values | null,
            ),
          ))),
    });
  }
  const standby = pickStandby(
    standbyCandidates,
    slot._id,
    publishedProviders,
    targetEdge?._id ?? null,
    cfg.requireProviderHealth,
    (listener.providerScope?.accountId as Id<'edgeProviderAccounts'> | undefined) ?? null,
    {
      // A replace moves away from the target's failure domain.
      avoid:
        rotation.kind === 'replace' && targetEdge
          ? {
              provider: targetEdge.provider ?? null,
              locationKey:
                targetEdge.provider && targetEdge.placeKey
                  ? locationKeyOf(targetEdge.provider, targetEdge.placeKey)
                  : null,
            }
          : null,
      skipLocations,
      spareEdgeId: (rotation.requestedSpareEdgeId as string | undefined) ?? null,
    },
  );
  // The operator named a spare: that one or nothing.
  if (rotation.requestedSpareEdgeId && !standby)
    return {
      listener,
      standbyId: null,
      account: null,
      accountFailure: 'spare_not_usable',
      template: null,
    };
  if (
    standby &&
    !rotation.requestedLocationId &&
    (rotation.kind === 'replace' || rotation.publishOnDone)
  ) {
    const spare = edges.find((e) => e._id === standby.id);
    return {
      listener,
      standbyId: standby.id as Id<'edges'>,
      account: null,
      accountFailure: null,
      template: null,
      // An untested spare in an assigned location: the run checks it itself.
      clientCheck:
        !!spare &&
        clientCheckMode &&
        !(await eligibleSpare(
          spare,
          slotRows.find((s) => s._id === spare.listenerId),
        )),
    };
  }
  // Which LAYERS the complete client-to-origin chain allows in front of this
  // slot, and which providers can carry its protocol at all. An account that
  // cannot front the slot is not a candidate: picking it would provision an edge
  // that `checkPublishable` would then refuse (`layer_mismatch` /
  // `protocol_not_carried`) after the provider had already been paid.
  const layers = listenerLayers(listener, {
    websocketNode,
    originAddress: origin.originAddress,
  }).layers.filter((l) => l !== 'l4' || !l4Problem);
  // Every trigger except an operator's own request is "automatic" for the L7
  // gate: an unproven front must not reach members because a cron or the
  // detector chose it. A guided setup run's account IS the operator's own
  // choice, and its front is proven (stage verify) before anything publishes.
  // A pick of the node's provider set is the operator's own choice too (D4):
  // automatic work on such a node may use its L7 picks.
  const allowL7 =
    rotation.trigger === 'manual' ||
    !!rotation.setupRun ||
    !!origin.providerSet ||
    l7SelectionAllowed(cfg);
  const eligibleAccounts = accountsForSlot(
    (await ctx.db.query('edgeProviderAccounts').collect()).filter((a) => a.enabled),
    {
      layers,
      proto: protoOf(listener),
      originPort: listener.originPort,
      allowL7,
      originTransport: listener.originTransport,
      originAddress: origin.originAddress,
    },
  );
  const accounts = eligibleAccounts;
  const failure = (code: string): SelectionContext => ({
    listener,
    standbyId: null,
    account: null,
    accountFailure: code,
    template: null,
  });
  if (rotation.requestedAccountId || rotation.requestedLocationId) {
    // The explicit bootstrap path: the operator named the account (or one of
    // its locations; the account's default location otherwise). It must be
    // enabled, tested and able to front this listener; trust is waived only
    // when the request says so (the result is then never published).
    const named = rotation.requestedLocationId
      ? await ctx.db.get(rotation.requestedLocationId)
      : null;
    if (rotation.requestedLocationId && !named) return failure('location_not_found');
    if (named && rotation.requestedAccountId && named.accountId !== rotation.requestedAccountId)
      return failure('location_not_found');
    const a = await ctx.db.get((rotation.requestedAccountId ?? named!.accountId)!);
    if (!a) return failure('account_not_found');
    if (barred && edgeLayerOf(a.provider) === 'l4') return failure('l4_not_for_websocket');
    if (l4Problem && edgeLayerOf(a.provider) === 'l4') return failure(l4Problem);
    if (!a.enabled) return failure('account_disabled');
    // A certificate that cannot be had (CAA forbids the CA, the shared
    // wildcard failed) is named as such, before the generic untested.
    const zone = named ?? (await defaultLocationOf(ctx.db, a));
    const certificate = certificateRefusalFor(
      a,
      zone,
      zone ? await choicesFor(ctx, rotation, origin, zone._id) : null,
    );
    if (certificate) return failure(certificate);
    if (!accountTested(a)) return failure('account_untested');
    // A DNS account named on purpose still fronts nothing while it is DNS only.
    if (!frontsAllowed(a)) return failure('dns_account_not_fronting');
    if (!eligibleAccounts.some((e) => e._id === a._id)) return failure('account_incompatible');
    const where = named ?? (await defaultLocationOf(ctx.db, a));
    if (!where) return failure('no_location');
    if (!where.enabled) return failure('location_disabled');
    // A transport scoped to a network is fronted from it only (docs/edges.md "Networks").
    if (listener.networkId && where.networkId !== listener.networkId) return failure('off_network');
    // A place a new edge cannot be planned in (a CDN place with no zone, a
    // refused check, its DNS account gone or off, its encryption mode never
    // read; a Scaleway location with no project to create in).
    const placeProblem =
      (await placeProblemOf(ctx.db, a, where)) ?? (await hostnamePoolProblemOf(ctx.db, a, where));
    if (placeProblem) return failure(placeProblem);
    // With FCP's own client check, an L4 address may be made in a location an
    // operator assigned to the node though no address there was tested yet: the
    // check proves it before it is published. An L4 replacement is made only
    // there; a provision elsewhere goes on as before, without the check.
    const namedL4 = clientCheckMode && edgeLayerOf(a.provider) === 'l4';
    const namedCheck = namedL4 && locationAssigned(where, assignedPicks);
    if (!where.qualified && !rotation.allowUnqualified && !namedCheck)
      return failure('no_qualified_account');
    if (namedL4 && !namedCheck && rotation.kind === 'replace')
      return failure('no_assigned_location');
    if (listener.providerScope?.accountId && a._id !== listener.providerScope.accountId)
      return failure('account_mismatch');
    const live = (await liveEdgesOfAccount(ctx.db, a._id)).filter((e) => e.managed).length;
    if (live >= a.maxLiveEdges) return failure('account_capacity_reached');
    const whereCap = locationEdgeCapOf(a.provider, where.maxLiveEdges);
    if (whereCap !== null && (await liveCountForLocation(ctx.db, where)) >= whereCap)
      return failure('location_capacity_reached');
    const today = a.allocationsDayKey === todayKey() ? a.allocationsToday : 0;
    if (a.dailyAllocationBudget !== 0 && today >= a.dailyAllocationBudget)
      return failure('account_budget_exhausted');
    const template = await resolveBuildFor(
      ctx,
      a.provider,
      rotation.requestedTemplateId ?? null,
      a.defaultTemplateId ?? null,
      a._id,
      where,
      await choicesFor(ctx, rotation, origin, where._id),
    );
    if (rotation.requestedTemplateId && template.id !== rotation.requestedTemplateId)
      return failure('template_not_found');
    // A size that takes only the provider's own servers (Scaleway's standard
    // ones): refused before anything billable is created.
    const size = sizeProblemOf(a.provider, template.params, where.inventorySnapshot);
    if (size) return failure(size);
    // The budget guard: an edge here must not take the account past its monthly cap.
    const spendCap = await capRefusal(
      ctx,
      a,
      (await edgeCostAt(ctx.db, a, where._id, sizeOf(a.provider, template.params))).cost,
    );
    if (spendCap) return failure(spendCap);
    if (
      !(await fitsApproval(
        a._id as string,
        where._id as string,
        template.hash,
        await certificateAt(a, where._id),
      ))
    )
      return failure('outside_approved_shape');
    return {
      listener,
      standbyId: null,
      ...(await describeAccount(ctx, a, where)),
      template,
      clientCheck: namedCheck,
    };
  }
  if (accounts.length === 0) {
    return failure(layers.length === 0 ? 'no_compatible_layer' : 'no_account_for_layer');
  }
  // One candidate per enabled LOCATION of each eligible account: the account
  // brings its budget, live cap and priority; the location its trust and cap.
  // A location the node's automatic work keeps out of after a refused create
  // is set aside (`refusedCandidates`): only to name why nothing was picked.
  // One outside what the node was approved for is set aside the same way
  // (`shapeCandidates`): never picked, only named when it is why nothing was.
  const candidates: AccountCandidate[] = [];
  const refusedCandidates: AccountCandidate[] = [];
  // A zone under a base domain the countries refuse (`zoneBlocked`): set aside
  // the same way, only to name why nothing was picked (`domain_blocked`).
  const domainCandidates: AccountCandidate[] = [];
  const shapeCandidates: AccountCandidate[] = [];
  const keyOfLocation = new Map<string, string>();
  let outsideShape = 0;
  let certificateRefused: string | null = null;
  // A place skipped only because its account's hostname pool has no name left.
  let poolEmpty = 0;
  let sizeRefused: string | null = null;
  let spendRefused: string | null = null;
  let spendRefusedAt: SelectionContext['capAt'];
  let offNetwork = 0;
  for (const a of accounts) {
    // An account-scoped profile provisions from that account only.
    if (listener.providerScope?.accountId && a._id !== listener.providerScope.accountId) continue;
    // Same rule as the insert-time capacity check: observe-only edges were not
    // provisioned by FCP and never consume its allocation. One read of the
    // account serves its total, each location's count and the spend.
    const managed = await managedLiveOfAccount(ctx.db, a._id);
    const live = managed.live;
    // The account's monthly estimate, when it has a cap (the budget guard).
    const spend =
      typeof a.cost?.monthlyCap === 'number' ? await spendOf(ctx, a, managed.edges) : null;
    for (const loc of await locationsOfAccount(ctx.db, a._id)) {
      // An only location takes no address everyone may be handed.
      if (!(await locationTakesHere(loc._id as string))) continue;
      if (
        onlyCodesOf(loc.forCountries) ||
        pickIntentFor(pickAt(loc._id as string), targetEdge?.audience, 'covers')
      )
        fitsAudience.add(loc._id as string);
      // A zone where this front could not get its certificate is never picked.
      const certificate = certificateRefusalFor(
        a,
        loc,
        await choicesFor(ctx, rotation, origin, loc._id),
      );
      if (certificate) {
        certificateRefused = certificateRefused ?? certificate;
        continue;
      }
      // A place whose last check refused it (a paused zone) gets no new edge.
      // A place no new edge can be planned in (a CDN zone with no zone, a
      // refused check, its DNS account off, an unread encryption mode; a
      // Scaleway location with no project to create in).
      if (!loc.enabled) continue;
      if (await placeProblemOf(ctx.db, a, loc)) continue;
      // No hostname left to name a new front with. Said as such when nothing
      // else can be picked: only the operator can list another hostname, and
      // "no account" would not tell them to.
      if (await hostnamePoolProblemOf(ctx.db, a, loc)) {
        poolEmpty++;
        continue;
      }
      // A transport scoped to a network is fronted from it only (docs/edges.md "Networks").
      if (listener.networkId && loc.networkId !== listener.networkId) {
        offNetwork++;
        continue;
      }
      // What an edge here builds (a load balancer's size: its check and its cost).
      const built = sizeKeyOf(a.provider)
        ? await resolveBuildFor(
            ctx,
            a.provider,
            null,
            a.defaultTemplateId ?? null,
            a._id,
            loc,
            await choicesFor(ctx, rotation, origin, loc._id),
          )
        : null;
      // A size there that takes only the provider's own servers is never picked.
      if (built && sizeCheckApplies(a.provider)) {
        const size = sizeProblemOf(a.provider, built.params, loc.inventorySnapshot);
        if (size) {
          sizeRefused = sizeRefused ?? size;
          continue;
        }
      }
      const cost = (await edgeCostAt(ctx.db, a, loc._id, sizeOf(a.provider, built?.params))).cost;
      // Nor one whose edge would take the account past its monthly cap.
      if (spend && (atCap(spend) || passesCap(spend, cost, 1))) {
        spendRefused = spendRefused ?? SPEND_CAP_REACHED;
        spendRefusedAt = spendRefusedAt ?? { accountId: a._id, locationId: loc._id };
        continue;
      }
      keyOfLocation.set(loc._id as string, locationKeyOf(a.provider, loc.placeKey));
      let inShape = true;
      if (underApproval) {
        const tpl = await resolveBuildFor(
          ctx,
          a.provider,
          null,
          a.defaultTemplateId ?? null,
          a._id,
          loc,
          await choicesFor(ctx, rotation, origin, loc._id),
        );
        inShape = await fitsApproval(
          a._id as string,
          loc._id as string,
          tpl.hash,
          await certificateAt(a, loc._id),
        );
        if (!inShape) outsideShape++;
      }
      (!inShape
        ? shapeCandidates
        : refused.has(loc._id as string)
          ? refusedCandidates
          : zoneBlocked(a.provider, loc)
            ? domainCandidates
            : candidates
      ).push({
        id: a._id as string,
        locationId: loc._id as string,
        provider: a.provider,
        // With FCP's own client check, an L4 location counts exactly where an
        // operator assigned it to the node (lib/edges/assignedLocation.ts):
        // tested before or not, the check proves what is made there.
        qualified:
          clientCheckMode && edgeLayerOf(a.provider) === 'l4'
            ? locationAssigned(loc, assignedPicks)
            : loc.qualified,
        priority: a.priority,
        dailyAllocationBudget: a.dailyAllocationBudget,
        allocationsToday: a.allocationsDayKey === todayKey() ? a.allocationsToday : 0,
        maxLiveEdges: a.maxLiveEdges,
        liveEdges: live,
        locationMaxLiveEdges: locationEdgeCapOf(a.provider, loc.maxLiveEdges),
        locationLiveEdges: managed.atLocation(loc._id),
        monthlyCost: cost.monthly,
        costCurrency: cost.currency,
      });
    }
  }
  // A node with a provider set picks among its set (D2): the ranking prefers
  // what lowers the coverage deficit, then a provider and a location not yet
  // published for the listener. Without a set: a provider-scoped profile binds
  // the slot to that network; an unscoped one takes the best trusted location
  // of any provider.
  const pickAmong = async (among: AccountCandidate[]): Promise<ReturnType<typeof pickAccount>> => {
    if (!origin.providerSet)
      return listener.providerScope?.provider
        ? pickAccount(among, listener.providerScope.provider)
        : pickAccountAny(
            among,
            publishedProviders,
            cfg.render.preferDistinctProviders,
            origin.providerPreference ?? null,
          );
    const order = origin.providerSet.map((p) => p.locationId as string);
    const read = await setStateOf(ctx.db, origin, now);
    // A replace swaps its target out, so what a new address adds is judged
    // against the pool as it will be without it: the replacement of a
    // location's last address then lowers the deficit there and stays in that
    // location, instead of going to the first pick and leaving the location
    // empty (which grew the pool by one address for every such replace).
    const leaving =
      rotation.kind === 'replace' && targetEdge?.publication === 'published'
        ? (targetEdge._id as string)
        : null;
    const staying = leaving
      ? read.published.filter((p) => (p.edgeId as string) !== leaving)
      : read.published;
    const state = leaving
      ? { ...read, published: staying, deficit: coverageDeficit(read.requirement, staying) }
      : read;
    const mine = state.published.filter((p) => p.listenerKey === listener.listenerKey);
    const setCandidates: SetLocationCandidate[] = [];
    let coolingOnly = 0;
    for (const c of among) {
      const at = c.locationId ? order.indexOf(c.locationId) : -1;
      if (at < 0) continue;
      if (rotation.onlyLocationId && c.locationId !== (rotation.onlyLocationId as string)) continue;
      // A provider-scoped profile binds the slot to that network, set or not.
      if (listener.providerScope?.provider && c.provider !== listener.providerScope.provider)
        continue;
      if (automatic && cooling.has(c.locationId!)) {
        coolingOnly++;
        continue;
      }
      const locationKey = keyOfLocation.get(c.locationId!) ?? null;
      setCandidates.push({
        ...c,
        setOrder: at,
        lowersDeficit: admissionOf(state, {
          listenerKey: listener.listenerKey,
          locationId: c.locationId,
          provider: c.provider,
          locationKey,
          // Made here for some countries: judged as theirs (it lowers their count).
          ...(intentAt(c.locationId!) ? { audience: intentAt(c.locationId!)! } : {}),
        }).lowersDeficit,
        providerNew: !mine.some((p) => p.provider === c.provider),
        locationKeyNew: !mine.some((p) => p.locationKey === locationKey),
        // A contained target's replacement goes to an only location covering its countries first.
        audienceFit: !!targetEdge?.audience?.length && fitsAudience.has(c.locationId!),
      });
    }
    // Upkeep filling a free slot buys only what can take one: with every free
    // slot held for what the set lacks, an address anywhere else would only be
    // a spare (bought for nothing). A location not trusted yet takes its first
    // address only when FCP's own client check is there to prove it.
    const slots = slotsOf(state, origin);
    const onlyLowering =
      automatic &&
      rotation.kind === 'provision' &&
      rotation.publishOnDone === true &&
      slots.free > 0 &&
      slots.held >= slots.free;
    return setCandidates.length === 0 && coolingOnly > 0
      ? { ok: false, code: 'set_picks_cooling' }
      : pickLocation(setCandidates, {
          allowUnqualified: rotation.allowUnqualified === true,
          onlyLowering,
        });
  };
  let picked = await pickAmong(candidates);
  // Nothing to pick, though a location set aside after a refused create would
  // have been: that refusal is why (`locations_refused`), not the generic code.
  if (
    !picked.ok &&
    refusedCandidates.length > 0 &&
    (await pickAmong([...candidates, ...refusedCandidates])).ok
  )
    picked = { ok: false, code: 'locations_refused' };
  // Nothing to pick, though a zone under a refused base domain would have
  // been: the domain-wide block is why, and another name there would not help.
  if (
    !picked.ok &&
    domainCandidates.length > 0 &&
    (await pickAmong([...candidates, ...domainCandidates])).ok
  )
    picked = { ok: false, code: 'domain_blocked' };
  if (!picked.ok && clientCheckMode && picked.code === 'no_qualified_account')
    return {
      listener,
      standbyId: null,
      account: null,
      accountFailure: 'no_assigned_location',
      template: null,
    };
  // A fill whose held slot is for a location outside what the node was
  // approved for, or a count's fill at such a location (`onlyLocationId`: the
  // fitting ones are other locations, so none is left to pick): the approval
  // is why nothing can be picked, and a new review is the way forward. Said
  // as such, never as `pool_reserved` (which told nobody why upkeep bought
  // nothing) or as a run that starts only to fail.
  if (
    !picked.ok &&
    (picked.code === 'pool_reserved' ||
      (!!rotation.onlyLocationId && picked.code === 'no_account_for_provider')) &&
    shapeCandidates.length > 0 &&
    (await pickAmong([...candidates, ...shapeCandidates])).ok
  )
    return {
      listener,
      standbyId: null,
      account: null,
      accountFailure: 'outside_approved_shape',
      template: null,
    };
  if (!picked.ok) {
    // Every account that could front the listener is outside what the node
    // was approved for: a new review is the way forward, not another account.
    // Nothing left but accounts whose fronts could get no certificate: say so.
    // A refused create set aside what would have been picked: that first.
    const accountFailure =
      picked.code === 'locations_refused' || picked.code === 'domain_blocked'
        ? picked.code
        : candidates.length === 0 && outsideShape > 0
          ? 'outside_approved_shape'
          : candidates.length === 0 && certificateRefused
            ? certificateRefused
            : candidates.length === 0 && sizeRefused
              ? sizeRefused
              : candidates.length === 0 && spendRefused
                ? spendRefused
                : candidates.length === 0 && offNetwork > 0
                  ? 'off_network'
                  : candidates.length === 0 && poolEmpty > 0
                    ? 'hostname_pool_empty'
                    : picked.code;
    return {
      listener,
      standbyId: null,
      account: null,
      accountFailure,
      ...(accountFailure === SPEND_CAP_REACHED && spendRefusedAt ? { capAt: spendRefusedAt } : {}),
      template: null,
    };
  }
  const account = accounts.find((a) => (a._id as string) === picked.account.id)!;
  const location = (await ctx.db.get(picked.account.locationId as Id<'edgeLocations'>))!;
  const template = await resolveBuildFor(
    ctx,
    account.provider,
    null,
    account.defaultTemplateId ?? null,
    account._id,
    location,
    await choicesFor(ctx, rotation, origin, location._id),
  );
  return {
    listener,
    standbyId: null,
    ...(await describeAccount(ctx, account, location)),
    template,
    clientCheck: clientCheckMode && edgeLayerOf(account.provider) === 'l4',
  };
}

/** The selection's view of an account, with the DNS zone facts an L7 plan needs. */
async function describeAccount(
  ctx: { db: QueryCtx['db'] },
  account: Doc<'edgeProviderAccounts'>,
  location: Doc<'edgeLocations'>,
): Promise<Pick<SelectionContext, 'account' | 'accountFailure'>> {
  // The zone the hostname will be minted under and its encryption mode: the
  // location's (a CDN place is its zone), read once its check observed it.
  const place =
    edgeLayerOf(account.provider) === 'l7' ? await l7PlaceOf(ctx.db, account, location) : null;
  return {
    account: {
      id: account._id,
      locationId: location._id,
      provider: account.provider,
      defaultTemplateId: account.defaultTemplateId ?? null,
      zoneName: place?.zoneName ?? null,
      zoneSslMode: place?.observed?.zoneSslMode ?? null,
      zonePlan: place?.observed?.zonePlan ?? null,
      ...(place && hostnameFromPool(account.provider)
        ? { poolHostname: poolHostnameFor(account, place) }
        : {}),
    },
    accountFailure: null,
  };
}

// --- the step action ---------------------------------------------------------------------------

type Ctx = NonNullable<Awaited<ReturnType<typeof stepContextHandler>>>;
async function stepContextHandler(ctx: ActionCtx, rotationId: Id<'edgeRotations'>) {
  return ctx.runQuery(internal.edgeRotations.stepContext, { rotationId });
}

/**
 * The provider-facing spec; `transport` rides along so a udp slot is refused
 * before any call. For an L7 edge the hostname and the origin transport come
 * from the FROZEN intent, never from the account or the slot as they are now:
 * an operator edit mid-rotation must not make the adapter create one resource
 * and then look for another.
 */
function specOf(edge: Edge) {
  const intent = parseIntent(edge.provisionIntent);
  return {
    name: edge.name,
    listeners: edge.listeners.map((l) => ({
      edgePort: l.edgePort,
      members: [{ address: l.originAddress, port: l.originPort }],
      ...(l.transport ? { transport: l.transport } : {}),
    })),
    ...(intent ? { hostname: intent.hostname, originTransport: intent.originTransport } : {}),
  };
}

/**
 * The template the remaining steps run with. An L7 edge uses the params frozen
 * in its intent (the template row may have been edited since), plus
 * `zoneSslMode`, which the adapter reads as an extra parameter: the zone's
 * encryption mode decides the default origin port, and following a live change
 * would silently repoint an edge that was planned against the old mode.
 */
function templateParamsOf(edge: Edge, fallback: Record<string, unknown>): Record<string, unknown> {
  const intent = parseIntent(edge.provisionIntent);
  if (!intent) {
    // L4: the template the location resolves, with the node's frozen tuning
    // choices laid over it again (the guard above holds the template still).
    if (edge.choices === undefined || !edge.provider) return fallback;
    const { tuning } = splitChoices(optionFieldsOf(edge.provider), parseOptionValues(edge.choices));
    return Object.keys(tuning).length > 0 ? deepMerge(fallback, tuning) : fallback;
  }
  return {
    ...intent.templateParams,
    ...(intent.zoneSslMode ? { zoneSslMode: intent.zoneSslMode } : {}),
  };
}

/**
 * The EXTERNAL lock a step needs, or null. `claimOp` serialises work on one
 * edge; a step that rewrites something several edges share needs more. A
 * Cloudflare origin rule is one rule inside the ZONE's rule set: two edges
 * bootstrapping that rule set at once would each read it and each write it
 * back, and the second write would drop the first rule. The key is the zone, so
 * every account row pointing at that zone serialises on it.
 */
export function stepLockKey(edge: Edge, stepKind: string): string | null {
  const intent = parseIntent(edge.provisionIntent);
  // A wildcard certificate is ONE subscription (and one ACME record) per
  // account and zone: two edges ordering it at once would each find none and
  // each order one, so its steps serialise on the account and the zone.
  if (
    (stepKind === 'create_tls_subscription' || stepKind === 'create_dns_acme') &&
    intent?.certificateScope === 'wildcard' &&
    edge.accountId
  )
    return fastlyCertificateLockKey(edge.accountId, intent.zoneId);
  // A CloudFront distribution takes a place in one of the account's shared
  // origin request policies (100 each): counting and attaching serialise.
  if (stepKind === 'create_service' && edge.provider === 'cloudfront' && edge.accountId)
    return cloudFrontPolicyLockKey(edge.accountId);
  // Both Cloudflare rules (the origin port and the header removals) live in
  // the zone's entry point ruleset of their phase.
  if (stepKind !== 'create_origin_rule' && stepKind !== 'create_header_rule') return null;
  return intent?.zoneId ? `cloudflare-zone:${intent.zoneId}` : null;
}

/** The lock a Fastly shared-service teardown serialises on (one service, several adopted domains). */
export function sharedTeardownLockKey(edge: Edge): string | null {
  const serviceId = edge.sharedTeardown?.serviceId;
  return serviceId ? `fastly-service:${serviceId}` : null;
}

function resourceStepOf(s: Edge['steps'][number]): ResourceStep {
  return {
    id: s.stepId,
    kind: s.kind as ResourceStep['kind'],
    resourceName: s.resourceName,
    discoverability: s.discoverability ?? 'by_name',
  };
}

/**
 * Code + short detail of a thrown error. Provider ops cross the action boundary
 * as `ConvexError<EdgeProviderOpsFailure>` (edgeProviderOps.ts), so the code,
 * HTTP status and retry/timeout flags are read from `err.data`; a plain Error
 * (a backend call, a mutation refusal) contributes only its body-free message.
 * `answer`: the provider's own words on a refused create step (redacted and
 * scrubbed of the edge's names before it left the action), when it sent any.
 */
function errCode(err: unknown): {
  code: string;
  detail: string;
  status?: number;
  answer?: string;
  retryable: boolean;
  timedOut: boolean;
} {
  if (err instanceof ConvexError) {
    const d = err.data as
      | {
          code?: string;
          message?: string;
          status?: number;
          detail?: string;
          retryable?: boolean;
          timedOut?: boolean;
        }
      | string;
    if (typeof d === 'string')
      return { code: 'error', detail: d.slice(0, 120), retryable: false, timedOut: false };
    return {
      code: d.code ?? 'error',
      detail: `${d.status ?? ''} ${d.message ?? ''}`.trim().slice(0, 120),
      status: d.status,
      ...(typeof d.detail === 'string' && d.detail ? { answer: d.detail } : {}),
      retryable: d.retryable === true,
      timedOut: d.timedOut === true,
    };
  }
  const m = err instanceof Error ? err.message : String(err);
  return { code: 'error', detail: m.slice(0, 120), retryable: false, timedOut: false };
}

export const step = internalAction({
  args: { rotationId: v.id('edgeRotations') },
  handler: async (ctx, { rotationId }): Promise<null> => {
    const c = await stepContextHandler(ctx, rotationId);
    if (!c || isTerminalPhase(c.rotation.phase)) return null;
    const { rotation: r } = c;
    const sv = r.stepVersion;
    await ctx.runMutation(internal.edgeRotations.markStepStarted, { rotationId, stepVersion: sv });
    const adv = (event: Parameters<typeof advanceCall>[3]) =>
      advanceCall(ctx, rotationId, sv, event);
    // Cancel handling first.
    if (r.cancelRequested) {
      if ((CANCELLABLE_PHASES as readonly string[]).includes(r.phase)) {
        await adv({ type: 'cancelled' });
        return null;
      }
      if ((ROLLBACK_ON_CANCEL_PHASES as readonly string[]).includes(r.phase)) {
        await adv({ type: 'fail', code: 'cancelled', rollback: true });
        return null;
      }
    }
    // Bounded retries: a run that exceeds its wall clock or keeps throwing must
    // end somewhere. Early phases fail; publishing / flipping roll back; once
    // the backend may hold the new binding (confirming / rolling back) the
    // origin is quarantined with the reason spelled out.
    // (A rollback the wall clock itself triggered must be allowed to run: in
    // `rolling_back` only the error budget + the Host attempt caps apply.)
    const now = Date.now();
    const cap =
      r.phase !== 'rolling_back' && now - r.startedAt > EDGE_PLUMBING.maxRotationMs
        ? 'rotation_timeout'
        : (r.stepErrors ?? 0) >= MAX_STEP_ERRORS
          ? 'step_errors_exhausted'
          : null;
    if (cap) {
      if ((ROLLBACK_ON_CANCEL_PHASES as readonly string[]).includes(r.phase)) {
        await adv({ type: 'fail', code: cap, rollback: true });
      } else if (['confirming', 'finalizing', 'rolling_back'].includes(r.phase)) {
        if (r.phase === 'rolling_back')
          await ctx.runMutation(internal.edgeRotations.applyRollbackBinding, {
            rotationId: r._id,
          });
        await adv({
          type: 'quarantine',
          reason: `${cap} during ${r.phase} (${Math.round((now - r.startedAt) / 60_000)} min, ${r.stepErrors ?? 0} step errors)`,
        });
      } else {
        await adv({ type: 'fail', code: cap, rollback: false });
      }
      return null;
    }
    try {
      switch (r.phase) {
        case 'select':
          await phaseSelect(ctx, c);
          return null;
        case 'provisioning':
          await phaseProvisioning(ctx, c);
          return null;
        case 'verifying':
          await phaseVerifying(ctx, c);
          return null;
        case 'publishing': {
          const res = await ctx.runMutation(internal.edgeRotations.applyPublish, {
            rotationId,
            stepVersion: sv,
          });
          if (!res.ok && res.code !== 'stale')
            await adv({ type: 'fail', code: res.code, rollback: false });
          return null;
        }
        case 'host_flipping':
          await phaseHostFlip(ctx, c);
          return null;
        case 'confirming':
          await phaseConfirming(ctx, c);
          return null;
        case 'finalizing':
          await ctx.runMutation(internal.edgeRotations.finalize, { rotationId, stepVersion: sv });
          return null;
        case 'rolling_back':
          await phaseRollingBack(ctx, c);
          return null;
        default:
          return null;
      }
    } catch (err) {
      // An unexpected throw must not strand the rotation: record and retry after
      // a poll. Counted (`stepErrors`) so the cap above ends a run that keeps throwing.
      const { code, detail } = errCode(err);
      await adv({
        type: 'progress',
        delayMs: EDGE_PLUMBING.pollMs,
        detail: `step error: ${code} ${detail}`.trim(),
        countPoll: true,
        countError: true,
      });
      return null;
    }
  },
});

async function advanceCall(
  ctx: ActionCtx,
  rotationId: Id<'edgeRotations'>,
  stepVersion: number,
  event:
    | { type: 'selected'; toEdgeId: Id<'edges'>; viaStandby: boolean }
    | {
        type: 'progress';
        delayMs: number;
        detail?: string;
        countPoll?: boolean;
        countError?: boolean;
      }
    | { type: 'provisioned' }
    | { type: 'verified' }
    | { type: 'host_converged'; flipped: number; target?: HostTarget }
    | { type: 'reflip' }
    | { type: 'confirmed' }
    | {
        type: 'fail';
        code: string;
        detail?: string;
        rollback: boolean;
        refused?: { status?: number; nothingBuilt: boolean };
      }
    | { type: 'rolled_back' }
    | { type: 'quarantine'; reason: string }
    | { type: 'cancelled' },
) {
  return ctx.runMutation(internal.edgeRotations.advance, { rotationId, stepVersion, event });
}

async function phaseSelect(ctx: ActionCtx, c: Ctx) {
  const { rotation: r, origin, selection } = c;
  const sv = r.stepVersion;
  if (r.kind === 'publish' && r.toEdgeId) {
    await advanceCall(ctx, r._id, sv, { type: 'selected', toEdgeId: r.toEdgeId, viaStandby: true });
    return;
  }
  if (!selection || !selection.listener) {
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: selection?.accountFailure ?? 'no_compatible_listener',
      rollback: false,
    });
    return;
  }
  if (selection.standbyId) {
    await advanceCall(ctx, r._id, sv, {
      type: 'selected',
      toEdgeId: selection.standbyId,
      viaStandby: true,
      ...(selection.clientCheck ? { clientCheck: true } : {}),
    });
    return;
  }
  if (!selection.account || !selection.template) {
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: selection.accountFailure ?? 'no_account',
      rollback: false,
    });
    return;
  }
  // The node's options, laid over the location's template, break a provider
  // rule, or ask what this place cannot do (an HTTP check on a REALITY port,
  // record tags on a Free zone): refused before anything is allocated.
  const placeProblems = contextProblems(
    selection.account.provider as EdgeProviderId,
    selection.template.params,
    {
      realityL4: selection.listener.security === 'reality',
      zonePlan: selection.account.zonePlan ?? null,
    },
  );
  const invalid = [...(selection.template.invalid ?? []), ...placeProblems];
  if (invalid.length > 0) {
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: 'option_invalid',
      detail: invalid.join('; ').slice(0, 300),
      rollback: false,
    });
    return;
  }
  const nonce = randomHex(4);
  const name = edgeResourceName(origin.slug, nonce);
  const listeners = [
    {
      edgePort: 443,
      originAddress: origin.originAddress,
      originPort: selection.listener.originPort,
      transport: protocolTransport(selection.listener),
    },
  ];
  // An L7 edge's hostname is minted HERE, from the resource name and the zone,
  // by the same deterministic function `buildProvisionIntent` uses when it
  // freezes the intent one mutation later: the plan and the intent therefore
  // name the same host without either having to persist it first.
  const fail = (code: string, detail?: string) =>
    advanceCall(ctx, r._id, sv, { type: 'fail', code, detail, rollback: false });
  let hostname: string | undefined;
  const originTransport = selection.listener.originTransport ?? undefined;
  // The zone's mode describes the origin leg only when the front IS the zone's
  // proxy; for any other CDN the referenced zone merely holds unproxied CNAMEs.
  const zoneModeApplies = zoneModeGovernsOrigin(selection.account.provider);
  const zoneSslMode = zoneModeApplies ? (selection.account.zoneSslMode ?? undefined) : undefined;
  if (edgeLayerOf(selection.account.provider) === 'l7') {
    if (!selection.account.zoneName) return void (await fail('dns_zone_missing'));
    if (!originTransport) return void (await fail('origin_transport_missing'));
    // The zone's encryption mode is OBSERVED, never entered: an untested
    // account cannot be planned against, and a mode that cannot carry the
    // slot's origin transport is refused before anything is allocated.
    if (zoneModeApplies) {
      if (!zoneSslMode) return void (await fail('zone_mode_unknown'));
      if (!zoneModeCarriesOrigin(zoneSslMode, originTransport))
        return void (await fail('origin_tls_mismatch'));
    }
    if (hostnameFromPool(selection.account.provider)) {
      // The provider cannot be told a new hostname: the front takes the next
      // name of the account's pool (names its operator added there by hand).
      if (!selection.account.poolHostname) return void (await fail('hostname_pool_empty'));
      hostname = selection.account.poolHostname;
    } else {
      try {
        hostname = edgeHostnameFor(
          name,
          selection.account.zoneName,
          labelOptionsOf(selection.template.params),
        );
      } catch {
        return void (await fail('hostname_invalid'));
      }
    }
  }
  const spec = {
    name,
    listeners: listeners.map((l) => ({
      edgePort: l.edgePort,
      members: [{ address: l.originAddress, port: l.originPort }],
      ...(l.transport ? { transport: l.transport } : {}),
    })),
    ...(hostname ? { hostname, originTransport } : {}),
  };
  // A node that answers only for its own names gets a front that sends it
  // that name wherever the provider's template can (`withOriginHost`): the
  // front name would be refused, whatever the template or the pick chose.
  const templateParams = withOriginHost(
    selection.account.provider,
    selection.template.params,
    originTransport,
    hostname,
  );
  // The EFFECTIVE params (adapter schema defaults applied, placeholders
  // rendered) are what the intent freezes, so a later step never needs the
  // template row again.
  let effectiveParams: Record<string, unknown>;
  try {
    effectiveParams = await ctx.runAction(internal.edgeProviderOps.effectiveTemplate, {
      accountId: selection.account.id,
      locationId: selection.account.locationId,
      spec,
      templateParams,
    });
  } catch (err) {
    const { code, detail } = errCode(err);
    await fail(`plan_failed:${code}`, detail);
    return;
  }
  let steps: ResourceStep[];
  try {
    steps = await ctx.runAction(internal.edgeProviderOps.planProvision, {
      accountId: selection.account.id,
      locationId: selection.account.locationId,
      spec,
      templateParams,
      proto: protoOf(selection.listener),
      ...(zoneSslMode ? { zoneSslMode } : {}),
      // The certificate the intent will freeze: a pick's wildcard plans a
      // wildcard edge even where the account's default is one per front.
      ...(selection.template.choices !== null ? { choices: selection.template.choices } : {}),
    });
  } catch (err) {
    const { code, detail } = errCode(err);
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: `plan_failed:${code}`,
      detail,
      rollback: false,
    });
    return;
  }
  const res = await ctx.runMutation(internal.edgeRotations.commitSelection, {
    rotationId: r._id,
    stepVersion: sv,
    listenerId: selection.listener._id,
    accountId: selection.account.id,
    locationId: selection.account.locationId,
    templateId: selection.template.id,
    templateHash: selection.template.hash,
    ...(selection.template.choices !== null
      ? {
          choices: JSON.stringify(selection.template.choices),
          baseTemplateHash: selection.template.baseHash,
        }
      : {}),
    nameNonce: nonce,
    ...(hostname && hostnameFromPool(selection.account.provider) ? { hostname } : {}),
    listeners,
    templateParams: effectiveParams,
    ...(selection.clientCheck ? { clientCheck: true } : {}),
    steps: steps.map((s) => ({
      id: s.id,
      kind: s.kind,
      resourceName: s.resourceName,
      discoverability: s.discoverability,
    })),
  });
  if (!res.ok && res.code !== 'stale')
    await advanceCall(ctx, r._id, sv, { type: 'fail', code: res.code, rollback: false });
}

async function phaseProvisioning(ctx: ActionCtx, c: Ctx) {
  const { rotation: r, toEdge: edge } = c;
  const sv = r.stepVersion;
  const poll = EDGE_PLUMBING.pollMs;
  if (!edge || !edge.accountId) {
    await advanceCall(ctx, r._id, sv, { type: 'fail', code: 'edge_missing', rollback: false });
    return;
  }
  const now = Date.now();
  if (
    edge._creationTime + provisionTimeoutMsOf(edge.provider, EDGE_PLUMBING.provisionTimeoutMs) <
    now
  ) {
    // A wait that was held up by something known ends with THAT as the reason
    // (a CAA record forbidding the CA), not as a bare timeout.
    const held = edge.waiting?.code;
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: held ?? 'provision_timeout',
      ...(held ? { detail: 'provision_timeout' } : {}),
      rollback: false,
    });
    return;
  }
  // The template must not change under a running provision.
  const tpl = await ctx.runQuery(internal.edgeTemplates.resolveForProvision, {
    provider: edge.provider!,
    templateId: edge.templateId ?? null,
    accountDefaultId: null,
    // Account-scoped templates resolve only for their own account; the edge's
    // location lays its regional values over the template.
    accountId: edge.accountId,
    locationId: edge.locationId ?? null,
  });
  // An edge built with a node's choices froze the location's own hash beside them.
  if (tpl.hash !== (edge.baseTemplateHash ?? edge.templateHash)) {
    await advanceCall(ctx, r._id, sv, { type: 'fail', code: 'template_changed', rollback: false });
    return;
  }
  const ledger = { steps: edge.steps, resources: edge.resources };
  const accountId = edge.accountId;
  const pending = edge.steps.find((s) => s.state !== 'done');
  if (!pending) {
    // Every step done: describe until the LB is active with an IPv4.
    let desc: EdgeDescription;
    try {
      desc = await ctx.runAction(internal.edgeProviderOps.describe, {
        accountId,
        ledger,
        edgeId: edge._id,
      });
    } catch (err) {
      const { code, detail } = errCode(err);
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: poll,
        detail: `describe failed: ${code} ${detail}`.trim(),
        countPoll: true,
      });
      return;
    }
    // A certificate the provider is still waiting on once every step is done
    // (a Cloudflare zone's edge certificate) is kept on the edge like a
    // step's wait: logged once per change, raised, and the reason a timeout
    // ends with.
    // An edge served by an agent on the node waits for it the same way
    // (`agent_not_connected`: the operator has not started it yet), so the
    // admin shows the command and a timeout names the agent, not the clock.
    const certificateWait =
      desc.state === 'pending' && isL7CertificateCode(desc.code) ? desc.code : null;
    const agentWait = desc.state === 'pending' && isAgentWaitCode(desc.code) ? desc.code : null;
    const heldBy = certificateWait ?? agentWait;
    await ctx.runMutation(internal.edges.recordDescribe, {
      edgeId: edge._id,
      state: desc.state,
      addresses: desc.addresses,
      health: desc.health,
      resources: desc.resources,
      readiness: desc.readiness,
      ...(desc.edgePort !== undefined ? { edgePort: desc.edgePort } : {}),
      waiting: heldBy ? { step: certificateWait ? 'certificate' : 'agent', code: heldBy } : null,
    });
    if (desc.state === 'error' || desc.state === 'gone') {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: `provider_${desc.state}`,
        detail: desc.code,
        rollback: false,
      });
      return;
    }
    // The address to wait for is the one this edge's LAYER publishes: an L7
    // front never reports an IPv4 of its own.
    if (
      desc.state === 'active' &&
      hasPublishableAddress({ layer: edge.layer, addresses: desc.addresses })
    ) {
      await advanceCall(ctx, r._id, sv, { type: 'provisioned' });
      return;
    }
    await advanceCall(ctx, r._id, sv, {
      type: 'progress',
      delayMs: poll,
      countPoll: true,
      ...(heldBy && heldBy !== (edge.waiting?.code ?? null) ? { waitCode: heldBy } : {}),
    });
    return;
  }
  const step = resourceStepOf(pending);
  const spec = specOf(edge);
  const settle = (opId: string, patch: Parameters<typeof settleEdgeOp>[3]) =>
    settleEdgeOp(ctx, edge._id, opId, patch);
  const claim = async (kind: 'provision_step' | 'poll_step' | 'discover') =>
    ctx.runMutation(internal.edges.claimOp, {
      edgeId: edge._id,
      kind,
      target: pending.stepId,
      claimMs: EDGE_PLUMBING.opClaimMs,
    });

  const applyOutcome = async (opId: string, out: StepOutcome) => {
    if (out.status === 'done') {
      await settle(opId, {
        stepPatch: { stepId: pending.stepId, state: 'done', opRef: null, finished: true },
        addResources: out.resources,
        addresses: out.addresses,
        status: 'provisioning',
        waiting: null,
      });
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: 0,
        detail: `step ${pending.stepId} done`,
      });
    } else if (out.status === 'requested') {
      // What the wait is held up by (a CAA record, the validation record):
      // kept on the edge while it lasts, logged once per change.
      const code = out.code ?? null;
      const changed = code !== null && code !== (edge.waiting?.code ?? null);
      await settle(opId, {
        stepPatch: { stepId: pending.stepId, state: 'requested', opRef: out.opRef, started: true },
        addResources: out.resources,
        waiting: code ? { step: pending.stepId, code } : null,
      });
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: poll,
        // One line per state the step reaches, not one per look while it waits.
        ...(pending.state === 'requested' ? {} : { detail: `step ${pending.stepId} requested` }),
        ...(changed ? { waitCode: code } : {}),
      });
    } else if (out.refused) {
      // A refusal that is not about what was asked (the sign-in was refused, or
      // a bare 403) may pass: the step, which built nothing, is sent again a
      // few times before the run gives up. Never from a poll: the provider took
      // that request already.
      const mayPass = pending.state === 'pending' && refusalMayPass(out);
      const retryIn =
        mayPass && out.resources.length === 0
          ? PASSING_REFUSAL_DELAYS_MS[pending.attempt]
          : undefined;
      if (retryIn !== undefined) {
        const attempt = pending.attempt + 1;
        await settle(opId, {
          stepPatch: { stepId: pending.stepId, state: 'pending', opRef: null, attempt },
          waiting: null,
        });
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: retryIn,
          // Not worded as the run's answer (`withProviderAnswer`): should a later
          // step fail, this passed refusal is not its reason.
          detail: `step ${pending.stepId} refused, retry ${attempt} in ${retryIn / 1000} s (${refusalWords(out.httpStatus, out.detail)})`,
        });
        return;
      }
      const code = mayPass && out.httpStatus === 401 ? CREATE_UNAUTHORIZED : out.code;
      // The provider refused what FCP built (a draft that does not compile):
      // the same call would be refused again, so the run ends on its code now,
      // not after every retry as `step_retries_exhausted`. What was built stays
      // for the operator to read; the provider's reason lives there, never here.
      // The EDGE needs the operator too (the fail below keeps such an edge as it
      // is), so its billed resources stay raised until someone deletes them.
      // Unless the refused call was the first the provider was sent (not a
      // poll of a request it had taken) and built nothing: then nothing is
      // billed and nothing is left to read there, so the step stays pending
      // (never built), the edge fails like any other and the reconcile closes
      // it. Either way the run's failure keeps the provider's words, and the
      // node's automatic work keeps out of the location for a while
      // (`refused`, lib/edges/refusedLocations.ts).
      const nothingBuilt =
        pending.state === 'pending' &&
        out.resources.length === 0 &&
        edge.resources.length === 0 &&
        edge.steps.every(
          (s) => s.stepId === pending.stepId || (s.state === 'pending' && !s.startedAt),
        );
      await settle(opId, {
        stepPatch: nothingBuilt
          ? { stepId: pending.stepId, state: 'pending', opRef: null }
          : { stepId: pending.stepId, state: 'needs_operator', started: true },
        addResources: out.resources,
        failure: {
          step: pending.stepId,
          code,
          ...(out.httpStatus !== undefined ? { status: out.httpStatus } : {}),
          ...(out.detail ? { detail: out.detail } : {}),
        },
        waiting: null,
        ...(nothingBuilt ? {} : { status: 'needs_operator' }),
      });
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: code ?? 'step_refused',
        detail: withProviderAnswer(pending.stepId, refusalWords(out.httpStatus, out.detail)),
        rollback: false,
        refused: {
          nothingBuilt,
          ...(mayPass ? { mayPass } : {}),
          ...(out.httpStatus !== undefined ? { status: out.httpStatus } : {}),
        },
      });
    } else {
      // `partial` means the call REACHED the provider and created some children
      // before failing, so the step HAS started: without the flag a lost
      // `startedAt` would leave discovery with no reference time and its settle
      // floor unprovable (the same hole R1 closed for the claim).
      await settle(opId, {
        stepPatch: { stepId: pending.stepId, state: 'unresolved', started: true },
        addResources: out.resources,
        failure: {
          step: pending.stepId,
          code: out.code,
          ...(out.detail ? { detail: out.detail } : {}),
        },
        waiting: null,
      });
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: poll,
        detail: `step ${pending.stepId} partial: ${out.code ?? ''}`.trim(),
        countPoll: true,
      });
    }
  };

  switch (pending.state) {
    case 'pending': {
      const cl = await claim('provision_step');
      if (!cl.ok) {
        if (cl.code === 'edge.op_unsettled') {
          await ctx.runMutation(internal.edges.patchEdge, {
            edgeId: edge._id,
            stepStates: [{ stepId: pending.stepId, state: 'unresolved' }],
          });
        }
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: poll,
          detail: cl.code,
          countPoll: true,
        });
        return;
      }
      // A step that rewrites a SHARED external object takes the external lock
      // too. A busy lock is simply a wait; an expired unsettled one means its
      // previous holder's write is still unknown, so nothing may touch the
      // shared object until that holder re-observes it.
      const lockKey = stepLockKey(edge, pending.kind);
      if (lockKey) {
        const lk = await ctx.runMutation(internal.edges.claimExternalLock, {
          key: lockKey,
          edgeId: edge._id,
          opId: cl.opId,
          ttlMs: EDGE_PLUMBING.opClaimMs,
        });
        if (!lk.ok) {
          await settle(cl.opId, {});
          await advanceCall(ctx, r._id, sv, {
            type: 'progress',
            delayMs: poll,
            detail: lk.code,
            countPoll: true,
          });
          return;
        }
      }
      const releaseLock = async () => {
        if (lockKey)
          await ctx.runMutation(internal.edges.settleExternalLock, { key: lockKey, opId: cl.opId });
      };
      let out: StepOutcome;
      try {
        out = await ctx.runAction(internal.edgeProviderOps.runStep, {
          accountId,
          spec,
          templateParams: templateParamsOf(edge, tpl.params),
          step,
          ledger,
          edgeId: edge._id,
          proto: c.listener ? protoOf(c.listener) : undefined,
        });
      } catch (err) {
        // The lock is deliberately NOT released: the write's outcome is
        // unknown, and the discovery pass that resolves it releases it.
        const { code, detail, status, answer } = errCode(err);
        await settle(cl.opId, {
          stepPatch: { stepId: pending.stepId, state: 'unresolved', started: true },
          failure: {
            step: pending.stepId,
            code,
            ...(status !== undefined ? { status } : {}),
            ...(answer ? { detail: answer } : {}),
          },
        });
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: poll,
          detail: withProviderAnswer(
            `step ${pending.stepId} threw: ${code} ${detail}`.trim(),
            answer,
          ),
          countPoll: true,
        });
        return;
      }
      // A known outcome (done / requested / refused) releases the shared object;
      // a `partial` leaves it half-written, so the lock is held until discovery.
      if (out.status !== 'partial' || out.refused) await releaseLock();
      await applyOutcome(cl.opId, out);
      return;
    }
    case 'requested': {
      const cl = await claim('poll_step');
      if (!cl.ok) {
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: poll,
          detail: cl.code,
          countPoll: true,
        });
        return;
      }
      let out: StepOutcome;
      try {
        out = await ctx.runAction(internal.edgeProviderOps.pollStep, {
          accountId,
          step,
          opRef: pending.opRef ?? '',
          ledger,
          edgeId: edge._id,
        });
      } catch (err) {
        const { code, detail, status, answer } = errCode(err);
        await settle(cl.opId, {
          stepPatch: { stepId: pending.stepId, state: 'unresolved' },
          failure: {
            step: pending.stepId,
            code,
            ...(status !== undefined ? { status } : {}),
            ...(answer ? { detail: answer } : {}),
          },
        });
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: poll,
          detail: withProviderAnswer(
            `poll ${pending.stepId} threw: ${code} ${detail}`.trim(),
            answer,
          ),
          countPoll: true,
        });
        return;
      }
      await applyOutcome(cl.opId, out);
      return;
    }
    case 'unresolved': {
      const cl = await claim('discover');
      if (!cl.ok) {
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: poll,
          detail: cl.code,
          countPoll: true,
        });
        return;
      }
      // Attempts live on the step (each pass settles the claim; adapters need
      // ≥2 quiet looks before `confirmed_absent`).
      const discoverAttempt = (pending.discoverAttempts ?? 0) + 1;
      // Once discovery ANSWERS, the shared object's state is known again, so the
      // lock a lost write left behind is released here (whatever opId held it).
      const discoveryLockKey = stepLockKey(edge, pending.kind);
      const releaseAfterDiscovery = async () => {
        if (discoveryLockKey)
          await ctx.runMutation(internal.edges.releaseExternalLocksOf, {
            edgeId: edge._id,
            keys: [discoveryLockKey],
          });
      };
      let disc: Discovery;
      try {
        disc = await ctx.runAction(internal.edgeProviderOps.discover, {
          accountId,
          spec,
          step,
          ledger,
          attempt: discoverAttempt,
          edgeId: edge._id,
          // A lost settle can leave the step unstamped; the claim time (and
          // failing that the edge's creation) is the oldest moment the request
          // could have left, so the settle floor is measured from there.
          stepStartedAt: pending.startedAt ?? edge.currentOp?.claimedAt ?? edge._creationTime,
        });
      } catch (err) {
        const { code, detail } = errCode(err);
        await settle(cl.opId, {});
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: poll,
          detail: `discover ${pending.stepId} threw: ${code} ${detail}`.trim(),
          countPoll: true,
        });
        return;
      }
      if (disc.status === 'found') {
        await releaseAfterDiscovery();
        await settle(cl.opId, {
          stepPatch: { stepId: pending.stepId, state: 'done', opRef: null, finished: true },
          addResources: disc.resources,
          addresses: disc.addresses,
        });
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: 0,
          detail: `step ${pending.stepId} recovered`,
        });
        return;
      }
      if (disc.status === 'confirmed_absent') {
        await releaseAfterDiscovery();
        const attempt = pending.attempt + 1;
        if (attempt > MAX_STEP_RETRIES) {
          // Nothing exists for this step, so it stays `pending` (never built):
          // the failed edge then has no unsettled step and the reconcile's
          // destroy walk removes what the earlier steps built and billed.
          await settle(cl.opId, {
            stepPatch: { stepId: pending.stepId, state: 'pending', opRef: null, attempt },
          });
          await advanceCall(ctx, r._id, sv, {
            type: 'fail',
            code: 'step_retries_exhausted',
            detail: pending.stepId,
            rollback: false,
          });
          return;
        }
        // Nothing was created: safe to run the step again.
        await settle(cl.opId, {
          stepPatch: { stepId: pending.stepId, state: 'pending', opRef: null, attempt },
        });
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: 0,
          detail: `step ${pending.stepId} absent, retry ${attempt}`,
        });
        return;
      }
      if (disc.status === 'ambiguous') {
        await releaseAfterDiscovery();
        await settle(cl.opId, {
          stepPatch: { stepId: pending.stepId, state: 'ambiguous' },
          addResources: disc.candidates.map((x) => ({ ...x, ownership: 'adopted' as const })),
          status: 'needs_operator',
        });
        await advanceCall(ctx, r._id, sv, {
          type: 'fail',
          code: 'ambiguous_resource',
          detail: pending.stepId,
          rollback: false,
        });
        return;
      }
      // unresolved
      await settle(cl.opId, {
        stepPatch: {
          stepId: pending.stepId,
          state: pending.state,
          discoverAttempts: discoverAttempt,
        },
      });
      if ((pending.startedAt ?? edge._creationTime) + EDGE_PLUMBING.discoveryTimeoutMs < now) {
        await ctx.runMutation(internal.edges.patchEdge, {
          edgeId: edge._id,
          status: 'needs_operator',
          stepStates: [{ stepId: pending.stepId, state: 'needs_operator' }],
        });
        await advanceCall(ctx, r._id, sv, {
          type: 'fail',
          code: 'discovery_timeout',
          detail: pending.stepId,
          rollback: false,
        });
        return;
      }
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: poll,
        detail: `step ${pending.stepId} still unresolved`,
        countPoll: true,
      });
      return;
    }
    default:
      // ambiguous / needs_operator: an operator decides, so the EDGE waits for
      // one too (the fail below keeps such an edge as it is, and its billed
      // resources stay raised until someone deletes them).
      await ctx.runMutation(internal.edges.patchEdge, {
        edgeId: edge._id,
        status: 'needs_operator',
      });
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: `step_${pending.state}`,
        detail: pending.stepId,
        rollback: false,
      });
      return;
  }
}

async function settleEdgeOp(
  ctx: ActionCtx,
  edgeId: Id<'edges'>,
  opId: string,
  patch: {
    stepPatch?: {
      stepId: string;
      state: string;
      opRef?: string | null;
      attempt?: number;
      discoverAttempts?: number;
      started?: boolean;
      finished?: boolean;
    };
    addResources?: Array<{
      kind: string;
      resourceId: string;
      ownership: 'created' | 'adopted';
      meta?: unknown;
    }>;
    addresses?: { v4?: string; v6?: string };
    status?: string;
    failure?: { step: string; code?: string; status?: number; detail?: string };
    waiting?: { step: string; code: string } | null;
  },
) {
  await ctx.runMutation(internal.edges.settleOp, { edgeId, opId, ...patch });
}

async function phaseVerifying(ctx: ActionCtx, c: Ctx) {
  const { rotation: r, cfg, toEdge: edge, origin } = c;
  const sv = r.stepVersion;
  if (!edge) {
    await advanceCall(ctx, r._id, sv, { type: 'fail', code: 'edge_missing', rollback: false });
    return;
  }
  if (edge.managed && edge.accountId) {
    let desc: EdgeDescription;
    try {
      desc = await ctx.runAction(internal.edgeProviderOps.describe, {
        accountId: edge.accountId,
        ledger: { steps: edge.steps, resources: edge.resources },
        edgeId: edge._id,
      });
    } catch (err) {
      const { code, detail } = errCode(err);
      if (r.pollAttempts + 1 >= EDGE_PLUMBING.verifyAttempts) {
        await advanceCall(ctx, r._id, sv, {
          type: 'fail',
          code: 'verify_timeout',
          detail: `${code} ${detail}`.trim(),
          rollback: false,
        });
        return;
      }
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: EDGE_PLUMBING.pollMs,
        detail: `describe failed: ${code}`,
        countPoll: true,
      });
      return;
    }
    await ctx.runMutation(internal.edges.recordDescribe, {
      edgeId: edge._id,
      state: desc.state,
      addresses: desc.addresses,
      health: desc.health,
      resources: desc.resources,
      readiness: desc.readiness,
      ...(desc.edgePort !== undefined ? { edgePort: desc.edgePort } : {}),
    });
    if (desc.state === 'gone' || desc.state === 'error') {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: `provider_${desc.state}`,
        detail: desc.code,
        rollback: false,
      });
      return;
    }
    // The address to verify is the one this LAYER publishes: an L7 front has a
    // hostname and no IPv4 of its own.
    const merged = {
      v4: desc.addresses.v4 ?? edge.addresses.v4,
      v6: desc.addresses.v6 ?? edge.addresses.v6,
      hostname: desc.addresses.hostname ?? edge.addresses.hostname,
    };
    const publishAddress = publishAddressOf({ layer: edge.layer, addresses: merged });
    // A provider without member health never answers `online`: `unknown` is enough from it.
    const healthy = providerHealthSatisfies(edge.provider, desc.health, cfg.requireProviderHealth);
    if (!(desc.state === 'active' && publishAddress && healthy)) {
      if (r.pollAttempts + 1 >= EDGE_PLUMBING.verifyAttempts) {
        await advanceCall(ctx, r._id, sv, {
          type: 'fail',
          code: 'verify_timeout',
          detail: `state=${desc.state} health=${desc.health}`,
          rollback: false,
        });
        return;
      }
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: EDGE_PLUMBING.pollMs,
        detail: `waiting: state=${desc.state} health=${desc.health}`,
        countPoll: true,
      });
      return;
    }
    // Whatever the layer, what members would be sent to must not be the node
    // itself: publishing that would hand every subscriber the origin.
    if (sameAddress(publishAddress, origin.originAddress)) {
      await advanceCall(ctx, r._id, sv, { type: 'fail', code: 'edge_is_origin', rollback: false });
      return;
    }
    // An L7 front answers DNS and serves a certificate long before it carries
    // the transport: provider readiness is not publishability. Require an
    // authenticated end-to-end session through the deployed transport and,
    // for a replacement the detector asked for, evidence from the countries
    // that reported the block.
    if ((edge.layer ?? 'l4') === 'l7') {
      const gate = await l7VerifyGate(ctx, c, edge);
      if (gate.kind === 'fail') {
        await advanceCall(ctx, r._id, sv, {
          type: 'fail',
          code: gate.code,
          detail: gate.detail,
          rollback: false,
        });
        return;
      }
      if (gate.kind === 'wait') {
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: EDGE_PLUMBING.pollMs,
          detail: gate.detail,
          countPoll: true,
        });
        return;
      }
    }
  } else if (!hasPublishableAddress(edge)) {
    await advanceCall(ctx, r._id, sv, { type: 'fail', code: 'no_address', rollback: false });
    return;
  }
  // FCP's own client check: a replacement made (or an untested spare taken) in
  // an assigned location is proven by real clients before it is published.
  if ((edge.layer ?? 'l4') !== 'l7' && r.clientCheckGate) {
    const gate = await clientGate(ctx, c, edge);
    if (gate.kind === 'fail') {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: gate.code,
        detail: gate.detail,
        rollback: false,
      });
      return;
    }
    if (gate.kind === 'wait') {
      // Bounded by the gate's own attempts and clock, not the describe polls.
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: CLIENT_GATE.retryMs,
        detail: gate.detail,
      });
      return;
    }
  }
  // Per-country checks: an L4 address gets its first round from every checked
  // country before it goes out (the L7 geo gate above is its own rule). A
  // provision that only makes a spare does not wait: spares are checked on
  // their own schedule, and a setup run waits for its own round.
  const publishes = r.kind !== 'provision' || r.publishOnDone === true;
  if ((edge.layer ?? 'l4') !== 'l7' && publishes) {
    const gate = await countryGate(ctx, c, edge);
    if (gate.kind === 'fail') {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: gate.code,
        detail: gate.detail,
        rollback: false,
      });
      return;
    }
    if (gate.kind === 'wait') {
      // Bounded by its own clock (`edge.country.preUseWaitMinutes`), not the poll budget.
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: EDGE_PLUMBING.pollMs,
        detail: gate.detail,
      });
      return;
    }
  }
  await advanceCall(ctx, r._id, sv, { type: 'verified' });
}

/** FCP's own client check in `verifying`: attempts, their spacing, and how long "could not check" may last. */
const CLIENT_GATE = { attempts: 3, retryMs: 30_000, clockMs: 15 * 60_000 } as const;
/** The one new address tried (`tryOne`) waits at least this long for its round, whatever the setting. */
const TRY_ONE_MIN_WAIT_MS = 15 * 60_000;
/** After a replacement failed the check: the next automatic try waits this long. */
export const CLIENT_CHECK_FAIL_COOLDOWN_MS = 60 * 60_000;

/**
 * The client gate (docs/edges.md § "Replacing a blocked address without a
 * spare"). The check runs against the address members use now as the control
 * (the replace's target), and a pass in an assigned location confirms the new
 * address (`edges.verification`, method `client_check`), which is what the
 * publication gate then reads. A verdict that the address does not work is
 * tried three times, 30 s apart, then fails the run (`client_check_failed`):
 * the new address is destroyed like every failed run's. "Could not check" (the
 * service down or busy, no test link) waits up to 15 minutes; then a NEW
 * address goes on as today (it ends an untested spare, never published) and a
 * spare taken for the replace fails the run (`client_check_unavailable`). A
 * check that passed but could not confirm (the location is no longer assigned,
 * the switch went off) is the same fallback.
 */
async function clientGate(ctx: ActionCtx, c: Ctx, edge: Edge): Promise<VerifyGate> {
  const { rotation: r } = c;
  const g = r.clientCheckGate!;
  // Passed already in this run (the country wait comes back through
  // `verifying` every poll): the confirmation that pass wrote is what the
  // publication gate reads, so while it still describes the address the check
  // is not run again. A changed address or listener runs it again.
  if (
    (g.lastCode === 'passed' || g.lastCode === 'passed_with_refusals') &&
    (await ctx.runQuery(internal.edgeClientCheck.confirmationCurrent, { edgeId: edge._id }))
  )
    return { kind: 'ok' };
  const now = Date.now();
  const since = g.since ?? now;
  const out = await runClientCheck(ctx, {
    edgeId: edge._id,
    by: 'system',
    ...(r.targetEdgeId ? { controlEdgeId: r.targetEdgeId } : {}),
  });
  const note = (patch: { attempts?: number; lastCode: string }) =>
    ctx.runMutation(internal.edgeRotations.recordClientGate, {
      rotationId: r._id,
      stepVersion: r.stepVersion,
      attempts: patch.attempts ?? g.attempts,
      since,
      lastCode: patch.lastCode,
    });
  const fallBack = (code: string): VerifyGate =>
    r.viaStandby ? { kind: 'fail', code, detail: g.lastCode } : { kind: 'ok' };
  if (!out.checked) {
    await note({ lastCode: out.code });
    if (now - since >= CLIENT_GATE.clockMs) return fallBack('client_check_unavailable');
    return { kind: 'wait', detail: `client check could not run: ${out.code}` };
  }
  if (out.ok) {
    await note({ lastCode: out.verdict });
    return out.confirmed ? { kind: 'ok' } : fallBack('client_check_unconfirmed');
  }
  const attempts = g.attempts + 1;
  await note({ attempts, lastCode: out.verdict });
  const engines = out.engines.map((e) => `${e.engine}:${e.code}`).join(' ');
  if (attempts < CLIENT_GATE.attempts)
    return { kind: 'wait', detail: `client check ${out.verdict} (${engines}), try ${attempts}` };
  return { kind: 'fail', code: 'client_check_failed', detail: `${out.verdict}: ${engines}` };
}

/**
 * The country wait of an L4 address (edgeCountry.ts `preUse`, docs/edges.md
 * "Countries: checks and delivery"): its first round from every checked
 * country is requested once and waited for at most `preUseWaitMinutes`; an
 * unknown answer never holds the run. A DETECTOR replacement whose round finds
 * it blocked in one of the countries that triggered the replacement fails
 * (`replacement_blocked`): it would not help the members it is for. The one new
 * address tried when every address is blocked alike (`tryOne`) must also be
 * proven in one of them, so without an answer it fails instead of going out.
 */
async function countryGate(ctx: ActionCtx, c: Ctx, edge: Edge): Promise<VerifyGate> {
  const { rotation: r } = c;
  const since = r.provisionedAt ?? r.startedAt;
  const pu = await ctx.runQuery(internal.edgeCountry.preUse, { edgeId: edge._id, since });
  // The one new address tried must be SHOWN to work: no answer publishes nothing.
  const affected = r.affectedCountries ?? [];
  const untested = (detail: string): VerifyGate =>
    r.tryOne ? { kind: 'fail', code: 'qualification_inconclusive', detail } : { kind: 'ok' };
  if (!pu.enabled) return untested('checks from each country are off');
  const waitMs = r.tryOne ? Math.max(pu.waitMs, TRY_ONE_MIN_WAIT_MS) : pu.waitMs;
  const now = Date.now();
  if (pu.state === 'none') {
    if (now - since >= waitMs) return untested('no round ran');
    try {
      await ctx.runMutation(internal.probes.requestProbes, {
        target: { kind: 'edge', ref: edge._id as string },
        trigger: 'qualification',
      });
    } catch (err) {
      // A budget refusal is not a verdict; the next poll tries again until the wait is over.
      return { kind: 'wait', detail: `country round request: ${errCode(err).code}` };
    }
    return { kind: 'wait', detail: 'awaiting the first round from every checked country' };
  }
  if (pu.state === 'open' && now - (pu.requestedAt ?? since) < waitMs)
    return { kind: 'wait', detail: 'awaiting the first round from every checked country' };
  if (r.trigger === 'detector') {
    const hit = affected.filter((x) => pu.blockedIn.includes(x));
    if (hit.length > 0) return { kind: 'fail', code: 'replacement_blocked', detail: hit.join(',') };
  }
  const answers = pu.results.filter((x) => affected.includes(x.country));
  if (r.tryOne && !answers.some((x) => x.result === 'proven'))
    return untested(answers.map((x) => `${x.country}:${x.result}`).join(','));
  return { kind: 'ok' };
}

type VerifyGate =
  | { kind: 'ok' }
  | { kind: 'wait'; detail: string }
  | { kind: 'fail'; code: string; detail?: string };

/**
 * The L7 publishability gate, run inside `verifying` (and once more in
 * `confirming` for its geographic half):
 *
 *  1. the transport proof: one authenticated session through the front,
 *     bounded and run at most once per poll; a throw is a poll failure, not a
 *     verdict;
 *  2. for a DETECTOR-triggered replacement, probes of the new hostname from
 *     every country the evidence named. `reachable` everywhere proceeds; any
 *     `unreachable` fails (`replacement_blocked`, counted against the origin's
 *     same-provider day bound, because a new hostname on the same CDN is often
 *     the same anycast frontend); anything else (timeout, `unknown`, `mixed`)
 *     fails `qualification_inconclusive`. An unknown result is never a success.
 *
 * A manual publish may waive ONLY step 2 with an audited `forceGeoEvidence`.
 */
async function l7VerifyGate(ctx: ActionCtx, c: Ctx, edge: Edge): Promise<VerifyGate> {
  const { rotation: r } = c;
  try {
    await ctx.runAction(internal.frontQualifyOps.run, { edgeId: edge._id });
  } catch (err) {
    // The session could not be RUN (the action threw): that is a poll failure,
    // never a verdict about the front.
    const { code, detail } = errCode(err);
    if (r.pollAttempts + 1 >= EDGE_PLUMBING.verifyAttempts)
      return {
        kind: 'fail',
        code: 'front_qualification_failed',
        detail: `${code} ${detail}`.trim(),
      };
    return { kind: 'wait', detail: `front qualification threw: ${code}` };
  }
  const state = await ctx.runQuery(internal.edgeRotations.l7GateState, {
    rotationId: r._id,
    edgeId: edge._id,
  });
  if (!state) return { kind: 'fail', code: 'edge_missing' };
  if (!state.qualified) {
    if (r.pollAttempts + 1 >= EDGE_PLUMBING.verifyAttempts)
      return {
        kind: 'fail',
        code: 'front_unqualified',
        detail: state.qualificationCode ?? undefined,
      };
    return { kind: 'wait', detail: `front not qualified: ${state.qualificationCode ?? 'pending'}` };
  }
  if (!state.needsGeoEvidence) return { kind: 'ok' };
  return geoEvidenceGate(ctx, c, edge, state.affectedCountries);
}

/** The affected-country half, shared by `verifying` and the `confirming` re-check. */
async function geoEvidenceGate(
  ctx: ActionCtx,
  c: Ctx,
  edge: Edge,
  countries: readonly string[],
): Promise<VerifyGate> {
  const { rotation: r } = c;
  if (countries.length === 0)
    // The detector named no country: there is nothing to prove reachable, and
    // an empty proof is not a proof.
    return { kind: 'fail', code: 'qualification_inconclusive', detail: 'no affected country' };
  const verdicts = await ctx.runQuery(internal.edgeRotations.edgeReachability, {
    edgeId: edge._id,
    countries: [...countries],
  });
  if (verdicts.some((v) => v.verdict === 'unreachable')) {
    await ctx.runMutation(internal.edgeRotations.countL7Replacement, { rotationId: r._id });
    return {
      kind: 'fail',
      code: 'replacement_blocked',
      detail: verdicts
        .filter((v) => v.verdict === 'unreachable')
        .map((v) => v.country)
        .join(','),
    };
  }
  if (verdicts.every((v) => v.verdict === 'reachable')) return { kind: 'ok' };
  // Still waiting: request the round once, then poll until the timeout.
  const waitedMs = Date.now() - (r.provisionedAt ?? r.startedAt);
  if (waitedMs > EDGE_PLUMBING.l7QualifyTimeoutMs)
    return {
      kind: 'fail',
      code: 'qualification_inconclusive',
      detail: verdicts.map((v) => `${v.country}:${v.verdict}`).join(','),
    };
  // Nothing measured, or nothing measured RECENTLY: a verdict older than the
  // freshness window is not evidence about this hostname now, so the round is
  // requested and the gate waits for it rather than passing on a stale
  // `reachable` (which is exactly how a blocked replacement would slip out).
  if (verdicts.every((v) => v.verdict === 'absent' || v.verdict === 'stale')) {
    try {
      await ctx.runMutation(internal.probes.requestProbes, {
        target: { kind: 'edge', ref: edge._id as string },
        trigger: 'qualification',
      });
    } catch (err) {
      // A budget refusal is not a verdict either; the next poll retries.
      const { code } = errCode(err);
      return { kind: 'wait', detail: `probe request: ${code}` };
    }
  }
  return { kind: 'wait', detail: 'awaiting affected-country evidence' };
}

async function listHosts(ctx: ActionCtx, origin: Origin): Promise<BackendHost[]> {
  return ctx.runAction(internal.backends.listHosts, { backendServerId: panelServerId(origin) });
}

/**
 * The FULL Host tuple the flip must land: address, port, SNI and Host header,
 * from the single source `hostTargetFor`. Writing only address/port would leave
 * a stale name behind whenever the layer changes (an L4 IP front replaced by an
 * L7 hostname front or back), so members would present the previous layer's SNI
 * to the new one. `null` in the tuple means CLEAR the field.
 */
function flipTargetFor(edge: Edge, listener: Doc<'relayListeners'> | null): HostTarget | null {
  if (!listener) return null;
  const selectedSni = hostSniOf(listener);
  return hostTargetFor(
    {
      layer: edge.layer,
      addresses: edge.addresses,
      edgePort: edge.listeners[0]?.edgePort ?? 443,
    },
    protoOf(listener),
    selectedSni,
  );
}

function protoOf(l: ListenerProto): ListenerProto {
  return { protocol: l.protocol, streamTransport: l.streamTransport, security: l.security };
}

/** The backend behind an origin whose Hosts FCP manages (a backend-node origin). */
function panelServerId(origin: Origin): Id<'backendServers'> {
  if (!origin.backendServerId) throw new Error('origin has no backend');
  return origin.backendServerId;
}

async function phaseHostFlip(ctx: ActionCtx, c: Ctx) {
  const { rotation: r, toEdge: edge, origin, listener: slot } = c;
  const sv = r.stepVersion;
  const poll = EDGE_PLUMBING.pollMs;
  if (!edge || !hasPublishableAddress(edge) || !slot) {
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: 'flip_context_missing',
      rollback: true,
    });
    return;
  }
  if (origin.hostMode !== 'fcp') {
    if (origin.hostMode === 'operator' && r.kind === 'replace' && !r.force) {
      // The flip was decided with FCP-managed Hosts at publish time; an operator
      // took them over since. Replacing the template edge without a Host write
      // would leave the backend pointing at the old edge: roll back rather than
      // "converge".
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: 'hosts_operator_managed',
        detail: 'hostMode changed to operator during the rotation',
        rollback: true,
      });
      return;
    }
    // No backend Host at all (Outline, manual), or the operator writes it.
    await advanceCall(ctx, r._id, sv, { type: 'host_converged', flipped: 0 });
    return;
  }
  const remark = listenerRemark(slot);
  if (!remark) {
    // An address-matched listener has no backend Host to flip.
    await advanceCall(ctx, r._id, sv, { type: 'host_converged', flipped: 0 });
    return;
  }
  let hosts: BackendHost[];
  try {
    hosts = await listHosts(ctx, origin);
  } catch (err) {
    const { code, detail } = errCode(err);
    if (r.flipAttempts + 1 > EDGE_PLUMBING.maxFlipAttempts) {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: 'panel_unreachable',
        detail: `${code} ${detail}`.trim(),
        rollback: true,
      });
      return;
    }
    // Count the attempt through a claim-free progress; the cap is enforced above.
    await ctx.runMutation(internal.edgeRotations.bumpFlipAttempts, {
      rotationId: r._id,
      stepVersion: sv,
      detail: `list hosts failed: ${code}`,
    });
    return;
  }
  const target = flipTargetFor(edge, slot);
  if (!target) {
    // The edge lost the address (or the listener the name) the flip needs.
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: 'flip_context_missing',
      rollback: true,
    });
    return;
  }
  if (!hostPlanCaptured(r)) {
    const matches = matchSlotHosts(
      hosts,
      [{ slotId: slot._id, slotKey: slot.listenerKey, templateHostRemark: remark }],
      origin.originAddress,
    );
    const m = matches[0];
    if (m.duplicates > 0) {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: 'host_duplicates',
        detail: remark,
        rollback: true,
      });
      return;
    }
    if (m.leaks) {
      // The template Host points at the origin itself: writing it would keep the
      // node exposed, and an empty plan would "converge" without a flip. Fail
      // and roll back; the operator repairs the Host by hand.
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: 'host_leaks_origin',
        detail: remark,
        rollback: true,
      });
      return;
    }
    if (!m.host) {
      // No backend Host yet: FCP owns the Hosts, so it CREATES this listener's
      // Host at the target through the Host state machine (persisted intent,
      // discovery after an uncertain outcome; convex/hostOps.ts). The plan is
      // then empty: the Host is born at the target, nothing to flip.
      const created = await ctx.runAction(internal.hostOps.ensureListenerHost, {
        listenerId: slot._id,
        target: {
          address: target.address,
          port: target.port,
          sni: target.sni ?? null,
          host: target.host ?? null,
        },
      });
      if (created.state !== 'present') {
        if (created.state === 'ambiguous' || created.state === 'failed') {
          await advanceCall(ctx, r._id, sv, {
            type: 'fail',
            code: created.state === 'ambiguous' ? 'host_ambiguous' : 'host_create_failed',
            detail: created.detail,
            rollback: true,
          });
          return;
        }
        // creating / unresolved: wait for discovery to settle it.
        await advanceCall(ctx, r._id, sv, {
          type: 'progress',
          delayMs: poll,
          detail: `host ${created.state}`,
        });
        return;
      }
      await ctx.runMutation(internal.edgeRotations.setHostPlan, {
        rotationId: r._id,
        stepVersion: sv,
        hostPlan: [],
        listenerId: slot._id,
        templateHostUuid: created.uuid ?? null,
      });
      return;
    }
    // Already at the target (e.g. a re-kick after the write landed) still goes through the plan.
    await ctx.runMutation(internal.edgeRotations.setHostPlan, {
      rotationId: r._id,
      stepVersion: sv,
      hostPlan: planFromMatches(matches).map((e) => ({ ...e, listenerKey: slot.listenerKey })),
      listenerId: slot._id,
      templateHostUuid: m.host.uuid,
    });
    return;
  }
  if (r.hostPlan.length === 0) {
    await advanceCall(ctx, r._id, sv, { type: 'host_converged', flipped: 0 });
    return;
  }
  const diff = diffHosts(hosts, r.hostPlan, target);
  if (diff.hostsChanged) {
    await advanceCall(ctx, r._id, sv, {
      type: 'fail',
      code: 'hosts_changed',
      detail: `${diff.missing.length} missing, ${diff.changedInbound.length} rebound`,
      rollback: true,
    });
    return;
  }
  if (diff.converged) {
    await advanceCall(ctx, r._id, sv, {
      type: 'host_converged',
      flipped: r.hostPlan.length,
      target,
    });
    return;
  }
  const entry = diff.needsWrite[0];
  const cl = await ctx.runMutation(internal.edgeRotations.claimHostOp, {
    rotationId: r._id,
    stepVersion: sv,
    hostUuid: entry.uuid,
    direction: 'forward',
  });
  if (!cl.ok) {
    if (cl.code === 'max_attempts') {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: 'flip_attempts_exhausted',
        rollback: true,
      });
      return;
    }
    if (cl.code === 'op_busy')
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: poll,
        detail: 'host op busy',
      });
    return;
  }
  try {
    await ctx.runAction(internal.backends.updateAddress, {
      backendServerId: panelServerId(origin),
      uuid: entry.uuid,
      address: target.address,
      port: target.port,
      // Undefined stays undefined (leave the field); null clears it.
      ...(target.sni !== undefined ? { sni: target.sni } : {}),
      ...(target.host !== undefined ? { host: target.host } : {}),
      // A Host created before it carried its security layer is brought in line.
      ...hostSecurityLayer(slot),
    });
    await ctx.runMutation(internal.edgeRotations.settleHostOp, {
      rotationId: r._id,
      opId: cl.opId,
      ok: true,
    });
  } catch (err) {
    const { code, detail } = errCode(err);
    await ctx.runMutation(internal.edgeRotations.settleHostOp, {
      rotationId: r._id,
      opId: cl.opId,
      ok: false,
      detail: `${code} ${detail}`.trim(),
    });
  }
  // Re-observe on the next pass (claimHostOp bumped the stepVersion? no: it did not; advance does).
  await advanceCall(ctx, r._id, sv, { type: 'progress', delayMs: 0 });
}

/** A backend-unreachable pass during a flip: count it against the cap and retry after a poll. */
export const bumpFlipAttempts = internalMutation({
  args: { rotationId: v.id('edgeRotations'), stepVersion: v.number(), detail: v.string() },
  handler: async (ctx, { rotationId, stepVersion, detail }) => {
    const r = await guard(ctx, rotationId, stepVersion);
    if (!r) return null;
    const now = Date.now();
    const field =
      r.phase === 'rolling_back'
        ? { rollbackAttempts: r.rollbackAttempts + 1 }
        : { flipAttempts: r.flipAttempts + 1 };
    await ctx.db.patch(rotationId, {
      ...field,
      stepVersion: stepVersion + 1,
      events: appendEvent(r.events, { at: now, level: 'warn', code: 'panel_unreachable', detail }),
      updatedAt: now,
    });
    await scheduleStep(ctx, rotationId, EDGE_PLUMBING.pollMs);
    return null;
  },
});

async function phaseConfirming(ctx: ActionCtx, c: Ctx) {
  const { rotation: r, toEdge: edge, origin, listener } = c;
  const sv = r.stepVersion;
  // The affected countries are asked ONCE MORE after the flip: the front is now
  // the one members actually receive, so a block that only shows up under real
  // traffic still rolls the rotation back instead of standing.
  if (edge && (edge.layer ?? 'l4') === 'l7') {
    const state = await ctx.runQuery(internal.edgeRotations.l7GateState, {
      rotationId: r._id,
      edgeId: edge._id,
    });
    if (state?.needsGeoEvidence && state.affectedCountries.length > 0) {
      const verdicts = await ctx.runQuery(internal.edgeRotations.edgeReachability, {
        edgeId: edge._id,
        countries: state.affectedCountries,
      });
      if (verdicts.some((v) => v.verdict === 'unreachable')) {
        await advanceCall(ctx, r._id, sv, {
          type: 'fail',
          code: 'replacement_blocked',
          detail: verdicts
            .filter((v) => v.verdict === 'unreachable')
            .map((v) => v.country)
            .join(','),
          rollback: true,
        });
        return;
      }
    }
  }
  const confirmTarget = edge ? flipTargetFor(edge, listener) : null;
  if (r.hostPlan.length === 0 || !confirmTarget) {
    await advanceCall(ctx, r._id, sv, { type: 'confirmed' });
    return;
  }
  let hosts: BackendHost[];
  try {
    hosts = await listHosts(ctx, origin);
  } catch (err) {
    // The backend is down after the Host write: bounded like the flip itself.
    // Past the cap the rotation rolls back (itself bounded → quarantine).
    const { code, detail } = errCode(err);
    if (r.flipAttempts + 1 > EDGE_PLUMBING.maxFlipAttempts) {
      await advanceCall(ctx, r._id, sv, {
        type: 'fail',
        code: 'panel_unreachable',
        detail: `confirm: ${code} ${detail}`.trim(),
        rollback: true,
      });
      return;
    }
    await ctx.runMutation(internal.edgeRotations.bumpFlipAttempts, {
      rotationId: r._id,
      stepVersion: sv,
      detail: `confirm: list hosts failed: ${code}`,
    });
    return;
  }
  const diff = diffHosts(hosts, r.hostPlan, confirmTarget);
  if (diff.hostsChanged) {
    await advanceCall(ctx, r._id, sv, { type: 'fail', code: 'hosts_changed', rollback: true });
    return;
  }
  if (!diff.converged) {
    await advanceCall(ctx, r._id, sv, { type: 'reflip' });
    return;
  }
  await advanceCall(ctx, r._id, sv, { type: 'confirmed' });
}

async function phaseRollingBack(ctx: ActionCtx, c: Ctx) {
  const { rotation: r, origin } = c;
  const sv = r.stepVersion;
  const poll = EDGE_PLUMBING.pollMs;
  await ctx.runMutation(internal.edgeRotations.applyRollbackBinding, { rotationId: r._id });
  if (r.hostPlan.length === 0 || !forwardWriteAttempted(r)) {
    // No forward Host write was ever claimed: the DB restore is the whole
    // rollback. (A claimed write whose settle was lost is NOT a shortcut: the
    // backend may hold the new address, so it is re-observed below.)
    await advanceCall(ctx, r._id, sv, { type: 'rolled_back' });
    return;
  }
  let hosts: BackendHost[];
  try {
    hosts = await listHosts(ctx, origin);
  } catch (err) {
    const { code, detail } = errCode(err);
    if (r.rollbackAttempts + 1 > EDGE_PLUMBING.maxRollbackAttempts) {
      await advanceCall(ctx, r._id, sv, {
        type: 'quarantine',
        reason: `panel unreachable during rollback: ${code} ${detail}`.trim(),
      });
      return;
    }
    await ctx.runMutation(internal.edgeRotations.bumpFlipAttempts, {
      rotationId: r._id,
      stepVersion: sv,
      detail: `rollback: list hosts failed: ${code}`,
    });
    return;
  }
  // Drift is judged by the SAME predicate the flip uses (`diffHosts`), entry by
  // entry: the inline check here used to accept a planned Host that had LOST its
  // transport binding (`h.transport` null), which the flip treats as drift, so a
  // rollback could keep writing to a Host the role had detached.
  let pendingEntry: Rotation['hostPlan'][number] | null = null;
  for (const p of r.hostPlan) {
    const want = rollbackTargetFor(p);
    const d = diffHosts(hosts, [p], want);
    if (d.hostsChanged) {
      await advanceCall(ctx, r._id, sv, {
        type: 'quarantine',
        reason: 'a planned Host vanished or was rebound during rollback',
      });
      return;
    }
    if (d.needsWrite.length > 0) {
      pendingEntry = p;
      break;
    }
  }
  if (!pendingEntry) {
    await advanceCall(ctx, r._id, sv, { type: 'rolled_back' });
    return;
  }
  const rollbackTarget = rollbackTargetFor(pendingEntry);
  const cl = await ctx.runMutation(internal.edgeRotations.claimHostOp, {
    rotationId: r._id,
    stepVersion: sv,
    hostUuid: pendingEntry.uuid,
    direction: 'rollback',
  });
  if (!cl.ok) {
    if (cl.code === 'max_attempts') {
      await advanceCall(ctx, r._id, sv, {
        type: 'quarantine',
        reason: 'rollback attempts exhausted',
      });
      return;
    }
    if (cl.code === 'op_busy')
      await advanceCall(ctx, r._id, sv, {
        type: 'progress',
        delayMs: poll,
        detail: 'host op busy',
      });
    return;
  }
  try {
    await ctx.runAction(internal.backends.updateAddress, {
      backendServerId: panelServerId(origin),
      uuid: pendingEntry.uuid,
      address: rollbackTarget.address,
      port: rollbackTarget.port,
      // A legacy plan leaves these undefined: its historical SNI/Host are
      // UNKNOWN, and unknown must never be written back as "clear".
      ...(rollbackTarget.sni !== undefined ? { sni: rollbackTarget.sni } : {}),
      ...(rollbackTarget.host !== undefined ? { host: rollbackTarget.host } : {}),
    });
    await ctx.runMutation(internal.edgeRotations.settleHostOp, {
      rotationId: r._id,
      opId: cl.opId,
      ok: true,
    });
  } catch (err) {
    const { code, detail } = errCode(err);
    await ctx.runMutation(internal.edgeRotations.settleHostOp, {
      rotationId: r._id,
      opId: cl.opId,
      ok: false,
      detail: `${code} ${detail}`.trim(),
    });
  }
  await advanceCall(ctx, r._id, sv, { type: 'progress', delayMs: 0 });
}
