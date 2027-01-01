/**
 * Pure helpers for the rotation machine (convex/edgeRotations.ts): phase
 * bookkeeping, the weighted progress bar, the bounded live log, and the
 * selection rules (compatible standby first, then a trusted location of an
 * account with capacity + budget).
 */

import { protocolUsesSni, type ListenerProto } from './protocols';
import {
  edgeLayerOf,
  frontsAllowed,
  protocolCarriedBy,
  providerHealthSatisfies,
  type EdgeLayer,
  type FrontingAccount,
} from './providers/capabilities';
import type { EdgeProviderId } from '../edgeProviderIds';
import { costTieKeys } from './costTies';
import { frontHostAccepted, type OriginTransport } from './layers';
export const ROTATION_PHASES = [
  'select',
  'provisioning',
  'verifying',
  'publishing',
  'host_flipping',
  'confirming',
  'finalizing',
  'rolling_back',
  'done',
  'failed',
  'rolled_back',
  'quarantined',
  'cancelled',
] as const;
export type RotationPhase = (typeof ROTATION_PHASES)[number];

export const TERMINAL_PHASES: readonly RotationPhase[] = [
  'done',
  'failed',
  'rolled_back',
  'quarantined',
  'cancelled',
];
export function isTerminalPhase(p: string): boolean {
  return (TERMINAL_PHASES as readonly string[]).includes(p);
}

/** Phases during which a cancel simply stops the run (nothing published yet). */
export const CANCELLABLE_PHASES: readonly RotationPhase[] = ['select', 'provisioning', 'verifying'];
/** Phases during which a cancel means "roll back what was published". */
export const ROLLBACK_ON_CANCEL_PHASES: readonly RotationPhase[] = ['publishing', 'host_flipping'];

export interface RotationEvent {
  at: number;
  level: 'info' | 'warn' | 'error';
  code: string;
  detail?: string;
}
export const MAX_EVENTS = 60;
/** Longest event detail kept: room for a provider's redacted answer (600) and its step. */
export const MAX_EVENT_DETAIL_CHARS = 800;

export function appendEvent(events: readonly RotationEvent[], ev: RotationEvent): RotationEvent[] {
  const out = [...events, { ...ev, detail: ev.detail?.slice(0, MAX_EVENT_DETAIL_CHARS) }];
  return out.length > MAX_EVENTS ? out.slice(out.length - MAX_EVENTS) : out;
}

/**
 * An event detail with the provider's own answer on a refused create appended
 * (already redacted and scrubbed of the edge's names by edgeProviderOps).
 */
export function withProviderAnswer(detail: string, answer: string | undefined): string {
  return answer ? `${detail}${PROVIDER_ANSWERED}${answer}` : detail;
}

const PROVIDER_ANSWERED = '. The provider answered: ';

/**
 * A refusal in words: the HTTP status, then what the provider said, or that it
 * said nothing (the status is then all there is to go on). Undefined for a
 * refusal FCP made itself (no status) or an answer that was no refusal,
 * unless it has words.
 */
export function refusalWords(
  status: number | undefined,
  detail: string | undefined,
): string | undefined {
  if (status === undefined || status < 400) return detail;
  return detail ? `HTTP ${status}: ${detail}` : `HTTP ${status}, with no explanation`;
}

/**
 * Whether a refused create may pass by itself although its status is a
 * client error: a 401 is about the credential, never about what was asked,
 * and a provider whose sign-in service falters answers one to a good token;
 * a 403 that gives no reason is a gateway's as often as the API's. Neither
 * built anything, so the same step may simply be sent again.
 */
export function refusalMayPass(out: { httpStatus?: number; detail?: string }): boolean {
  return out.httpStatus === 401 || (out.httpStatus === 403 && !out.detail);
}

/** Waits before a refusal that may pass is tried again (about five minutes in all). */
export const PASSING_REFUSAL_DELAYS_MS: readonly number[] = [30_000, 90_000, 180_000];

/** A run that ended on a 401: the provider took none of FCP's tries to sign in. */
export const CREATE_UNAUTHORIZED = 'create_unauthorized';
/** The longest provider answer a failure's words carry (an attention row, an audit row). */
export const PROVIDER_ANSWER_MAX = 200;

/**
 * The provider's own (redacted, scrubbed) answer behind a run that failed: the
 * newest event of THIS run that carried one (`withProviderAnswer`), else the
 * one kept on the edge this run created (`createdFailure`: pass it only for
 * that edge, `createdEdgeIdOf`; a standby's kept answer is from an earlier run
 * and says nothing about this one). Null when the provider said nothing.
 */
export function providerAnswerOf(
  events: readonly { detail?: string | null }[],
  createdFailure: { detail?: string } | null | undefined,
): string | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const d = events[i]!.detail ?? '';
    const at = d.lastIndexOf(PROVIDER_ANSWERED);
    if (at >= 0) {
      const answer = d.slice(at + PROVIDER_ANSWERED.length).trim();
      if (answer) return answer.slice(0, PROVIDER_ANSWER_MAX);
    }
  }
  const kept = createdFailure?.detail?.trim();
  return kept ? kept.slice(0, PROVIDER_ANSWER_MAX) : null;
}

/**
 * The new edge a rotation created (never a pre-existing standby or a publish
 * target), from the row (`createdEdgeId` / `viaStandby`); rows from before
 * those fields fall back to the event log.
 */
export function createdEdgeIdOf<T>(r: {
  kind: string;
  createdEdgeId?: T;
  viaStandby?: boolean;
  toEdgeId?: T;
  events: readonly { code: string }[];
}): T | null {
  if (r.createdEdgeId) return r.createdEdgeId;
  if (r.viaStandby !== undefined) return r.viaStandby ? null : (r.toEdgeId ?? null);
  if (!r.toEdgeId) return null;
  if (r.kind === 'publish') return null;
  return r.events.some((e) => e.code === 'selected_standby') ? null : r.toEdgeId;
}

/**
 * A provision meant to stay a spare: not put in use when done, and no guided
 * setup run's candidate (the run puts those in use at go-live).
 */
export function isSpareProvision(r: {
  kind: string;
  publishOnDone?: boolean;
  setupRun?: unknown;
}): boolean {
  return r.kind === 'provision' && r.publishOnDone !== true && !r.setupRun;
}

/**
 * An operator's provision may go to a location that is not trusted yet only
 * when it names that location and asks for a spare that waits unpublished:
 * the first tested address there is what trusts it. Nothing else waives trust
 * (automatic work never does). The provision route and its preflight both ask
 * this, so the dry run and the start agree.
 */
export function namedSpareWaivesTrust(r: { locationId?: unknown; publish?: unknown }): boolean {
  return !!r.locationId && r.publish === false;
}

/** What an edge records about why it stopped (`edges.failure`). */
export interface EdgeFailure {
  step: string;
  code?: string;
  status?: number;
  /** The provider's redacted answer on the refusal (admin display only). */
  detail?: string;
}

/**
 * An edge's next failure. One that brings no provider answer of its own keeps
 * the last one the edge recorded: a create the provider refused until its
 * retries ran out ends on `step_retries_exhausted`, and the refusal is still
 * the reason the operator needs to read.
 */
export function nextFailure(prev: EdgeFailure | undefined, next: EdgeFailure): EdgeFailure {
  return next.detail || !prev?.detail ? next : { ...next, detail: prev.detail };
}

// --- progress ---------------------------------------------------------------------------

/** Weighted phase budget (percent). Provisioning is split evenly over the edge steps. */
const WEIGHTS = { select: 5, provisioning: 60, verifying: 15, publishing: 10, host: 10 } as const;

export interface ProgressInput {
  phase: string;
  /** Provisioning ledger states of the new edge, if any. */
  stepStates?: readonly string[];
  /** Whether this rotation includes a template-Host flip at all. */
  needsHostFlip: boolean;
}

export function progressPercent(input: ProgressInput): number {
  const p = input.phase;
  if (p === 'done') return 100;
  if (isTerminalPhase(p)) return 0;
  const hostBudget = input.needsHostFlip ? WEIGHTS.host : 0;
  // Without a flip the remaining weight is re-spread so "publishing" ends at 100.
  const scale = 100 / (100 - (WEIGHTS.host - hostBudget));
  let acc = 0;
  const done = (w: number) => (acc += w);
  if (p === 'select') return 0;
  done(WEIGHTS.select);
  if (p === 'provisioning') {
    const states = input.stepStates ?? [];
    const finished = states.filter((s) => s === 'done').length;
    const frac = states.length === 0 ? 0 : finished / states.length;
    return Math.round((acc + WEIGHTS.provisioning * frac) * scale);
  }
  done(WEIGHTS.provisioning);
  if (p === 'verifying') return Math.round(acc * scale);
  done(WEIGHTS.verifying);
  if (p === 'publishing') return Math.round(acc * scale);
  done(WEIGHTS.publishing);
  if (p === 'host_flipping') return Math.round((acc + hostBudget * 0.5) * scale);
  if (p === 'confirming') return Math.round((acc + hostBudget * 0.8) * scale);
  if (p === 'finalizing' || p === 'rolling_back')
    return Math.min(99, Math.round((acc + hostBudget) * scale));
  return 0;
}

// --- selection ---------------------------------------------------------------------------

export interface StandbyCandidate {
  id: string;
  slotId: string;
  provider: string | null;
  /** Provisioning account (null for adopted, observe-only edges). */
  accountId?: string | null;
  /** Its location and `<provider>:<placeKey>` (absent for edges without one). */
  locationId?: string | null;
  locationKey?: string | null;
  status: string;
  publication: string;
  health: string;
  /** Has the address of ITS OWN layer's kind (an L7 hostname, an L4 IPv4). */
  hasAddress: boolean;
}

export interface StandbyPickOptions {
  /**
   * The failure domain to move away from (a replace's target): another
   * provider first, then another location, then anything.
   */
  avoid?: { provider: string | null; locationKey: string | null } | null;
  /** Locations automatic work may not use (cooling, outside the node's set). */
  skipLocations?: ReadonlySet<string>;
  /** An explicit spare: that one or nothing. */
  spareEdgeId?: string | null;
}

/**
 * A compatible standby: active + unpublished, on the SAME slot (same profile,
 * same transport), with a publishable address, and from the profile's account when
 * the profile is account-scoped. With `avoid` (a replace): a provider other
 * than the target's first, then another location, then any; otherwise a
 * provider not already published.
 */
export function pickStandby(
  candidates: readonly StandbyCandidate[],
  slotId: string,
  publishedProviders: readonly string[],
  excludeEdgeId: string | null,
  requireOnline: boolean,
  requiredAccountId: string | null = null,
  opts: StandbyPickOptions = {},
): StandbyCandidate | null {
  const ok = candidates.filter(
    (c) =>
      c.id !== excludeEdgeId &&
      c.slotId === slotId &&
      c.status === 'active' &&
      c.publication === 'unpublished' &&
      c.hasAddress &&
      providerHealthSatisfies(c.provider, c.health, requireOnline) &&
      (!requiredAccountId || !c.accountId || c.accountId === requiredAccountId) &&
      (opts.spareEdgeId ? c.id === opts.spareEdgeId : true) &&
      !(c.locationId && opts.skipLocations?.has(c.locationId) && c.id !== opts.spareEdgeId),
  );
  if (ok.length === 0) return null;
  const avoid = opts.avoid;
  if (avoid) {
    return (
      ok.find((c) => !c.provider || !avoid.provider || c.provider !== avoid.provider) ??
      ok.find((c) => !c.locationKey || !avoid.locationKey || c.locationKey !== avoid.locationKey) ??
      ok[0]!
    );
  }
  const distinct = ok.find((c) => !c.provider || !publishedProviders.includes(c.provider));
  return distinct ?? ok[0]!;
}

/**
 * A pick of the node's provider set as selection ranks it for one listener
 * (docs/edges.md § "Provider sets"): what it would add, then set order, then
 * the fewest live edges.
 */
export interface SetLocationCandidate extends AccountCandidate {
  /** Index in the node's set (the deterministic tie-break). */
  setOrder: number;
  /** Publishing an edge here would lower the coverage deficit. */
  lowersDeficit: boolean;
  /** No edge of this provider is published for the listener yet. */
  providerNew: boolean;
  /** No edge of this location key is published for the listener yet. */
  locationKeyNew: boolean;
  /**
   * An only location covering a contained target's countries (its replacement
   * stays contained): ranked first. Absent = false.
   */
  audienceFit?: boolean;
}

/**
 * Selection with a set: the trusted, usable picks (any pick when the request
 * allows an untrusted location), ranked by what they add: lowers the deficit,
 * a provider not yet published for the listener, a location not yet
 * published, set order, fewest live edges. `onlyLowering`: an automatic fill
 * whose free slots are all held for what the set lacks, where a pick that
 * lowers nothing would only ever be a spare (`pool_reserved` when no trusted
 * pick with room lowers it: the missing location is not trusted yet, or full).
 */
export function pickLocation(
  candidates: readonly SetLocationCandidate[],
  opts: { allowUnqualified?: boolean; onlyLowering?: boolean } = {},
): { ok: true; account: SetLocationCandidate } | { ok: false; code: AccountPickFailure } {
  if (candidates.length === 0) return { ok: false, code: 'no_account_for_provider' };
  const trusted = candidates.filter((a) => opts.allowUnqualified || a.qualified);
  if (trusted.length === 0) return { ok: false, code: 'no_qualified_account' };
  const withRoom = trusted.filter(
    (a) =>
      a.liveEdges < a.maxLiveEdges &&
      (a.locationMaxLiveEdges == null || (a.locationLiveEdges ?? 0) < a.locationMaxLiveEdges) &&
      (a.dailyAllocationBudget === 0 || a.allocationsToday < a.dailyAllocationBudget),
  );
  // Room is judged first, so a full missing location holds the slot too
  // (upkeep then starts nothing) instead of reading as exhausted accounts.
  const usable = (opts.onlyLowering ? withRoom.filter((a) => a.lowersDeficit) : withRoom).sort(
    (a, b) =>
      Number(b.audienceFit ?? false) - Number(a.audienceFit ?? false) ||
      Number(b.lowersDeficit) - Number(a.lowersDeficit) ||
      Number(b.providerNew) - Number(a.providerNew) ||
      Number(b.locationKeyNew) - Number(a.locationKeyNew) ||
      a.setOrder - b.setOrder ||
      a.liveEdges - b.liveEdges,
  );
  if (usable.length === 0)
    return { ok: false, code: opts.onlyLowering ? 'pool_reserved' : 'accounts_exhausted' };
  return { ok: true, account: usable[0]! };
}

/**
 * Whether AUTOMATIC selection may pick an L7 account at all. Until the node
 * role registers the slots' origin transport and the HTTP-transport profiles,
 * and a qualification run has passed, L7 edges are provisioned and published by
 * hand only: an automatic pick could publish a front nobody has proven.
 * A manual operator action is never gated by this.
 */
export function l7SelectionAllowed(cfg: { l7: { autoSelect: boolean } }): boolean {
  return cfg.l7.autoSelect === true;
}

/**
 * Filter provider accounts to the ones that can actually front this slot: the
 * layers the complete client-to-origin chain allows (`slotLayers`), the
 * protocol the provider can carry, the Host its front would send the origin
 * (`frontHostAccepted`), and (for automatic selection) the L7 gate. Reads
 * capabilities, never provider ids.
 */
export function accountsForSlot<T extends FrontingAccount & { provider: string }>(
  accounts: readonly T[],
  opts: {
    layers: readonly EdgeLayer[];
    proto: ListenerProto;
    /** The listener's origin port: an L7 provider may dial a transport on fixed ports only. */
    originPort?: number;
    /** false = automatic selection with the L7 gate off: L7 accounts are excluded. */
    allowL7: boolean;
    /**
     * How the origin is dialled: a node that answers only for its own names
     * takes an L7 front only from a provider that can send it that name.
     */
    originTransport?: OriginTransport | null;
    /** The address fronts dial (the origin's): see `originNameServes`. */
    originAddress?: string | null;
  },
): T[] {
  return accounts.filter((a) => {
    const layer = edgeLayerOf(a.provider);
    if (!opts.layers.includes(layer)) return false;
    if (layer === 'l7' && !opts.allowL7) return false;
    // A DNS provider's account set to DNS only (it holds the records of
    // other fronts) is never a candidate, whoever is choosing.
    if (!frontsAllowed(a)) return false;
    if (
      layer === 'l7' &&
      opts.originTransport &&
      !frontHostAccepted(a.provider, opts.originTransport, { originAddress: opts.originAddress })
    )
      return false;
    return protocolCarriedBy(a.provider as EdgeProviderId, opts.proto, opts.originPort);
  });
}

/**
 * One place selection may create an edge in: a LOCATION of an account. `id`
 * is the account (its budget, its live cap, its priority); `qualified` is the
 * location's trust; the location's own cap applies too when it set one.
 */
export interface AccountCandidate {
  id: string;
  locationId: string | null;
  provider: string;
  qualified: boolean;
  priority: number;
  dailyAllocationBudget: number;
  allocationsToday: number;
  maxLiveEdges: number;
  liveEdges: number;
  /** The location's own live-edge cap (null / absent = none) and its live count. */
  locationMaxLiveEdges?: number | null;
  locationLiveEdges?: number;
  /** What one edge here costs a month (lib/edges/pricing.ts; null / absent = not known). */
  monthlyCost?: number | null;
  costCurrency?: string | null;
}

export type AccountPickFailure =
  | 'no_account_for_provider'
  | 'no_qualified_account'
  | 'accounts_exhausted'
  /** Every pick of the node's set that could carry it cools (D6). */
  | 'set_picks_cooling'
  /** What would be picked is a location whose provider just refused a create for this node. */
  | 'locations_refused'
  /**
   * What would be picked is a CDN zone under a base domain every country a
   * detector replacement answers to refuses (lib/edges/probes/baseDomain.ts).
   */
  | 'domain_blocked'
  /** An automatic fill: the free slots are held for a location no trusted pick lowers. */
  | 'pool_reserved';

/**
 * A trusted location of the provider whose account has capacity + budget (and
 * the location room under its own cap); lowest account priority first, then
 * the cheaper edge among those priced in the same currency (`costTieKeys`),
 * then fewest live edges on the account, then in the location.
 */
export function pickAccount(
  accounts: readonly AccountCandidate[],
  provider: string,
): { ok: true; account: AccountCandidate } | { ok: false; code: AccountPickFailure } {
  const ofProvider = accounts.filter((a) => a.provider === provider);
  if (ofProvider.length === 0) return { ok: false, code: 'no_account_for_provider' };
  const qualified = ofProvider.filter((a) => a.qualified);
  if (qualified.length === 0) return { ok: false, code: 'no_qualified_account' };
  // dailyAllocationBudget 0 = unlimited (the same rule `reserveAllocation` applies).
  const usable = qualified.filter(
    (a) =>
      a.liveEdges < a.maxLiveEdges &&
      (a.locationMaxLiveEdges == null || (a.locationLiveEdges ?? 0) < a.locationMaxLiveEdges) &&
      (a.dailyAllocationBudget === 0 || a.allocationsToday < a.dailyAllocationBudget),
  );
  const cost = costTieKeys(usable);
  usable.sort(
    (a, b) =>
      a.priority - b.priority ||
      cost.get(a)! - cost.get(b)! ||
      a.liveEdges - b.liveEdges ||
      (a.locationLiveEdges ?? 0) - (b.locationLiveEdges ?? 0),
  );
  if (usable.length === 0) return { ok: false, code: 'accounts_exhausted' };
  return { ok: true, account: usable[0] };
}

export interface SlotCandidate {
  slotId: string;
  slotKey: string;
  /** What the listener speaks; SNI-presenting listeners need an active server name. */
  proto: ListenerProto;
  /** Provider the slot's profile is bound to ('' = any provider). */
  provider: string;
  deployed: boolean;
  retired: boolean;
  profileEnabled: boolean;
  activeSnis: number;
}

/** A slot is publishable when deployed with an enabled profile that still has a name to present. */
export function slotEligible(s: SlotCandidate): boolean {
  if (!s.deployed || s.retired || !s.profileEnabled) return false;
  return !protocolUsesSni(s.proto) || s.activeSnis > 0;
}

/**
 * Pick the slot for a fresh provision (no target): eligible slots only, then a
 * provider not yet published (when preferred), then the origin's preference,
 * then stable slotKey order.
 */
export function pickSlot(
  slots: readonly SlotCandidate[],
  publishedProviders: readonly string[],
  preferDistinct: boolean,
  providerPreference: string | null,
): SlotCandidate | null {
  const eligible = slots.filter(slotEligible).sort((a, b) => a.slotKey.localeCompare(b.slotKey));
  if (eligible.length === 0) return null;
  if (preferDistinct) {
    // A provider-free slot ('') can always host a distinct provider.
    const fresh = eligible.filter(
      (s) => s.provider === '' || !publishedProviders.includes(s.provider),
    );
    if (fresh.length > 0) {
      return fresh.find((s) => s.provider === providerPreference) ?? fresh[0];
    }
  }
  return eligible.find((s) => s.provider === providerPreference) ?? eligible[0];
}

/**
 * Account pick for a slot that is not bound to one provider: the best qualified
 * account across providers, preferring one not yet published on the origin
 * (when distinct providers are preferred), then the origin's preference.
 */
export function pickAccountAny(
  accounts: readonly AccountCandidate[],
  publishedProviders: readonly string[],
  preferDistinct: boolean,
  providerPreference: string | null,
): { ok: true; account: AccountCandidate } | { ok: false; code: AccountPickFailure } {
  const providers = [...new Set(accounts.map((a) => a.provider))];
  if (providers.length === 0) return { ok: false, code: 'no_account_for_provider' };
  const ranked = [...providers].sort((a, b) => {
    const pa =
      (preferDistinct && publishedProviders.includes(a) ? 2 : 0) +
      (a === providerPreference ? 0 : 1);
    const pb =
      (preferDistinct && publishedProviders.includes(b) ? 2 : 0) +
      (b === providerPreference ? 0 : 1);
    return pa - pb || a.localeCompare(b);
  });
  let failure: AccountPickFailure = 'no_qualified_account';
  for (const p of ranked) {
    const r = pickAccount(accounts, p);
    if (r.ok) return r;
    if (r.code === 'accounts_exhausted') failure = 'accounts_exhausted';
  }
  return { ok: false, code: failure };
}
