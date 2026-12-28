/**
 * Block-detector scoring (pure). One evaluation per origin per tick combines:
 *  - member reports attributed to the origin inside the detector window (a
 *    deduplicated contribution per member per window, `detectorWeight`);
 *  - the node's live user count against its own baseline (a block empties a
 *    node; an outage does too, which is why probes, provider health and the
 *    node's own online bit veto);
 *  - external probe verdicts per published edge (edge-level evidence).
 * Origin-level evidence can only HINT. Edge-level evidence (probes, or members
 * who said which connection failed) is what an automatic rotation needs.
 */
import { edgeTier, steeringAvoids, type DeliveryPath, type PublishedEdge } from './assignment';
import type { EdgeConfig } from '../edgeConfig';
import {
  probeScore as probeScoreOf,
  unreachableCountries,
  type CountryVerdict,
} from './probes/verdict';

export interface WindowReports {
  reports: number;
  /** Σ detectorWeight: deduplicated member contributions. */
  distinctReporters: number;
  countries: Record<string, number>;
  /** Deduplicated (Σ detectorWeight) reports whose member said which connection failed, per edge. */
  byEdge: Record<string, { count: number; countries: Record<string, number> }>;
  /**
   * The window hit the per-evaluation read cap: the counts above are a PREFIX
   * of the real window, so they may under-count reporters and mis-attribute the
   * share per edge. Scores still describe what was read (the operator sees the
   * hint), but nothing automatic acts on a partial window.
   */
  incomplete?: boolean;
}

export interface BaselineSample {
  /** When the sample was taken (epoch ms); drives time-of-day matching. */
  at: number;
  reports: number;
  distinctReporters: number;
  usersOnline: number | null;
}

export interface EdgeProbeState {
  edgeId: string;
  byCountry: Array<
    CountryVerdict & {
      /** Age of THIS country's newest contributing row, ms; absent = use `probeAgeMs`. */
      ageMs?: number;
    }
  >;
  /** The FCP-side probe ('XX'): unreachable = the edge is down for everyone. */
  internalVerdict: Verdict;
  providerHealth: string;
  /**
   * Age of the newest EXTERNAL (country) probe row, ms; null when never probed
   * from any country. The internal probe alone never makes an edge "fresh".
   */
  probeAgeMs: number | null;
}

export type Verdict = CountryVerdict['verdict'];

export interface PrevSuspicion {
  state: 'clear' | 'suspected';
  firstSeenAt: number | null;
  quietEvals: number;
}

export interface EvaluationInput {
  now: number;
  window: WindowReports;
  baseline: BaselineSample[];
  usersOnline: number | null;
  loadStale: boolean;
  /** The backend's online bit for the origin node; null = unknown. false = an outage, never a block. */
  nodeOnline: boolean | null;
  edges: EdgeProbeState[];
  cfg: Pick<EdgeConfig, 'detect' | 'probe'>;
  prev: PrevSuspicion | null;
}

export type HintLevel = 'none' | 'reports' | 'probes' | 'corroborated';

export interface EdgeEvidence {
  edgeId: string;
  source: 'reports' | 'probes';
  countries: string[];
  /**
   * Probe evidence: the countries among `countries` that count by sustained
   * unreachability (never reached from there) rather than a transition.
   */
  neverReached?: string[];
}

export interface Evaluation {
  state: 'clear' | 'suspected';
  hintLevel: HintLevel;
  score: number;
  reportScore: number;
  loadScore: number;
  probeScore: number;
  scope: 'global' | 'regional' | null;
  countries: Array<{ code: string; count: number }>;
  edgeEvidence: EdgeEvidence[];
  firstSeenAt: number | null;
  quietEvals: number;
  baselineWarm: boolean;
  /** 'suspected' | 'cleared' when the state flipped this evaluation. */
  transition: 'suspected' | 'cleared' | null;
  /** Edges whose probes look like an outage rather than a block (never rotate for these). */
  outageEdges: string[];
  probeSourcesDown: boolean;
  /** The origin node itself is offline per the backend: whatever else says, an outage. */
  nodeOffline: boolean;
  /** The report window was truncated at the read cap (see `WindowReports.incomplete`). */
  windowIncomplete: boolean;
  /** Which baseline the load score used. */
  loadBaseline: 'time_of_day' | 'flat' | 'none';
}

const HOUR = 60 * 60_000;
const DAY = 24 * HOUR;
/** Time-of-day matching: same clock hour ±1h on PREVIOUS days (≥ 22h old, so yesterday's +1h side counts). */
const TOD_TOLERANCE_MS = HOUR;
const TOD_MIN_AGE_MS = 22 * HOUR;
const TOD_MIN_SAMPLES = 3;

/**
 * How old a probe verdict may be and still say something about the target NOW:
 * two probe intervals. The detector scores on it and the L7 replacement gate
 * accepts evidence on it, so both read the rule from here rather than each
 * carrying its own copy of "two intervals".
 */
export function probeStaleAfterMs(probe: Pick<EdgeConfig['probe'], 'intervalMinutes'>): number {
  return 2 * probe.intervalMinutes * 60_000;
}

const clamp01 = (x: number) => Math.max(0, Math.min(1, x));
const mean = (xs: number[]) => (xs.length === 0 ? 0 : xs.reduce((a, b) => a + b, 0) / xs.length);

/** Circular distance between two instants' times of day, ms. */
function timeOfDayDistance(a: number, b: number): number {
  const d = Math.abs((a % DAY) - (b % DAY));
  return Math.min(d, DAY - d);
}

/**
 * The load baseline: the mean of samples taken at the same time of day on
 * previous days when there are enough of them (load is diurnal: a quiet
 * afternoon is not a block), else the flat mean of every sample (dampened by
 * the caller, like a stale reading).
 */
export function loadBaseline(
  baseline: readonly BaselineSample[],
  now: number,
): { value: number; kind: 'time_of_day' | 'flat' | 'none' } {
  const withLoad = baseline.filter(
    (s): s is BaselineSample & { usersOnline: number } => typeof s.usersOnline === 'number',
  );
  if (withLoad.length === 0) return { value: 0, kind: 'none' };
  const sameHour = withLoad.filter(
    (s) => now - s.at >= TOD_MIN_AGE_MS && timeOfDayDistance(s.at, now) <= TOD_TOLERANCE_MS,
  );
  if (sameHour.length >= TOD_MIN_SAMPLES) {
    return { value: mean(sameHour.map((s) => s.usersOnline)), kind: 'time_of_day' };
  }
  return { value: mean(withLoad.map((s) => s.usersOnline)), kind: 'flat' };
}

export function evaluate(input: EvaluationInput): Evaluation {
  const { detect, probe } = input.cfg;
  const { window: w } = input;
  const baselineWarm = input.baseline.length >= detect.minBaselineSamples;
  const nodeOffline = input.nodeOnline === false;

  // --- reports -----------------------------------------------------------------------------
  let reportScore = 0;
  if (w.distinctReporters >= detect.minReporters) {
    if (baselineWarm) {
      const baseReports = mean(input.baseline.map((s) => s.reports));
      const threshold = Math.max(detect.minReporters, baseReports * detect.spikeFactor);
      reportScore = clamp01(w.reports / threshold);
    } else {
      // Cold baseline: reporters alone, weakly.
      reportScore = clamp01(w.distinctReporters / (detect.minReporters * 2));
    }
  }

  // --- load --------------------------------------------------------------------------------
  let loadScore = 0;
  const base = loadBaseline(input.baseline, input.now);
  if (input.usersOnline !== null && base.value >= detect.minLoadUsers) {
    const drop = 1 - input.usersOnline / base.value;
    loadScore = clamp01(drop / (detect.loadDropPct / 100));
    // A stale reading, or a baseline that could not match the time of day, is
    // weaker evidence: the same dampening for both.
    if (input.loadStale || base.kind === 'flat') loadScore *= detect.staleWeight;
  }

  // --- probes ------------------------------------------------------------------------------
  // Probe evidence is per edge AND per country, and must be FRESH: a row older
  // than two intervals (or one left over from before probes were disabled) says
  // nothing about the edge now, so it neither scores nor counts as evidence.
  // The internal probe alone never makes an edge fresh (it is not a country).
  const staleAfterMs = probeStaleAfterMs(probe);
  const probeFresh = (e: EdgeProbeState) =>
    probe.enabled && e.probeAgeMs !== null && e.probeAgeMs <= staleAfterMs;
  const freshCountries = (e: EdgeProbeState): CountryVerdict[] =>
    e.byCountry.filter((c) => (c.ageMs ?? e.probeAgeMs ?? Infinity) <= staleAfterMs);
  // An offline node is an outage for every edge in front of it.
  const outageEdges = input.edges
    .filter(
      (e) => nodeOffline || e.internalVerdict === 'unreachable' || e.providerHealth === 'offline',
    )
    .map((e) => e.edgeId);
  const probeEdges = input.edges.filter((e) => !outageEdges.includes(e.edgeId) && probeFresh(e));
  const probeScore = probeEdges.length
    ? Math.max(...probeEdges.map((e) => probeScoreOf(freshCountries(e), probe.countries)))
    : 0;
  const probeSourcesDown = probe.enabled && input.edges.length > 0 && !input.edges.some(probeFresh);

  // --- evidence ----------------------------------------------------------------------------
  const edgeEvidence: EdgeEvidence[] = [];
  for (const e of probeEdges) {
    const fresh = freshCountries(e);
    const countries = unreachableCountries(fresh);
    if (countries.length === 0) continue;
    const neverReached = fresh
      .filter((c) => c.verdict === 'unreachable' && !c.wasReachable && c.sustained)
      .map((c) => c.country);
    edgeEvidence.push({
      edgeId: e.edgeId,
      source: 'probes',
      countries,
      ...(neverReached.length > 0 ? { neverReached } : {}),
    });
  }
  const attributed = Object.values(w.byEdge).reduce((a, b) => a + b.count, 0);
  for (const [edgeId, v] of Object.entries(w.byEdge)) {
    if (v.count >= detect.minEdgeReporters && v.count / Math.max(1, attributed) >= 0.6) {
      edgeEvidence.push({
        edgeId,
        source: 'reports',
        countries: Object.entries(v.countries)
          .sort((a, b) => b[1] - a[1])
          .map(([c]) => c),
      });
    }
  }

  // --- combine -----------------------------------------------------------------------------
  const originBase = detect.requireLoadCorroboration
    ? 0.5 * reportScore + 0.5 * loadScore
    : clamp01(reportScore + 0.5 * loadScore);
  let score = clamp01(
    Math.max(originBase, detect.probeWeight * probeScore + (1 - detect.probeWeight) * originBase),
  );
  // A fresh, agreed probe verdict on a once-reachable (or sustained-
  // unreachable) edge is edge-level evidence on its own: when the operator
  // allows probe-only rotations it may reach suspicion without members or load
  // saying anything.
  if (detect.allowProbeOnlyAutoRotate && edgeEvidence.some((e) => e.source === 'probes')) {
    score = clamp01(Math.max(score, probeScore));
  }

  const reportsHint = reportScore > 0 || edgeEvidence.some((e) => e.source === 'reports');
  const probesHint = probeScore > 0 || edgeEvidence.some((e) => e.source === 'probes');
  const hintLevel: HintLevel =
    reportsHint && probesHint
      ? 'corroborated'
      : probesHint
        ? 'probes'
        : reportsHint
          ? 'reports'
          : 'none';

  // --- geography ---------------------------------------------------------------------------
  const countries = Object.entries(w.countries)
    .map(([code, count]) => ({ code, count }))
    .sort((a, b) => b.count - a.count);
  const totalC = countries.reduce((a, c) => a + c.count, 0);
  const scope: Evaluation['scope'] =
    totalC === 0 ? null : countries[0].count / totalC >= 0.6 ? 'regional' : 'global';

  // --- state -------------------------------------------------------------------------------
  const prev = input.prev ?? { state: 'clear' as const, firstSeenAt: null, quietEvals: 0 };
  let state = prev.state;
  let quietEvals = prev.quietEvals;
  let firstSeenAt = prev.firstSeenAt;
  let transition: Evaluation['transition'] = null;
  if (prev.state === 'suspected') {
    if (score < detect.clearBelow) {
      quietEvals += 1;
      if (quietEvals >= detect.clearAfterEvals) {
        state = 'clear';
        firstSeenAt = null;
        quietEvals = 0;
        transition = 'cleared';
      }
    } else {
      quietEvals = 0;
    }
  } else if (score >= detect.suspectAt) {
    state = 'suspected';
    firstSeenAt = input.now;
    quietEvals = 0;
    transition = 'suspected';
  }

  return {
    state,
    hintLevel,
    score,
    reportScore,
    loadScore,
    probeScore,
    scope,
    countries,
    edgeEvidence,
    firstSeenAt,
    quietEvals,
    baselineWarm,
    transition,
    outageEdges,
    probeSourcesDown,
    nodeOffline,
    windowIncomplete: w.incomplete ?? false,
    loadBaseline: base.kind,
  };
}

export type AutoRotateVeto =
  | 'edge_disabled'
  | 'auto_rotate_off'
  | 'setup_owned'
  | 'not_live'
  | 'not_suspected'
  | 'evidence_incomplete'
  | 'no_edge_evidence'
  | 'target_not_published'
  | 'node_offline'
  | 'edge_outage'
  // FCP's own front check through the chosen front reached the front but not
  // the node behind it (lib/edges/originThroughFront.ts): an outage behind the
  // front, which a new front cannot fix. Decided by the detector after this
  // pure decision picked an edge (it needs a live session).
  | 'origin_unreachable'
  // Every address in use is blocked in the same countries, and a new address
  // of the transport was blocked there too less than a day ago.
  | 'protocol_level_block'
  // The same, with no way to test a new address from those countries (the
  // checks from each country are off): none is made.
  | 'protocol_level_untested'
  | 'probe_only_disallowed'
  | 'probe_sources_down'
  | 'quarantined'
  | 'rotation_active'
  | 'cooldown'
  | 'daily_cap'
  | 'hosts_unmanaged'
  // The fleet guards (lib/edges/fleet.ts): a mass block holds every automatic
  // rotation, and the fleet's own daily cap bounds them all together.
  | 'fleet_brake'
  | 'fleet_daily_cap'
  // Delivery by country (steering on): the block is already routed around for
  // the members it affects (`country_scoped`), or every country it was seen
  // from is under the country-wide guard, an outage or a probe problem
  // (`country_wide`). A global burn would act on either.
  | 'country_scoped'
  | 'country_wide'
  // Addresses only for some countries (docs/edges.md): every country the block
  // was seen from is outside the address's audience, where nobody is handed it.
  | 'outside_audience'
  // Lanes (convex/edgeLanes.ts): only open addresses look blocked, and the open
  // lane's own replacement budget is used up for today.
  | 'open_lane_budget'
  // A country on its own addresses (convex/edgeOwnPools.ts): every country the
  // block of a shared address was seen from is cut over on the node, where its
  // members are handed their own addresses; and a cut-over country's own
  // address whose daily budget is used up.
  | 'own_pool'
  | 'audience_budget';

/** The vetoes that describe who owns the origin's pool (a guided setup), not the evidence. */
const SETUP_VETOES: ReadonlySet<string> = new Set(['setup_owned', 'not_live']);

/**
 * A stored veto as of NOW. The detector records its veto on each pass, but a
 * setup run can end between passes (or no pass may come: the origin switched
 * off, edges frozen), so a read reports the ownership as it stands: no setup
 * owns the origin any more, no setup veto (the next pass judges the rest); an
 * owner with a run working is `setup_owned`, one without is `not_live`.
 * `runLive` null: not known here, the stored veto stands while it is owned.
 */
export function setupVetoNow(
  veto: string | null,
  now: { setupOwned: boolean; runLive: boolean | null },
): string | null {
  if (!veto || !SETUP_VETOES.has(veto)) return veto;
  if (!now.setupOwned) return null;
  if (now.runLive === null) return veto;
  return now.runLive ? 'setup_owned' : 'not_live';
}

/** What the steering vetoes read (delivery by country on); absent = no such veto. */
export interface SteeringInput {
  /** The origin's published edges as the assignment sees them (per-country state included). */
  published: PublishedEdge[];
  /** Every delivery path a member body can take (format x IPv6 allowance). */
  paths: DeliveryPath[];
  /** The countries edges are checked from. */
  checked: string[];
  /** The censored-country list (names' curated set). */
  curated: string[];
  /** Checked countries where the country-wide guard holds new blocks. */
  held: string[];
  /**
   * Listeners whose members are all freedom-family (the only ones steering
   * orders): an edge on any other listener is never vetoed, since its
   * privacy-family members keep it whatever the steering says.
   */
  freedomListeners: string[];
  /** The node's lanes are on: the way around an open address must be open too. */
  lanes?: boolean;
  /**
   * Working addresses a country must have left beside the blocked one for the
   * block to count as routed around (`edge.country.minWorking`). Absent = 1.
   */
  minWorking?: number;
  /**
   * Countries cut over to their own addresses on this node whose cutover has
   * settled (lib/edges/ownPools.ts `settledOwnCodes`) and that are still on
   * the censored-country list: no evidence of theirs replaces a shared
   * address. Absent = none.
   */
  own?: string[];
}

/**
 * The steering veto for the edge the detector chose (docs/edges.md "Delivery
 * by country"). Only countries edges are checked from count. Rotates as today
 * (null) when the evidence names none of them, or when the edge is blocked in
 * EVERY checked country (it would only serve members outside the list).
 */
export function steeringVeto(
  chosen: Pick<EdgeEvidence, 'edgeId' | 'countries'>,
  s: SteeringInput,
): 'country_scoped' | 'country_wide' | 'outside_audience' | 'own_pool' | null {
  const edge = s.published.find((e) => e.edgeId === chosen.edgeId);
  // A contained address is handed only to members in its audience: a block
  // seen only from elsewhere touches nobody it serves. Evidence naming no
  // country (down everywhere) rotates as before.
  const audience = edge?.audience?.length ? edge.audience : null;
  const seen = [...new Set(chosen.countries)];
  if (audience && seen.length > 0 && seen.every((c) => !audience.includes(c)))
    return 'outside_audience';
  // A shared address: the countries on their own addresses here are no reason
  // to replace it (their members are handed their own). Seen only from them:
  // veto; in mixed evidence the rest is judged below.
  const own = !audience ? (s.own ?? []) : [];
  const named = seen.filter((c) => !own.includes(c));
  if (seen.length > 0 && named.length === 0) return 'own_pool';
  // In mixed evidence the countries outside the audience are no reason either:
  // only those it serves are judged below.
  const countries = named.filter(
    (c) => s.checked.includes(c) && (!audience || audience.includes(c)),
  );
  if (countries.length === 0) return null;
  if (!edge || !s.freedomListeners.includes(edge.listenerKey)) return null;
  // Blocked in every checked country it serves: replace it. One where it is
  // still served over IPv6 (a delivery path can emit IPv6) is not blocked for
  // its steered members there.
  const served = audience ? s.checked.filter((c) => audience.includes(c)) : s.checked;
  const canEmitV6 = s.paths.some((p) => p.canEmitV6);
  if (served.length > 0 && served.every((c) => edgeTier(edge, c, { canEmitV6 }) === 2)) return null;
  // Each evidence country must be covered on its own: under the country-wide
  // guard (an outage, not a block), or routed around by the steering. A mix is
  // as good as either: neither kind of country justifies a global burn.
  const held = countries.filter((c) => s.held.includes(c));
  const routed = countries.filter(
    (c) =>
      !s.held.includes(c) &&
      steeringAvoids(edge, s.published, c, s.paths, s.curated, {
        universal: true,
        ...(s.lanes ? { lanes: true } : {}),
        ...(s.minWorking !== undefined ? { minWorking: s.minWorking } : {}),
      }),
  );
  if (held.length + routed.length < countries.length) return null;
  return routed.length > 0 ? 'country_scoped' : 'country_wide';
}

/**
 * What the detector knows about a transport that may be blocked itself
 * (docs/edges.md § "When every address in use is blocked").
 */
export interface TransportBlockInput {
  /** The published edges' listeners, by edge id. */
  listenerOf: Record<string, string>;
  /** Countries where a new address of the transport was just blocked too, by listener. */
  blockedIn: Record<string, string[]>;
  /** The countries edges are checked from. */
  checked: string[];
  /** Checked countries where the country-wide guard holds new blocks. */
  guarded: string[];
  /** The published edges a new address that can be tested from the affected countries could replace. */
  testable: string[];
}

/**
 * The evidence without what a transport-blocked hold explains: on a held
 * transport only another CHECKED country is still a reason to replace. Evidence
 * that names no country (down everywhere) is kept as it is.
 */
function withoutBlockedTransport(e: EdgeEvidence, t: TransportBlockInput): EdgeEvidence | null {
  const blocked = t.blockedIn[t.listenerOf[e.edgeId] ?? ''] ?? [];
  if (blocked.length === 0 || e.countries.length === 0) return e;
  const countries = e.countries.filter((c) => t.checked.includes(c) && !blocked.includes(c));
  return countries.length > 0 ? { ...e, countries } : null;
}

/** An automatic replacement the detector may start. */
export interface AutoRotatePick {
  edgeId: string;
  source: 'reports' | 'probes';
  /** The countries it answers to, where they are not simply the evidence's own. */
  countries?: string[];
  /**
   * Every address in use is blocked alike: ONE new address is tried, and it
   * goes to members only if it is shown to work in a country it answers to.
   */
  tryOne?: true;
}

/**
 * Pick the edge an automatic rotation should replace, or the reason it must not
 * run. Gate order follows docs/edges.md § Detector: enabled, autoRotate (global
 * + origin), suspected, edge-level evidence, not an outage, the fleet brake and
 * the fleet's daily cap, no quarantine, no running rotation, cooldown, daily
 * cap, manageable Host.
 */
export function autoRotateDecision(args: {
  evaluation: Evaluation;
  cfg: Pick<EdgeConfig, 'enabled' | 'autoRotate' | 'detect'>;
  origin: {
    autoRotate: boolean;
    /** A guided setup owns the origin: automatic replacement never touches it. */
    setupOwned?: boolean;
    /**
     * A guided origin no run is working on that never went live (a cancelled or
     * failed setup's leftover): nothing to replace for members yet.
     */
    notLive?: boolean;
    quarantined: boolean;
    rotationActive: boolean;
    cooldownUntil: number | null;
    rotationsToday: number;
    maxRotationsPerDay: number;
    hostManaged: boolean;
  };
  published: Array<{ edgeId: string; poolIndex: number }>;
  now: number;
  /** The fleet guards; absent = neither applies (a unit test of one origin). */
  fleet?: { brakeEngaged: boolean; rotationsToday: number; rotationsPerDay: number };
  /** Delivery by country is on: its vetoes apply. Absent = steering off, nothing changes. */
  steering?: SteeringInput;
  /**
   * The node's lanes are on (convex/edgeLanes.ts): its open addresses, and
   * whether the open lane's own replacement budget has one left today.
   * Absent = no lanes.
   */
  lanes?: { openEdgeIds: string[]; openBudgetLeft: boolean };
  /**
   * The addresses of countries cut over on this node (convex/edgeOwnPools.ts),
   * and those whose own daily budget has a replacement left. Absent = none.
   */
  own?: { edgeIds: string[]; budgetLeft: string[] };
  /** Absent = every address blocked alike is never answered with a new one. */
  transport?: TransportBlockInput;
}): AutoRotatePick | { veto: AutoRotateVeto } {
  const { evaluation: ev, cfg, origin } = args;
  // 1. enabled  2. autoRotate (global, then the origin's own opt-in)  2b. not setup-owned
  if (!cfg.enabled || !cfg.autoRotate) return { veto: 'edge_disabled' };
  if (!origin.autoRotate) return { veto: 'auto_rotate_off' };
  if (origin.setupOwned) return { veto: 'setup_owned' };
  if (origin.notLive) return { veto: 'not_live' };
  // 3. suspected
  if (ev.state !== 'suspected') return { veto: 'not_suspected' };
  // 3b. the evidence is whole: a window truncated at the read cap under-counts
  //     reporters and distorts the per-edge share, so neither the report-backed
  //     nor the probe-backed path may act on it. The hint still shows.
  if (ev.windowIncomplete) return { veto: 'evidence_incomplete' };
  // 4. edge-level evidence on a published edge
  if (ev.edgeEvidence.length === 0) return { veto: 'no_edge_evidence' };
  const publishedIds = new Set(args.published.map((p) => p.edgeId));
  const evidence = ev.edgeEvidence.filter((e) => publishedIds.has(e.edgeId));
  if (evidence.length === 0) return { veto: 'target_not_published' };
  // 5. not an outage: the node is up, the edge itself answers, and the block is
  //    not on every published edge alike (then it is the protocol, not an address).
  if (ev.nodeOffline) return { veto: 'node_offline' };
  const up = evidence.filter((e) => !ev.outageEdges.includes(e.edgeId));
  if (up.length === 0) return { veto: 'edge_outage' };
  //    Every address blocked alike may be the transport itself: one new address
  //    tells (`tryOne`). It was blocked too less than a day ago: nothing to try.
  const t = args.transport;
  const alike = allPublishedEquallyUnreachable(ev, args.published);
  if (alike && !t) return { veto: 'protocol_level_block' };
  let candidates = t ? up.flatMap((e) => withoutBlockedTransport(e, t) ?? []) : up;
  if (candidates.length === 0) return { veto: 'protocol_level_block' };
  if (alike && t) {
    // A try answers to the countries the PROBES agree on: a member's report
    // from another one never opens it, nor gets it past the country-wide guard.
    const probed = new Map(
      candidates.filter((e) => e.source === 'probes').map((e) => [e.edgeId, e.countries]),
    );
    candidates = candidates.flatMap((e) => {
      const countries = probed.get(e.edgeId);
      return countries ? [{ ...e, countries }] : [];
    });
    if (candidates.length === 0) return { veto: 'protocol_level_block' };
    candidates = candidates.filter((e) => e.countries.some((c) => !t.guarded.includes(c)));
    if (candidates.length === 0) return { veto: 'country_wide' };
    candidates = candidates.filter((e) => t.testable.includes(e.edgeId));
    if (candidates.length === 0) return { veto: 'protocol_level_untested' };
  }
  // 5'. lanes: a blocked trusted address before an open one (open ones are
  //     expected to be blocked), and an open one only while its own budget
  //     has a replacement left today.
  const open = new Set(args.lanes?.openEdgeIds ?? []);
  const trusted = candidates.filter((c) => !open.has(c.edgeId));
  const tier = args.lanes
    ? trusted.length > 0
      ? trusted
      : args.lanes.openBudgetLeft
        ? candidates
        : []
    : candidates;
  if (tier.length === 0) return { veto: 'open_lane_budget' };
  // 5''. a cut-over country's own address only while its own budget has one left today.
  const ownIds = new Set(args.own?.edgeIds ?? []);
  const ownLeft = new Set(args.own?.budgetLeft ?? []);
  const budgeted = tier.filter((c) => !ownIds.has(c.edgeId) || ownLeft.has(c.edgeId));
  if (budgeted.length === 0) return { veto: 'audience_budget' };
  const reportBacked = budgeted.find((c) => c.source === 'reports');
  let chosen = reportBacked ?? budgeted[0]!;
  // With every address blocked alike, one nobody there is handed (a shared
  // address of a cut-over country) does not hide another that they are.
  if (alike && args.steering && steeringVeto(chosen, args.steering)) {
    const s = args.steering;
    chosen = budgeted.find((c) => steeringVeto(c, s) === null) ?? chosen;
  }
  // An open address, and a cut-over country's own one, have their own budget:
  // none of the caps, cooldown or fleet cap below that keep the node's
  // replacements of everyone's addresses whole.
  const openChosen = open.has(chosen.edgeId) || ownIds.has(chosen.edgeId);
  if (!budgeted.some((c) => c.edgeId === chosen.edgeId && c.source === 'reports')) {
    if (!cfg.detect.allowProbeOnlyAutoRotate) return { veto: 'probe_only_disallowed' };
    if (ev.probeSourcesDown) return { veto: 'probe_sources_down' };
  }
  // 5a. delivery by country: a block the steering provably routes members
  //     around, or one seen only where everything fails at once, is no reason
  //     to burn the address for everyone.
  if (args.steering) {
    const veto = steeringVeto(chosen, args.steering);
    if (veto) return { veto };
  }
  // 5b. the fleet brake (a mass block) and the fleet's daily cap
  if (args.fleet?.brakeEngaged) return { veto: 'fleet_brake' };
  if (!openChosen && args.fleet && args.fleet.rotationsToday >= args.fleet.rotationsPerDay)
    return { veto: 'fleet_daily_cap' };
  // 6. no quarantine  7. no running rotation  8. cooldown  9. daily cap
  if (origin.quarantined) return { veto: 'quarantined' };
  if (origin.rotationActive) return { veto: 'rotation_active' };
  if (!openChosen && origin.cooldownUntil !== null && origin.cooldownUntil > args.now)
    return { veto: 'cooldown' };
  if (!openChosen && origin.rotationsToday >= origin.maxRotationsPerDay)
    return { veto: 'daily_cap' };
  // 10. a manageable Host when the target holds index 0
  const idx = args.published.find((p) => p.edgeId === chosen.edgeId)?.poolIndex ?? -1;
  if (idx === 0 && !origin.hostManaged) return { veto: 'hosts_unmanaged' };
  if (!t || (!alike && !t.blockedIn[t.listenerOf[chosen.edgeId] ?? '']?.length))
    return { edgeId: chosen.edgeId, source: chosen.source };
  // A replacement on a held transport answers to what the hold does not explain.
  const mine = candidates.filter((c) => c.edgeId === chosen.edgeId);
  return {
    edgeId: chosen.edgeId,
    source: chosen.source,
    countries: [...new Set(mine.flatMap((c) => c.countries))],
    ...(alike ? { tryOne: true as const } : {}),
  };
}

/**
 * FCP is holding back a replacement it would otherwise make (the operator
 * alert for a suspected block, convex/alerts.ts): the decision is a veto, and
 * the same decision with the holds lifted (automation and the origin's Auto
 * rotate on, probe evidence alone allowed, no cooldown and no daily caps, a
 * manageable Host, the open lane's budget left) picks an edge. Judged on the
 * whole decision, not the veto: a switched-off gate is checked before the
 * evidence and outage gates, so `edge_disabled` alone says nothing about an
 * offline node, a protocol-level block or probe sources that went quiet.
 */
export function replacementHeldBack(args: Parameters<typeof autoRotateDecision>[0]): boolean {
  if (!('veto' in autoRotateDecision(args))) return false;
  const lifted = autoRotateDecision({
    ...args,
    cfg: {
      ...args.cfg,
      enabled: true,
      autoRotate: true,
      detect: { ...args.cfg.detect, allowProbeOnlyAutoRotate: true },
    },
    origin: {
      ...args.origin,
      autoRotate: true,
      cooldownUntil: null,
      rotationsToday: 0,
      hostManaged: true,
    },
    ...(args.fleet ? { fleet: { ...args.fleet, rotationsToday: 0 } } : {}),
    ...(args.lanes ? { lanes: { ...args.lanes, openBudgetLeft: true } } : {}),
    ...(args.own ? { own: { ...args.own, budgetLeft: args.own.edgeIds } } : {}),
  });
  return !('veto' in lifted);
}

/**
 * Every published edge (≥2) shows probe evidence with the SAME unreachable
 * country set: the censor is matching the protocol, not an address, and a
 * replacement address would be blocked the same way. With one published edge
 * nothing can be told apart.
 */
function allPublishedEquallyUnreachable(
  ev: Evaluation,
  published: Array<{ edgeId: string }>,
): boolean {
  if (published.length < 2) return false;
  const sets: string[] = [];
  for (const p of published) {
    const probes = ev.edgeEvidence.find((e) => e.edgeId === p.edgeId && e.source === 'probes');
    if (!probes || probes.countries.length === 0) return false;
    sets.push([...probes.countries].sort().join(','));
  }
  return sets.every((s) => s === sets[0]);
}
