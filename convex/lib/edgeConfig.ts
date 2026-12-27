/**
 * Origin-edge configuration: the `edge.*` appSettings namespace (the
 * analyticsConfig.ts pattern — typed defaults, per-field sanitizers, a parallel
 * by_key resolver, partial-PATCH writes; deliberately NOT in SETTINGS_DEFAULTS).
 *
 * Sub-namespaces:
 *   edge.*          rotation / pool knobs (`EdgeConfig`); an origin may override
 *                   its own (`originPolicy`, one inheritance rule)
 *   edge.detect.*   the block detector
 *   edge.l7.*       CDN fronts
 *   edge.render.*   how FCP renders origin endpoints per client family
 *   edge.probe.*    external/internal reachability probes
 * The machinery's timeouts, attempt caps and intervals are constants
 * (`EDGE_PLUMBING`), not settings.
 * Probe credentials use the billing.secret.* pattern: `edge.secret.*` keys,
 * write-only (blank = unchanged), surfaced to the admin as set/not-set booleans.
 */
import type { DatabaseReader } from '../_generated/server';
import { resolveCensoredCountries } from './censoredCountries';
import { PROBE_NETWORKS, type ProbeNetworks } from './edges/probes/networks';
import { ENCRYPTION_RULES, type EncryptionRule } from '../../src/shared/encryptionRule';
import { drainWarningCodes } from '../../src/shared/contracts/edgeCodes';
import {
  MAX_DESIRED_PUBLISHED,
  MAX_DESIRED_PUBLISHED_DEFAULT,
} from '../../src/shared/contracts/edgeLimits';

const MIN = 60_000;

// --- client families ---------------------------------------------------------

/** Client families the renderer distinguishes (by User-Agent classification). */
export const RENDER_CLIENT_FAMILIES = [
  'singbox',
  'mihomo',
  'xray-links',
  'happ',
  'hiddify',
  'streisand',
  'v2rayng',
  'other',
] as const;
export type RenderClientFamily = (typeof RENDER_CLIENT_FAMILIES)[number];

export function isRenderClientFamily(v: unknown): v is RenderClientFamily {
  return typeof v === 'string' && (RENDER_CLIENT_FAMILIES as readonly string[]).includes(v);
}

export type Ipv6Mode = 'inherit' | 'off' | 'auto-group-only' | 'both';

/** Per-family rendering rule (stored as one JSON row per family). */
export interface ClientRenderRule {
  /** Render origin endpoints for this family; off = pass the backend body through. */
  enabled: boolean;
  /**
   * Emit the automatic group (sing-box urltest / Mihomo url-test,
   * `⚡ Auto (fastest)`) where the format has one. Entry and group names are
   * not settings: one scheme names them (src/shared/entryNames.ts).
   */
  autoGroup: boolean;
  includeBackup: boolean;
  ipv6Mode: Ipv6Mode;
  order: 'primary-first' | 'backup-first';
  /** 0 = unlimited. */
  maxEntries: number;
  dropTemplateEntries: boolean;
  /**
   * Which entry this family gets where a connection has an encrypted twin
   * (VLESS Encryption, docs/backends.md): the encrypted one with the plain one
   * as a fallback (`prefer`), the encrypted one alone (`only`), or the plain
   * one alone (`plain`). It changes nothing where there is no twin.
   */
  encryption: EncryptionRule;
}

const AUTO_FAMILIES: ReadonlySet<RenderClientFamily> = new Set(['singbox', 'mihomo']);
/**
 * Families whose apps are not handed an encrypted entry until someone has
 * seen them work with one: sing-box does not speak the layer (the backend
 * leaves the entry out of its format anyway), and an app FCP does not
 * recognise may refuse a list it cannot read. Hiddify speaks it from app
 * 5.5.5: its family takes the usual rule, and an older Hiddify is served the
 * plain entry by its version (lib/edges/clientFamilies.ts `ENCRYPTION_FLOORS`).
 */
const PLAIN_FAMILIES: ReadonlySet<RenderClientFamily> = new Set(['singbox', 'other']);

export function defaultClientRule(family: RenderClientFamily): ClientRenderRule {
  return {
    enabled: true,
    autoGroup: AUTO_FAMILIES.has(family),
    includeBackup: true,
    ipv6Mode: 'inherit',
    order: 'primary-first',
    maxEntries: 0,
    dropTemplateEntries: true,
    encryption: PLAIN_FAMILIES.has(family) ? 'plain' : 'prefer',
  };
}

// --- main config -------------------------------------------------------------

/**
 * The published-pool cap per origin and the ceiling of the fleet default pool
 * size (src/shared/contracts/edgeLimits.ts, shared with the admin forms).
 * Coverage needs a slot per deployed listener and, with a provider set, an
 * address per diversity group and per pick (lib/edges/providerSet.ts): a set
 * whose steady-state cover would exceed the cap is refused (`edge.set_too_large`).
 */
export { MAX_DESIRED_PUBLISHED, MAX_DESIRED_PUBLISHED_DEFAULT };

/** Deployed, enabled listeners per origin (`edge.listener_cap`; a guided setup's `too_many_inbounds`). */
export const MAX_COVERAGE_LISTENERS = 8;

export interface EdgeConfig {
  /** Master switch for the detector + automatic actions. Ships OFF. */
  enabled: boolean;
  /** Global auto-rotate gate; per-origin opt-in is still required. */
  autoRotate: boolean;
  desiredPublishedDefault: number;
  standbyPerRelay: number;
  /** Verified standbys kept PER coverage listener (on top of `standbyPerRelay`). */
  standbyPerListener: number;
  drainMinutes: number;
  burnedDrainMinutes: number;
  /**
   * The refresh hint FCP sends with an edge-rendered subscription
   * (`profile-update-interval`, whole hours): how often apps that honour it
   * fetch their configuration again, so a rotation reaches them in time.
   */
  updateIntervalHours: number;
  sniDrainMinutes: number;
  cooldownMinutes: number;
  maxRotationsPerRelayPerDay: number;
  maxConcurrentRotations: number;
  autoPublishStandby: boolean;
  autoProvisionToDesired: boolean;
  requireProviderHealth: boolean;
  refreshMirrorsAfterFlip: boolean;
  detect: {
    windowMinutes: number;
    minReporters: number;
    minEdgeReporters: number;
    spikeFactor: number;
    loadDropPct: number;
    minLoadUsers: number;
    staleWeight: number;
    requireLoadCorroboration: boolean;
    suspectAt: number;
    clearBelow: number;
    clearAfterEvals: number;
    minBaselineSamples: number;
    probeWeight: number;
    allowProbeOnlyAutoRotate: boolean;
    /**
     * The fleet brake: when more than this share (percent) of the evaluated
     * origins is suspected in one detector pass, every automatic rotation is
     * held (a mass block, not one burned address). 100 = never.
     */
    fleetBreakerPct: number;
    /** Automatic (detector) rotations across the whole fleet per UTC day; 0 = none. */
    fleetRotationsPerDay: number;
    /**
     * Sustained unreachability (lib/edges/probes/verdict.ts `sustainedBlock`):
     * an address never reached from a listed country counts as blocked there
     * after this many failing checks, from at least `sustainedNetworks`
     * networks, spread over at least `sustainedMinutes`, while the node's other
     * addresses reach that country.
     */
    sustainedChecks: number;
    sustainedNetworks: number;
    sustainedMinutes: number;
  };
  /**
   * FCP's own client check (docs/edges.md § "FCP's own client check"). On: a
   * passing check of an L4 address in a location the owner has ticked an
   * address in confirms it for publication, and a replace with no tested spare
   * creates a new address there and checks it itself (§ "Replacing a blocked
   * address without a spare"). Off: checks are advice only. Ships off.
   */
  clientCheck: {
    enabled: boolean;
  };
  /**
   * Drained L7 fronts held up while apps still use them (lib/edges/drainHold.ts,
   * docs/edges.md "Fronts kept up for apps that have not refreshed").
   */
  drainHold: {
    enabled: boolean;
    /** The hard maximum from the drain's start (0 = never held). */
    maxDays: number;
    /** Released once this many keys or fewer may still hold the front. */
    releaseAtKeys: number;
  };
  /** Automatic replacement of a blocked address. */
  replacement: {
    /**
     * A replacement judged blocked again within this many hours of going into
     * use holds automatic replacement of its transport on that node until the
     * operator resumes it (the same accounts would receive the next one too).
     * 0 = never held.
     */
    reblockHours: number;
    /**
     * A detector replacement whose new CDN name is blocked, in a country that
     * triggered it, before any member received it holds automatic replacement
     * of that transport for those countries this many hours: the block is not
     * about the name, so another name would fare no better. One new name per
     * period then checks whether the network has let go. 0 = never held.
     */
    freshBlockHours: number;
  };
  /**
   * Who is trusted with which addresses (docs/edges.md "Address enumeration"):
   * a node with lanes on hands its trusted addresses only to paid members and
   * accounts at least this old (and not suspected); everyone else draws from
   * the open lane.
   */
  trust: {
    promoteAfterDays: number;
    /**
     * Suspicion (docs/edges.md "Address enumeration"): an account first handed
     * a trusted address in the `windowDays` before it was judged blocked is a
     * fresh holder; 1 to `maxFreshHolders` of them each get a strike (more is
     * not attributable); strikes at least `strikeSpacingHours` apart count, and
     * `strikesToSuspect` of them within `strikeDays` suspect the account. An
     * account handed the address in its first `firstWaveHours` in use is never
     * fresh: a new address goes to whoever it outranks, which says nothing.
     */
    windowDays: number;
    firstWaveHours: number;
    maxFreshHolders: number;
    strikeSpacingHours: number;
    strikesToSuspect: number;
    strikeDays: number;
  };
  /** The open lane's own replacement budget: it never uses the node's or the fleet's daily caps. */
  lanes: {
    openReplacesPerDay: number;
    openReplacesPerFleetDay: number;
  };
  /**
   * A country on its own addresses (convex/edgeOwnPools.ts): replacements of its
   * own addresses per node, per transport, per UTC day (0 = never automatic),
   * outside the node's and the fleet's caps. A country's own value wins over
   * the fleet's; a node's own (`relays.audienceReplacesPerDay`) over both.
   */
  audience: {
    replacesPerDay: number;
    replacesPerDayByCountry: Record<string, number>;
  };
  /** L7 (CDN front) edges. */
  l7: {
    /** Automatic selection of L7 accounts (detector replacements, auto-provision); a guided setup run's chosen account is used either way. Ships off. */
    autoSelect: boolean;
    /** Same-provider L7 replacements per origin per UTC day (a new hostname is not a new frontend IP). */
    maxSameProviderReplacementsPerDay: number;
  };
  /**
   * Names for load balancer addresses (lib/edges/addressNames.ts, docs/edges.md
   * "Names for load balancer addresses"). Ships off.
   */
  names: {
    /**
     * On: an L4 address planned from now on gets a name, and members are handed
     * the name (plus the IP as a fallback where the app switches by itself).
     * Off: no new name is made and every member gets IPs again; names already
     * made stay in their zone until their address goes.
     */
    enabled: boolean;
    /** The zones (locations of DNS accounts) new names go in. */
    zones: string[];
    /**
     * A name moves to the address that replaces its own at most once in this
     * many days (0 = a name never moves; every replacement gets a new one).
     */
    moveQuietDays: number;
  };
  /**
   * Country lists (convex/countryLists.ts, docs/edges.md "Country lists"):
   * community lists of what works, or is blocked, in a country. Ships off:
   * off, nothing is fetched and nothing reads a list's facts.
   */
  lists: {
    enabled: boolean;
    /** A version whose names or ranges grew or shrank by more than this factor waits for a person. */
    jumpFactor: number;
    /** A version sharing less than this share with the one before waits for a person. */
    minOverlap: number;
    /** A version nobody decides on is thrown away after this many days. */
    heldDays: number;
    /** A list its source has not confirmed for this many days is stale: nothing reads it. */
    staleDays: number;
    /** How often a new list fetches its source. */
    defaultFetchHours: number;
    /**
     * Members in a list's country get the server names of its allowlists before
     * ones nobody has judged there (docs/edges.md "Names on a country's
     * allowlist"). Ships off, and each list opts in too (`preferNames`).
     */
    preferNames: boolean;
  };
  render: {
    /** Master switch for FCP-rendered origin endpoints; off = the backend body passes through. */
    enabled: boolean;
    ipv6Mode: Exclude<Ipv6Mode, 'inherit'>;
    /**
     * Server names handed to ONE member per endpoint, for a listener on the
     * `hrw1` name PRF: each is one more entry, so a member whose first name is
     * blocked still holds working ones. 1 = a single name. No effect on a
     * listener still on the legacy PRF, nor on an L7 front.
     */
    namesPerEndpoint: number;
    /** The same, for the backup endpoint. */
    backupNames: number;
    preferDistinctProviders: boolean;
    clients: Record<RenderClientFamily, ClientRenderRule>;
  };
  probe: {
    enabled: boolean;
    sources: { globalping: boolean; checkhost: boolean; ripeatlas: boolean; internal: boolean };
    /**
     * Not a setting of its own: the countries on the censored-country list with
     * "check edges" (lib/censoredCountries.ts), filled in by `resolveEdgeConfig`.
     */
    countries: string[];
    intervalMinutes: number;
    suspectedIntervalMinutes: number;
    perCountryLimit: number;
    hourlyBudget: number;
    agreementVantages: number;
    /**
     * Which kinds of network Globalping probes come from, for every ask from a
     * checked country (lib/edges/probes/networks.ts). Controls never.
     */
    networks: ProbeNetworks;
    /** Probe the IPv6 path of origin / custom targets (edge targets follow `render.ipv6Mode`). */
    ipv6: boolean;
    /**
     * Globalping probes asked for per hour (a run asks countries x vantages,
     * plus one per control country). A round that would exceed it runs without
     * Globalping. Counted from `probeRuns.tests`.
     */
    globalpingTestsPerHour: number;
  };
  /** Checks of edges from each censored country (edgeCountry.ts, lib/edges/country). */
  country: {
    /** Off: probes behave exactly as before (no controls, no verdicts, no waits). */
    enabled: boolean;
    /**
     * Uncensored countries asked in the same measurement, one vantage each,
     * as `DE US JP` (codes on the censored-country list are ignored). They tell
     * a blocked edge from a broken one.
     */
    controlCountries: string;
    /** Vantages with evidence a round needs before it can decide anything. */
    minProbes: number;
    /** Distinct networks among them. */
    minNetworks: number;
    /** Controls (FCP's own check counts as one) that must work for "blocked". */
    minControls: number;
    /** Blocked rounds, at least 30 minutes apart, before a proven edge counts as blocked. */
    blockedRounds: number;
    /** How long a decided result stands without a new one. */
    windowDays: number;
    /** A spare (active, not published) is checked this often. */
    standbyRecheckHours: number;
    /** How long a setup run or a replacement waits for its first round. */
    preUseWaitMinutes: number;
    /**
     * Delivery by country: proven edges needed before proven ones are handed
     * out exclusively (fewer: proven and not-known edges share the first tier).
     */
    minProvenForExclusive: number;
    /**
     * Delivery by country: a blocked address is replaced while fewer than this
     * many other addresses are not blocked in that country (1 = only when none is left).
     */
    minWorking: number;
  };
}

const defaultClients = (): Record<RenderClientFamily, ClientRenderRule> =>
  Object.fromEntries(RENDER_CLIENT_FAMILIES.map((f) => [f, defaultClientRule(f)])) as Record<
    RenderClientFamily,
    ClientRenderRule
  >;

export const EDGE_DEFAULTS: EdgeConfig = {
  enabled: false,
  autoRotate: false,
  desiredPublishedDefault: 2,
  standbyPerRelay: 0,
  standbyPerListener: 0,
  drainMinutes: 1440,
  // Twice the refresh hint: an app outside the blocking country that refreshes
  // hourly never races the destroy (docs/edges.md "How fast members move").
  burnedDrainMinutes: 120,
  updateIntervalHours: 1,
  sniDrainMinutes: 1440,
  cooldownMinutes: 120,
  maxRotationsPerRelayPerDay: 3,
  maxConcurrentRotations: 2,
  autoPublishStandby: true,
  autoProvisionToDesired: false,
  requireProviderHealth: true,
  refreshMirrorsAfterFlip: true,
  detect: {
    windowMinutes: 30,
    minReporters: 4,
    minEdgeReporters: 3,
    spikeFactor: 3,
    loadDropPct: 50,
    minLoadUsers: 5,
    staleWeight: 0.25,
    requireLoadCorroboration: true,
    suspectAt: 0.6,
    clearBelow: 0.3,
    clearAfterEvals: 3,
    minBaselineSamples: 72,
    probeWeight: 0.5,
    allowProbeOnlyAutoRotate: false,
    fleetBreakerPct: 30,
    fleetRotationsPerDay: 12,
    sustainedChecks: 12,
    sustainedNetworks: 2,
    sustainedMinutes: 120,
  },
  clientCheck: {
    enabled: false,
  },
  drainHold: {
    enabled: true,
    maxDays: 30,
    releaseAtKeys: 10,
  },
  replacement: {
    reblockHours: 24,
    freshBlockHours: 24,
  },
  trust: {
    promoteAfterDays: 14,
    windowDays: 7,
    firstWaveHours: 24,
    maxFreshHolders: 50,
    strikeSpacingHours: 24,
    strikesToSuspect: 3,
    strikeDays: 30,
  },
  lanes: {
    openReplacesPerDay: 1,
    openReplacesPerFleetDay: 10,
  },
  audience: {
    replacesPerDay: 1,
    replacesPerDayByCountry: {},
  },
  l7: {
    autoSelect: false,
    maxSameProviderReplacementsPerDay: 2,
  },
  names: {
    enabled: false,
    zones: [],
    moveQuietDays: 30,
  },
  lists: {
    enabled: false,
    jumpFactor: 10,
    minOverlap: 0.5,
    heldDays: 14,
    staleDays: 30,
    defaultFetchHours: 24,
    preferNames: false,
  },
  render: {
    enabled: false,
    ipv6Mode: 'both',
    namesPerEndpoint: 3,
    backupNames: 1,
    preferDistinctProviders: true,
    clients: defaultClients(),
  },
  probe: {
    enabled: false,
    sources: { globalping: true, checkhost: true, ripeatlas: false, internal: true },
    countries: ['IR', 'RU', 'CN', 'TR', 'AE', 'KZ', 'BY'],
    intervalMinutes: 15,
    suspectedIntervalMinutes: 5,
    perCountryLimit: 3,
    hourlyBudget: 200,
    agreementVantages: 2,
    networks: 'home',
    ipv6: true,
    globalpingTestsPerHour: 400,
  },
  country: {
    enabled: false,
    controlCountries: 'DE US JP',
    minProbes: 3,
    minNetworks: 2,
    minControls: 2,
    blockedRounds: 2,
    windowDays: 14,
    standbyRecheckHours: 12,
    preUseWaitMinutes: 15,
    minProvenForExclusive: 1,
    minWorking: 2,
  },
};

// --- sanitizers ----------------------------------------------------------------

export const sanitizeBool = (v: unknown, dflt: boolean): boolean =>
  typeof v === 'boolean' ? v : dflt;

function asNumber(v: unknown): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && v.trim() !== '') return Number(v);
  return NaN;
}

export function sanitizeInt(v: unknown, min: number, max: number, dflt: number): number {
  const n = asNumber(v);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, Math.round(n)));
}

export function sanitizeRatio(v: unknown, min: number, max: number, dflt: number): number {
  const n = asNumber(v);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, n));
}

export function sanitizeEnum<T extends string>(v: unknown, allowed: readonly T[], dflt: T): T {
  return typeof v === 'string' && (allowed as readonly string[]).includes(v) ? (v as T) : dflt;
}

/** ISO-3166-1 alpha-2 list: uppercased, deduped, ≤40 entries; non-arrays → default. */
/** The eligible name zones from a stored value (space separated location ids). */
export function parseNameZones(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter((s) => /^[A-Za-z0-9]{10,64}$/.test(s)),
    ),
  ].slice(0, 32);
}

/** The eligible name zones: location ids, as an array or a space separated string. */
export function sanitizeNameZones(v: unknown): string[] {
  if (Array.isArray(v)) return parseNameZones(v.filter((x) => typeof x === 'string').join(' '));
  return typeof v === 'string' ? parseNameZones(v) : [];
}

export function sanitizeCountryList(v: unknown, dflt: string[]): string[] {
  if (!Array.isArray(v)) return dflt;
  const out: string[] = [];
  for (const c of v) {
    if (typeof c !== 'string') continue;
    const cc = c.trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(cc) && !out.includes(cc)) out.push(cc);
    if (out.length >= 40) break;
  }
  return out;
}

const IPV6_MODES: readonly Ipv6Mode[] = ['inherit', 'off', 'auto-group-only', 'both'];

export function sanitizeClientRule(v: unknown, family: RenderClientFamily): ClientRenderRule {
  const d = defaultClientRule(family);
  if (!v || typeof v !== 'object') return d;
  const o = v as Record<string, unknown>;
  return {
    enabled: sanitizeBool(o.enabled, d.enabled),
    autoGroup: sanitizeBool(o.autoGroup, d.autoGroup),
    includeBackup: sanitizeBool(o.includeBackup, d.includeBackup),
    ipv6Mode: sanitizeEnum(o.ipv6Mode, IPV6_MODES, d.ipv6Mode),
    order: sanitizeEnum(o.order, ['primary-first', 'backup-first'] as const, d.order),
    maxEntries: sanitizeInt(o.maxEntries, 0, 20, d.maxEntries),
    dropTemplateEntries: sanitizeBool(o.dropTemplateEntries, d.dropTemplateEntries),
    // A rule stored before this existed has none: the family's default.
    encryption: sanitizeEnum(o.encryption, ENCRYPTION_RULES, d.encryption),
  };
}

// --- keys ------------------------------------------------------------------------

/** Dotted config path → appSettings key for every scalar (client rules are one JSON row per family). */
export const EDGE_KEYS = {
  enabled: 'edge.enabled',
  autoRotate: 'edge.autoRotate',
  desiredPublishedDefault: 'edge.desiredPublishedDefault',
  standbyPerRelay: 'edge.standbyPerRelay',
  standbyPerListener: 'edge.standbyPerListener',
  drainMinutes: 'edge.drainMinutes',
  burnedDrainMinutes: 'edge.burnedDrainMinutes',
  updateIntervalHours: 'edge.updateIntervalHours',
  sniDrainMinutes: 'edge.sniDrainMinutes',
  cooldownMinutes: 'edge.cooldownMinutes',
  maxRotationsPerRelayPerDay: 'edge.maxRotationsPerRelayPerDay',
  maxConcurrentRotations: 'edge.maxConcurrentRotations',
  autoPublishStandby: 'edge.autoPublishStandby',
  autoProvisionToDesired: 'edge.autoProvisionToDesired',
  requireProviderHealth: 'edge.requireProviderHealth',
  refreshMirrorsAfterFlip: 'edge.refreshMirrorsAfterFlip',
  'detect.windowMinutes': 'edge.detect.windowMinutes',
  'detect.minReporters': 'edge.detect.minReporters',
  'detect.minEdgeReporters': 'edge.detect.minEdgeReporters',
  'detect.spikeFactor': 'edge.detect.spikeFactor',
  'detect.loadDropPct': 'edge.detect.loadDropPct',
  'detect.minLoadUsers': 'edge.detect.minLoadUsers',
  'detect.staleWeight': 'edge.detect.staleWeight',
  'detect.requireLoadCorroboration': 'edge.detect.requireLoadCorroboration',
  'detect.suspectAt': 'edge.detect.suspectAt',
  'detect.clearBelow': 'edge.detect.clearBelow',
  'detect.clearAfterEvals': 'edge.detect.clearAfterEvals',
  'detect.minBaselineSamples': 'edge.detect.minBaselineSamples',
  'detect.probeWeight': 'edge.detect.probeWeight',
  'detect.allowProbeOnlyAutoRotate': 'edge.detect.allowProbeOnlyAutoRotate',
  'detect.fleetBreakerPct': 'edge.detect.fleetBreakerPct',
  'detect.fleetRotationsPerDay': 'edge.detect.fleetRotationsPerDay',
  'detect.sustainedChecks': 'edge.detect.sustainedChecks',
  'detect.sustainedNetworks': 'edge.detect.sustainedNetworks',
  'detect.sustainedMinutes': 'edge.detect.sustainedMinutes',
  'clientCheck.enabled': 'edge.clientCheck.enabled',
  'drainHold.enabled': 'edge.drainHold.enabled',
  'drainHold.maxDays': 'edge.drainHold.maxDays',
  'drainHold.releaseAtKeys': 'edge.drainHold.releaseAtKeys',
  'replacement.reblockHours': 'edge.replacement.reblockHours',
  'replacement.freshBlockHours': 'edge.replacement.freshBlockHours',
  'trust.promoteAfterDays': 'edge.trust.promoteAfterDays',
  'trust.windowDays': 'edge.trust.windowDays',
  'trust.firstWaveHours': 'edge.trust.firstWaveHours',
  'trust.maxFreshHolders': 'edge.trust.maxFreshHolders',
  'trust.strikeSpacingHours': 'edge.trust.strikeSpacingHours',
  'trust.strikesToSuspect': 'edge.trust.strikesToSuspect',
  'trust.strikeDays': 'edge.trust.strikeDays',
  'lanes.openReplacesPerDay': 'edge.lanes.openReplacesPerDay',
  'lanes.openReplacesPerFleetDay': 'edge.lanes.openReplacesPerFleetDay',
  'audience.replacesPerDay': 'edge.audience.replacesPerDay',
  'audience.replacesPerDayByCountry': 'edge.audience.replacesPerDayByCountry',
  'l7.autoSelect': 'edge.l7.autoSelect',
  'l7.maxSameProviderReplacementsPerDay': 'edge.l7.maxSameProviderReplacementsPerDay',
  'names.enabled': 'edge.names.enabled',
  'names.zones': 'edge.names.zones',
  'names.moveQuietDays': 'edge.names.moveQuietDays',
  'lists.enabled': 'edge.lists.enabled',
  'lists.jumpFactor': 'edge.lists.jumpFactor',
  'lists.minOverlap': 'edge.lists.minOverlap',
  'lists.heldDays': 'edge.lists.heldDays',
  'lists.staleDays': 'edge.lists.staleDays',
  'lists.defaultFetchHours': 'edge.lists.defaultFetchHours',
  'lists.preferNames': 'edge.lists.preferNames',
  'render.enabled': 'edge.render.enabled',
  'render.namesPerEndpoint': 'edge.render.namesPerEndpoint',
  'render.backupNames': 'edge.render.backupNames',
  'render.ipv6Mode': 'edge.render.ipv6Mode',
  'render.preferDistinctProviders': 'edge.render.preferDistinctProviders',
  'probe.enabled': 'edge.probe.enabled',
  'probe.sources.globalping': 'edge.probe.sources.globalping',
  'probe.sources.checkhost': 'edge.probe.sources.checkhost',
  'probe.sources.ripeatlas': 'edge.probe.sources.ripeatlas',
  'probe.sources.internal': 'edge.probe.sources.internal',
  'probe.intervalMinutes': 'edge.probe.intervalMinutes',
  'probe.suspectedIntervalMinutes': 'edge.probe.suspectedIntervalMinutes',
  'probe.perCountryLimit': 'edge.probe.perCountryLimit',
  'probe.hourlyBudget': 'edge.probe.hourlyBudget',
  'probe.agreementVantages': 'edge.probe.agreementVantages',
  'probe.networks': 'edge.probe.networks',
  'probe.ipv6': 'edge.probe.ipv6',
  'probe.globalpingTestsPerHour': 'edge.probe.globalpingTestsPerHour',
  'country.enabled': 'edge.country.enabled',
  'country.controlCountries': 'edge.country.controlCountries',
  'country.minProbes': 'edge.country.minProbes',
  'country.minNetworks': 'edge.country.minNetworks',
  'country.minControls': 'edge.country.minControls',
  'country.blockedRounds': 'edge.country.blockedRounds',
  'country.windowDays': 'edge.country.windowDays',
  'country.standbyRecheckHours': 'edge.country.standbyRecheckHours',
  'country.preUseWaitMinutes': 'edge.country.preUseWaitMinutes',
  'country.minProvenForExclusive': 'edge.country.minProvenForExclusive',
  'country.minWorking': 'edge.country.minWorking',
} as const;
export type RelayKeyPath = keyof typeof EDGE_KEYS;

export const clientRuleKey = (family: RenderClientFamily): string =>
  `edge.render.clients.${family}`;

// --- resolve ---------------------------------------------------------------------

async function readSetting(db: DatabaseReader, key: string): Promise<unknown> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', key))
    .unique();
  if (!row) return undefined;
  try {
    return JSON.parse(row.value);
  } catch {
    return undefined;
  }
}

/** Pure: build a EdgeConfig from raw (already JSON-parsed) values keyed by RelayKeyPath. */
export function sanitizeRelayConfig(
  raw: Partial<Record<RelayKeyPath, unknown>>,
  rawClients: Partial<Record<RenderClientFamily, unknown>> = {},
): EdgeConfig {
  const D = EDGE_DEFAULTS;
  const suspectAt = sanitizeRatio(raw['detect.suspectAt'], 0.3, 1, D.detect.suspectAt);
  // Hysteresis needs clearBelow strictly under suspectAt.
  const clearBelow = Math.min(
    sanitizeRatio(raw['detect.clearBelow'], 0, 1, D.detect.clearBelow),
    Math.max(0, suspectAt - 0.05),
  );
  const clients = Object.fromEntries(
    RENDER_CLIENT_FAMILIES.map((f) => [f, sanitizeClientRule(rawClients[f], f)]),
  ) as Record<RenderClientFamily, ClientRenderRule>;
  return {
    enabled: sanitizeBool(raw.enabled, D.enabled),
    autoRotate: sanitizeBool(raw.autoRotate, D.autoRotate),
    desiredPublishedDefault: sanitizeInt(
      raw.desiredPublishedDefault,
      1,
      MAX_DESIRED_PUBLISHED_DEFAULT,
      D.desiredPublishedDefault,
    ),
    standbyPerRelay: sanitizeInt(raw.standbyPerRelay, 0, 2, D.standbyPerRelay),
    standbyPerListener: sanitizeInt(raw.standbyPerListener, 0, 2, D.standbyPerListener),
    drainMinutes: sanitizeInt(raw.drainMinutes, 1, 7 * 1440, D.drainMinutes),
    burnedDrainMinutes: sanitizeInt(raw.burnedDrainMinutes, 0, 7 * 1440, D.burnedDrainMinutes),
    updateIntervalHours: sanitizeUpdateIntervalHours(raw.updateIntervalHours),
    sniDrainMinutes: sanitizeInt(raw.sniDrainMinutes, 1, 30 * 1440, D.sniDrainMinutes),
    cooldownMinutes: sanitizeInt(raw.cooldownMinutes, 10, 1440, D.cooldownMinutes),
    maxRotationsPerRelayPerDay: sanitizeInt(
      raw.maxRotationsPerRelayPerDay,
      1,
      12,
      D.maxRotationsPerRelayPerDay,
    ),
    maxConcurrentRotations: sanitizeInt(
      raw.maxConcurrentRotations,
      1,
      10,
      D.maxConcurrentRotations,
    ),
    autoPublishStandby: sanitizeBool(raw.autoPublishStandby, D.autoPublishStandby),
    autoProvisionToDesired: sanitizeBool(raw.autoProvisionToDesired, D.autoProvisionToDesired),
    requireProviderHealth: sanitizeBool(raw.requireProviderHealth, D.requireProviderHealth),
    refreshMirrorsAfterFlip: sanitizeBool(raw.refreshMirrorsAfterFlip, D.refreshMirrorsAfterFlip),
    detect: {
      windowMinutes: sanitizeInt(raw['detect.windowMinutes'], 5, 180, D.detect.windowMinutes),
      minReporters: sanitizeInt(raw['detect.minReporters'], 1, 500, D.detect.minReporters),
      minEdgeReporters: sanitizeInt(
        raw['detect.minEdgeReporters'],
        1,
        500,
        D.detect.minEdgeReporters,
      ),
      spikeFactor: sanitizeRatio(raw['detect.spikeFactor'], 1.5, 20, D.detect.spikeFactor),
      loadDropPct: sanitizeInt(raw['detect.loadDropPct'], 10, 95, D.detect.loadDropPct),
      minLoadUsers: sanitizeInt(raw['detect.minLoadUsers'], 1, 10_000, D.detect.minLoadUsers),
      staleWeight: sanitizeRatio(raw['detect.staleWeight'], 0, 1, D.detect.staleWeight),
      requireLoadCorroboration: sanitizeBool(
        raw['detect.requireLoadCorroboration'],
        D.detect.requireLoadCorroboration,
      ),
      suspectAt,
      clearBelow,
      clearAfterEvals: sanitizeInt(raw['detect.clearAfterEvals'], 1, 24, D.detect.clearAfterEvals),
      minBaselineSamples: sanitizeInt(
        raw['detect.minBaselineSamples'],
        12,
        1008,
        D.detect.minBaselineSamples,
      ),
      probeWeight: sanitizeRatio(raw['detect.probeWeight'], 0, 1, D.detect.probeWeight),
      allowProbeOnlyAutoRotate: sanitizeBool(
        raw['detect.allowProbeOnlyAutoRotate'],
        D.detect.allowProbeOnlyAutoRotate,
      ),
      fleetBreakerPct: sanitizeInt(raw['detect.fleetBreakerPct'], 1, 100, D.detect.fleetBreakerPct),
      fleetRotationsPerDay: sanitizeInt(
        raw['detect.fleetRotationsPerDay'],
        0,
        500,
        D.detect.fleetRotationsPerDay,
      ),
      sustainedChecks: sanitizeInt(raw['detect.sustainedChecks'], 3, 500, D.detect.sustainedChecks),
      // Floor 2, like `probe.agreementVantages`: one network failing is never a block.
      sustainedNetworks: sanitizeInt(
        raw['detect.sustainedNetworks'],
        2,
        10,
        D.detect.sustainedNetworks,
      ),
      sustainedMinutes: sanitizeInt(
        raw['detect.sustainedMinutes'],
        30,
        2880,
        D.detect.sustainedMinutes,
      ),
    },
    clientCheck: {
      enabled: sanitizeBool(raw['clientCheck.enabled'], D.clientCheck.enabled),
    },
    drainHold: {
      enabled: sanitizeBool(raw['drainHold.enabled'], D.drainHold.enabled),
      maxDays: sanitizeInt(raw['drainHold.maxDays'], 0, 90, D.drainHold.maxDays),
      releaseAtKeys: sanitizeInt(
        raw['drainHold.releaseAtKeys'],
        0,
        100_000,
        D.drainHold.releaseAtKeys,
      ),
    },
    replacement: {
      reblockHours: sanitizeInt(
        raw['replacement.reblockHours'],
        0,
        168,
        D.replacement.reblockHours,
      ),
      freshBlockHours: sanitizeInt(
        raw['replacement.freshBlockHours'],
        0,
        168,
        D.replacement.freshBlockHours,
      ),
    },
    trust: {
      promoteAfterDays: sanitizeInt(
        raw['trust.promoteAfterDays'],
        0,
        365,
        D.trust.promoteAfterDays,
      ),
      windowDays: sanitizeInt(raw['trust.windowDays'], 1, 14, D.trust.windowDays),
      firstWaveHours: sanitizeInt(raw['trust.firstWaveHours'], 0, 72, D.trust.firstWaveHours),
      maxFreshHolders: sanitizeInt(raw['trust.maxFreshHolders'], 1, 500, D.trust.maxFreshHolders),
      strikeSpacingHours: sanitizeInt(
        raw['trust.strikeSpacingHours'],
        0,
        168,
        D.trust.strikeSpacingHours,
      ),
      strikesToSuspect: sanitizeInt(raw['trust.strikesToSuspect'], 1, 20, D.trust.strikesToSuspect),
      strikeDays: sanitizeInt(raw['trust.strikeDays'], 1, 90, D.trust.strikeDays),
    },
    lanes: {
      openReplacesPerDay: sanitizeInt(
        raw['lanes.openReplacesPerDay'],
        0,
        50,
        D.lanes.openReplacesPerDay,
      ),
      openReplacesPerFleetDay: sanitizeInt(
        raw['lanes.openReplacesPerFleetDay'],
        0,
        500,
        D.lanes.openReplacesPerFleetDay,
      ),
    },
    audience: {
      replacesPerDay: sanitizeInt(
        raw['audience.replacesPerDay'],
        0,
        MAX_AUDIENCE_REPLACES_PER_DAY,
        D.audience.replacesPerDay,
      ),
      replacesPerDayByCountry: sanitizeCountryBudgets(raw['audience.replacesPerDayByCountry']),
    },
    l7: {
      autoSelect: sanitizeBool(raw['l7.autoSelect'], D.l7.autoSelect),
      maxSameProviderReplacementsPerDay: sanitizeInt(
        raw['l7.maxSameProviderReplacementsPerDay'],
        0,
        50,
        D.l7.maxSameProviderReplacementsPerDay,
      ),
    },
    names: {
      enabled: sanitizeBool(raw['names.enabled'], D.names.enabled),
      zones: sanitizeNameZones(raw['names.zones']),
      moveQuietDays: sanitizeInt(raw['names.moveQuietDays'], 0, 365, D.names.moveQuietDays),
    },
    lists: {
      enabled: sanitizeBool(raw['lists.enabled'], D.lists.enabled),
      jumpFactor: sanitizeInt(raw['lists.jumpFactor'], 2, 100, D.lists.jumpFactor),
      minOverlap: sanitizeRatio(raw['lists.minOverlap'], 0, 1, D.lists.minOverlap),
      heldDays: sanitizeInt(raw['lists.heldDays'], 1, 90, D.lists.heldDays),
      staleDays: sanitizeInt(raw['lists.staleDays'], 1, 365, D.lists.staleDays),
      defaultFetchHours: sanitizeInt(
        raw['lists.defaultFetchHours'],
        1,
        168,
        D.lists.defaultFetchHours,
      ),
      preferNames: sanitizeBool(raw['lists.preferNames'], D.lists.preferNames),
    },
    render: {
      enabled: sanitizeBool(raw['render.enabled'], D.render.enabled),
      namesPerEndpoint: sanitizeInt(
        raw['render.namesPerEndpoint'],
        1,
        5,
        D.render.namesPerEndpoint,
      ),
      backupNames: sanitizeInt(raw['render.backupNames'], 1, 5, D.render.backupNames),
      ipv6Mode: sanitizeEnum(
        raw['render.ipv6Mode'],
        ['off', 'auto-group-only', 'both'] as const,
        D.render.ipv6Mode,
      ),
      preferDistinctProviders: sanitizeBool(
        raw['render.preferDistinctProviders'],
        D.render.preferDistinctProviders,
      ),
      clients,
    },
    probe: {
      enabled: sanitizeBool(raw['probe.enabled'], D.probe.enabled),
      sources: {
        globalping: sanitizeBool(raw['probe.sources.globalping'], D.probe.sources.globalping),
        checkhost: sanitizeBool(raw['probe.sources.checkhost'], D.probe.sources.checkhost),
        ripeatlas: sanitizeBool(raw['probe.sources.ripeatlas'], D.probe.sources.ripeatlas),
        internal: sanitizeBool(raw['probe.sources.internal'], D.probe.sources.internal),
      },
      // From the censored-country list (resolveEdgeConfig); the default is for pure callers.
      countries: D.probe.countries,
      intervalMinutes: sanitizeInt(raw['probe.intervalMinutes'], 5, 1440, D.probe.intervalMinutes),
      suspectedIntervalMinutes: sanitizeInt(
        raw['probe.suspectedIntervalMinutes'],
        1,
        1440,
        D.probe.suspectedIntervalMinutes,
      ),
      perCountryLimit: sanitizeInt(raw['probe.perCountryLimit'], 1, 10, D.probe.perCountryLimit),
      hourlyBudget: sanitizeInt(raw['probe.hourlyBudget'], 0, 10_000, D.probe.hourlyBudget),
      // Floor 2: "unreachable" is agreement between distinct networks; a single
      // failing vantage can never be one.
      agreementVantages: sanitizeInt(
        raw['probe.agreementVantages'],
        2,
        10,
        D.probe.agreementVantages,
      ),
      networks: sanitizeEnum(raw['probe.networks'], PROBE_NETWORKS, D.probe.networks),
      ipv6: sanitizeBool(raw['probe.ipv6'], D.probe.ipv6),
      globalpingTestsPerHour: sanitizeInt(
        raw['probe.globalpingTestsPerHour'],
        0,
        100_000,
        D.probe.globalpingTestsPerHour,
      ),
    },
    country: {
      enabled: sanitizeBool(raw['country.enabled'], D.country.enabled),
      controlCountries: sanitizeCountryCodes(
        raw['country.controlCountries'],
        D.country.controlCountries,
      ),
      minProbes: sanitizeInt(raw['country.minProbes'], 2, 10, D.country.minProbes),
      minNetworks: sanitizeInt(raw['country.minNetworks'], 1, 5, D.country.minNetworks),
      minControls: sanitizeInt(raw['country.minControls'], 1, 5, D.country.minControls),
      blockedRounds: sanitizeInt(raw['country.blockedRounds'], 1, 5, D.country.blockedRounds),
      windowDays: sanitizeInt(raw['country.windowDays'], 1, 60, D.country.windowDays),
      standbyRecheckHours: sanitizeInt(
        raw['country.standbyRecheckHours'],
        1,
        168,
        D.country.standbyRecheckHours,
      ),
      preUseWaitMinutes: sanitizeInt(
        raw['country.preUseWaitMinutes'],
        0,
        60,
        D.country.preUseWaitMinutes,
      ),
      minProvenForExclusive: sanitizeInt(
        raw['country.minProvenForExclusive'],
        1,
        5,
        D.country.minProvenForExclusive,
      ),
      minWorking: sanitizeInt(raw['country.minWorking'], 1, 5, D.country.minWorking),
    },
  };
}

/** At most this many control countries (each one is a probe in every run). */
export const MAX_CONTROL_COUNTRIES = 5;

/**
 * Control countries as their canonical `DE US JP` spelling: codes split on
 * spaces or commas, upper-cased, deduplicated, at most MAX_CONTROL_COUNTRIES.
 * Anything that is not a two-letter code is dropped; nothing usable = default.
 */
export function sanitizeCountryCodes(v: unknown, dflt: string): string {
  const parts = Array.isArray(v) ? v : typeof v === 'string' ? v.split(/[\s,]+/) : [];
  const codes = [
    ...new Set(
      parts
        .filter((x): x is string => typeof x === 'string')
        .map((x) => x.trim().toUpperCase())
        .filter((x) => /^[A-Z]{2}$/.test(x)),
    ),
  ].slice(0, MAX_CONTROL_COUNTRIES);
  return codes.length > 0 ? codes.join(' ') : dflt;
}

/**
 * The control countries a run asks for: the setting's codes minus any country
 * on the censored-country list (a censored vantage cannot vouch for an edge).
 */
export function controlCountriesOf(
  cfg: Pick<EdgeConfig, 'country'>,
  listed: readonly string[],
): string[] {
  return cfg.country.controlCountries
    .split(' ')
    .filter((c) => /^[A-Z]{2}$/.test(c) && !listed.includes(c));
}

/**
 * The retired deployment-wide switch that let every DNS provider's account
 * front traffic (`edge.l7.dnsProvidersFront`). Each DNS account now carries
 * its own choice (`edgeProviderAccounts.frontsTraffic`); the switch's stored
 * value is read once, by `edgeProviderAccounts.migrateDnsFronting`, and put
 * back by `restoreDnsFrontingForRollback`.
 */
export const LEGACY_DNS_PROVIDERS_FRONT_KEY = 'edge.l7.dnsProvidersFront';

/**
 * The entry-name settings one naming scheme replaced (src/shared/entryNames.ts,
 * docs/edges.md "Names in apps"): the fleet labels and the url-test group name,
 * and the per-family overrides inside each `edge.render.clients.<family>` row.
 * Nothing reads them; `edgeRender:retireEntryLabels` removes what is stored.
 */
/**
 * The retired switch `edge.probe.networks` replaced ("Prefer residential
 * networks"): its stored value is read once, by
 * `seed.migrateProbeNetworks` (on = home networks only, off = any network),
 * and the row deleted; `seed.restoreProbeNetworksForRollback` writes it back.
 */
export const LEGACY_PREFER_EYEBALL_KEY = 'edge.probe.preferEyeball';

export const RETIRED_RENDER_LABEL_KEYS = [
  'edge.render.autoGroupName',
  'edge.render.primaryLabel',
  'edge.render.backupLabel',
  'edge.render.ipv6Label',
  'edge.render.ipLabel',
] as const;
export const RETIRED_RULE_LABEL_FIELDS = ['autoGroupName', 'primaryLabel', 'backupLabel'] as const;

export async function resolveEdgeConfig(db: DatabaseReader): Promise<EdgeConfig> {
  const paths = Object.keys(EDGE_KEYS) as RelayKeyPath[];
  // Parallel point reads (the analyticsConfig lesson: sequential awaits march a
  // slow datastore into the 1s UDF limit).
  const [values, clientValues, censored] = await Promise.all([
    Promise.all(paths.map((p) => readSetting(db, EDGE_KEYS[p]))),
    Promise.all(RENDER_CLIENT_FAMILIES.map((f) => readSetting(db, clientRuleKey(f)))),
    resolveCensoredCountries(db),
  ]);
  const raw: Partial<Record<RelayKeyPath, unknown>> = {};
  paths.forEach((p, i) => {
    raw[p] = values[i];
  });
  const rawClients: Partial<Record<RenderClientFamily, unknown>> = {};
  RENDER_CLIENT_FAMILIES.forEach((f, i) => {
    rawClients[f] = clientValues[i];
  });
  const cfg = sanitizeRelayConfig(raw, rawClients);
  return { ...cfg, probe: { ...cfg.probe, countries: censored.edgeChecks } };
}

/** Whole hours, 1..24: the header is read as an integer by the apps that honour it. */
export function sanitizeUpdateIntervalHours(v: unknown): number {
  return sanitizeInt(v, 1, 24, EDGE_DEFAULTS.updateIntervalHours);
}

/**
 * The refresh hint alone (one point read): the subscription route needs it on
 * every request and nothing else of the `edge.*` namespace.
 */
export async function resolveUpdateIntervalHours(db: DatabaseReader): Promise<number> {
  return sanitizeUpdateIntervalHours(await readSetting(db, EDGE_KEYS.updateIntervalHours));
}

/** The suspicion settings alone (lib/edges/trust.ts): read on every render of a lanes node. */
export async function resolveTrustSettings(db: DatabaseReader): Promise<{
  windowDays: number;
  firstWaveHours: number;
  maxFreshHolders: number;
  strikeSpacingHours: number;
  strikesToSuspect: number;
  strikeDays: number;
}> {
  const D = EDGE_DEFAULTS.trust;
  const [w, fw, m, sp, ts, sd] = await Promise.all([
    readSetting(db, EDGE_KEYS['trust.windowDays']),
    readSetting(db, EDGE_KEYS['trust.firstWaveHours']),
    readSetting(db, EDGE_KEYS['trust.maxFreshHolders']),
    readSetting(db, EDGE_KEYS['trust.strikeSpacingHours']),
    readSetting(db, EDGE_KEYS['trust.strikesToSuspect']),
    readSetting(db, EDGE_KEYS['trust.strikeDays']),
  ]);
  return {
    windowDays: sanitizeInt(w, 1, 14, D.windowDays),
    firstWaveHours: sanitizeInt(fw, 0, 72, D.firstWaveHours),
    maxFreshHolders: sanitizeInt(m, 1, 500, D.maxFreshHolders),
    strikeSpacingHours: sanitizeInt(sp, 0, 168, D.strikeSpacingHours),
    strikesToSuspect: sanitizeInt(ts, 1, 20, D.strikesToSuspect),
    strikeDays: sanitizeInt(sd, 1, 90, D.strikeDays),
  };
}

/** `edge.trust.promoteAfterDays` alone: the member's lane is read on every subscription fetch. */
export async function resolvePromoteAfterDays(db: DatabaseReader): Promise<number> {
  return sanitizeInt(
    await readSetting(db, EDGE_KEYS['trust.promoteAfterDays']),
    0,
    365,
    EDGE_DEFAULTS.trust.promoteAfterDays,
  );
}

/**
 * Drains that are too short for the refresh hint, as `edge.<code>` warnings
 * (never refusals). The rule itself is shared with the settings page
 * (`drainWarningCodes`, src/shared/contracts/edgeCodes.ts).
 */
export function drainWarnings(
  cfg: Pick<EdgeConfig, 'drainMinutes' | 'burnedDrainMinutes' | 'updateIntervalHours'>,
  originDrainMinutes?: number,
): string[] {
  return drainWarningCodes(cfg, originDrainMinutes).map((c) => `edge.${c}`);
}

// --- writes ----------------------------------------------------------------------

/**
 * Admin partial-PATCH → appSettings writes. Accepts either flat RelayKeyPath
 * keys ({ 'detect.windowMinutes': 15 }) or the nested shape ({ detect: {
 * windowMinutes: 15 } }); unknown keys are ignored. Scalars are stored as given
 * (the resolver sanitizes on read, so an invalid edit can never poison a read);
 * `render.clients.<family>` rules are sanitized on write (one JSON row each).
 * Returns the writes plus the touched paths (the audit payload — never values).
 */
export function edgeConfigWrites(patch: unknown): {
  writes: Array<{ key: string; value: string }>;
  changedKeys: string[];
} {
  const writes: Array<{ key: string; value: string }> = [];
  const changedKeys: string[] = [];
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) return { writes, changedKeys };
  const flat: Record<string, unknown> = {};
  const walk = (obj: Record<string, unknown>, prefix: string) => {
    for (const [k, val] of Object.entries(obj)) {
      const path = prefix ? `${prefix}.${k}` : k;
      if (path === 'render.clients' && val && typeof val === 'object') {
        for (const [fam, rule] of Object.entries(val as Record<string, unknown>)) {
          if (isRenderClientFamily(fam)) flat[`render.clients.${fam}`] = rule;
        }
        continue;
      }
      if (
        val &&
        typeof val === 'object' &&
        !Array.isArray(val) &&
        !(path in EDGE_KEYS) &&
        !path.startsWith('render.clients.')
      ) {
        walk(val as Record<string, unknown>, path);
      } else {
        flat[path] = val;
      }
    }
  };
  walk(patch as Record<string, unknown>, '');
  for (const [path, val] of Object.entries(flat)) {
    if (val === undefined) continue;
    if (path.startsWith('render.clients.')) {
      const fam = path.slice('render.clients.'.length);
      if (!isRenderClientFamily(fam)) continue;
      writes.push({ key: clientRuleKey(fam), value: JSON.stringify(sanitizeClientRule(val, fam)) });
      changedKeys.push(path);
      continue;
    }
    if (!(path in EDGE_KEYS)) continue;
    writes.push({ key: EDGE_KEYS[path as RelayKeyPath], value: JSON.stringify(val) });
    changedKeys.push(path);
  }
  return { writes, changedKeys };
}

// --- probe secrets (write-only) --------------------------------------------------

export const RELAY_SECRET_KEYS = {
  globalpingToken: 'edge.secret.probe.globalping.token',
  ripeAtlasKey: 'edge.secret.probe.ripeatlas.key',
} as const;

export interface RelaySecrets {
  globalpingToken: string;
  ripeAtlasKey: string;
}

const asStr = (raw: unknown): string => (typeof raw === 'string' ? raw : '');

/** DB value else the env fallback (EDGE_PROBE_GLOBALPING_TOKEN / EDGE_PROBE_RIPEATLAS_KEY). */
export async function resolveEdgeSecrets(db: DatabaseReader): Promise<RelaySecrets> {
  const [gp, ra] = await Promise.all([
    readSetting(db, RELAY_SECRET_KEYS.globalpingToken),
    readSetting(db, RELAY_SECRET_KEYS.ripeAtlasKey),
  ]);
  const dbOrEnv = (dbVal: unknown, env: string) => {
    const s = asStr(dbVal).trim();
    if (s.length > 0) return s;
    const e = process.env[env];
    return e && e.trim().length > 0 ? e : '';
  };
  return {
    globalpingToken: dbOrEnv(gp, 'EDGE_PROBE_GLOBALPING_TOKEN'),
    ripeAtlasKey: dbOrEnv(ra, 'EDGE_PROBE_RIPEATLAS_KEY'),
  };
}

export function edgeSecretStatus(s: RelaySecrets): {
  globalpingToken: boolean;
  ripeAtlasKey: boolean;
} {
  return { globalpingToken: s.globalpingToken.length > 0, ripeAtlasKey: s.ripeAtlasKey.length > 0 };
}

/** Blank = unchanged (the UI never round-trips secret values). */
export function edgeSecretWrites(patch: unknown): Array<{ key: string; value: string }> {
  if (!patch || typeof patch !== 'object') return [];
  const p = patch as Record<string, unknown>;
  const writes: Array<{ key: string; value: string }> = [];
  const put = (key: string, raw: unknown) => {
    const s = asStr(raw).trim();
    if (s.length > 0) writes.push({ key, value: JSON.stringify(s) });
  };
  put(RELAY_SECRET_KEYS.globalpingToken, p.globalpingToken);
  put(RELAY_SECRET_KEYS.ripeAtlasKey, p.ripeAtlasKey);
  return writes;
}

/** Millisecond views of the minute knobs, shared by the rotation machine + detector. */
export const edgeMs = {
  drain: (cfg: EdgeConfig) => cfg.drainMinutes * MIN,
  burnedDrain: (cfg: EdgeConfig) => cfg.burnedDrainMinutes * MIN,
  cooldown: (cfg: EdgeConfig) => cfg.cooldownMinutes * MIN,
  detectWindow: (cfg: EdgeConfig) => cfg.detect.windowMinutes * MIN,
  sniDrain: (cfg: EdgeConfig) => cfg.sniDrainMinutes * MIN,
};

// --- plumbing (constants, not settings) ------------------------------------------------------------

const PLUMBING_DEFAULTS = {
  /**
   * How long the provider may take to build an edge before the run fails: the
   * floor; a slow provider gets three times its typical build time
   * (`provisionTimeoutMsOf` in lib/edges/providers/capabilities.ts).
   */
  provisionTimeoutMs: 20 * MIN,
  /** How long to look for a resource whose create call was cut off. */
  discoveryTimeoutMs: 30 * MIN,
  /** Wall-clock cap of one rotation run; past it the run rolls back, else quarantines. */
  maxRotationMs: 120 * MIN,
  /** A running rotation checks the provider this often. */
  pollMs: 20_000,
  /** How long one step holds its claim before another worker may take it over. */
  opClaimMs: 60_000,
  /** Connect checks against a new edge before the run gives up on it. */
  verifyAttempts: 8,
  /** Tries to write the new address to the backend before rolling back. */
  maxFlipAttempts: 6,
  /** Tries to restore the previous state before the origin is quarantined. */
  maxRollbackAttempts: 6,
  /** Destroy passes (each may walk several resources) before the edge is left to the operator. */
  maxDestroyAttempts: 48,
  /** Resources one destroy pass may walk on one edge, in the provider's kind order. */
  maxDestroyStepsPerPass: 12,
  /** Automatic starts one reconcile pass may make (`edge.enabled` is the switch). */
  maxReconcileStartsPerTick: 1,
  /** After an automatic provision fails, upkeep provisions on that origin again only this much later. */
  autoProvisionBackoffMs: 60 * MIN,
  /** Report rows read per origin per evaluation; past it the window is `incomplete` (no rotation). */
  maxReportRowsPerEval: 2000,
  /** Per-step timeout of the authenticated front qualification session. */
  l7QualifyStepTimeoutMs: 10_000,
  /** Front re-proofs one reconcile pass may run (each is an outbound session, not a read). */
  l7MaxRequalifyPerTick: 6,
  /** How long a front qualification stays valid (its binding must also still match). */
  l7QualificationTtlMs: 60 * MIN,
  /** Affected-country evidence wait for a detector-triggered L7 replacement. */
  l7QualifyTimeoutMs: 15 * MIN,
  /** Gap between consecutive runs against the same external probe source within one batch. */
  probeSourceSpacingMs: 1500,
  /** Two blocked rounds closer than this are one look (the repeat is scheduled this far out). */
  countryRepeatMs: 30 * MIN,
  /** A name batch pairs with an address round finished at most this far from it. */
  countryHandshakePairMs: 60 * MIN,
  /** Two paired `path` batches closer than this count once. */
  countryHandshakeRepeatMs: 60 * MIN,
  /** Country-wide guard: this share of the edges checked there in the window turned blocked... */
  countryWideShare: 0.8,
  countryWideWindowMs: 120 * MIN,
  /** ...across at least this many groups and edges. */
  countryWideMinGroups: 2,
  countryWideMinEdges: 3,
};
export type EdgePlumbing = typeof PLUMBING_DEFAULTS;

/**
 * The machinery's timeouts, attempt caps, poll and claim intervals and
 * per-pass caps. Nothing here is an operator decision, so none of it is a
 * setting; tests and the edge-connection gate shorten them through
 * `__setEdgePlumbingForTests`.
 */
export const EDGE_PLUMBING: Readonly<EdgePlumbing> = { ...PLUMBING_DEFAULTS };

/** Test seam: override some plumbing constants; `null` restores every default. */
export function __setEdgePlumbingForTests(patch: Partial<EdgePlumbing> | null): void {
  Object.assign(EDGE_PLUMBING as EdgePlumbing, patch ?? PLUMBING_DEFAULTS);
}

/**
 * How long BEFORE a front qualification expires the reconcile cron renews it.
 * An expired proof makes the edge ineligible for rendering the moment it
 * lapses, so waiting for the expiry would flap a healthy front out of every
 * new subscription body until the next tick re-proves it. A quarter of the
 * TTL, never less than 15 minutes (a proof is an outbound session, not a
 * read) and never as much as half the TTL, so a fresh proof is not due again
 * at once.
 */
export function qualificationRenewLeadMs(): number {
  const ttl = EDGE_PLUMBING.l7QualificationTtlMs;
  return Math.min(Math.max(15 * MIN, ttl * 0.25), ttl / 2);
}

// --- per-origin knobs (one inheritance rule) ---------------------------------------------------------

/** The most replacements of one country's own addresses a day a budget may allow. */
export const MAX_AUDIENCE_REPLACES_PER_DAY = 10;

/** `{IR: 2}`: listed-shape codes only, each 0..MAX (anything else dropped). */
export function sanitizeCountryBudgets(raw: unknown): Record<string, number> {
  const out: Record<string, number> = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (const [k, val] of Object.entries(raw as Record<string, unknown>)) {
    const code = k.trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) continue;
    if (typeof val !== 'number' || !Number.isInteger(val)) continue;
    if (val < 0 || val > MAX_AUDIENCE_REPLACES_PER_DAY) continue;
    out[code] = val;
  }
  return out;
}

/** The knobs an origin may override, as stored on `relays` (absent = follow the fleet). */
export interface OriginOverrides {
  standbyPerRelay?: number;
  standbyPerListener?: number;
  cooldownMs?: number;
  maxRotationsPerDay?: number;
  drainMs?: number;
}

/**
 * ONE inheritance rule for every per-origin knob: the origin's own value when
 * it set one, else the fleet's (`edge.*`). Every reader goes through this, so a
 * fleet change applies to each origin that did not override it, and a
 * per-origin value (a drain, a cooldown, a daily cap, spares) is honoured by the
 * rotation machine, the reconcile and the detector alike.
 */
export function originPolicy(o: OriginOverrides, cfg: EdgeConfig) {
  return {
    standbyPerRelay: o.standbyPerRelay ?? cfg.standbyPerRelay,
    standbyPerListener: o.standbyPerListener ?? cfg.standbyPerListener,
    cooldownMs: o.cooldownMs ?? edgeMs.cooldown(cfg),
    maxRotationsPerDay: o.maxRotationsPerDay ?? cfg.maxRotationsPerRelayPerDay,
    drainMs: o.drainMs ?? edgeMs.drain(cfg),
  };
}
export type OriginPolicy = ReturnType<typeof originPolicy>;

/** The override fields an origin set, by their names in the admin contract. */
export function originOverrideNames(o: OriginOverrides): string[] {
  const out: string[] = [];
  if (o.standbyPerRelay !== undefined) out.push('standbyPerRelay');
  if (o.standbyPerListener !== undefined) out.push('standbyPerListener');
  if (o.cooldownMs !== undefined) out.push('cooldownMinutes');
  if (o.maxRotationsPerDay !== undefined) out.push('maxRotationsPerDay');
  if (o.drainMs !== undefined) out.push('drainMinutes');
  return out;
}

// --- bounds (the CMS reads these; `edgeConfig.test.ts` pins them against the sanitizer) ---------

/**
 * Per integer / ratio knob (flat path): the range `sanitizeRelayConfig` clamps
 * to. ONE table, read by the settings UI for its NumberFields and pinned by a
 * test against the sanitizer, so a bound can never drift between the two.
 */
export const EDGE_CONFIG_BOUNDS: Readonly<Record<string, { min: number; max: number }>> = {
  desiredPublishedDefault: { min: 1, max: MAX_DESIRED_PUBLISHED_DEFAULT },
  standbyPerRelay: { min: 0, max: 2 },
  standbyPerListener: { min: 0, max: 2 },
  drainMinutes: { min: 1, max: 7 * 1440 },
  burnedDrainMinutes: { min: 0, max: 7 * 1440 },
  updateIntervalHours: { min: 1, max: 24 },
  sniDrainMinutes: { min: 1, max: 30 * 1440 },
  cooldownMinutes: { min: 10, max: 1440 },
  maxRotationsPerRelayPerDay: { min: 1, max: 12 },
  maxConcurrentRotations: { min: 1, max: 10 },
  'detect.windowMinutes': { min: 5, max: 180 },
  'detect.minReporters': { min: 1, max: 500 },
  'detect.minEdgeReporters': { min: 1, max: 500 },
  'detect.spikeFactor': { min: 1.5, max: 20 },
  'detect.loadDropPct': { min: 10, max: 95 },
  'detect.minLoadUsers': { min: 1, max: 10_000 },
  'detect.staleWeight': { min: 0, max: 1 },
  'detect.suspectAt': { min: 0.3, max: 1 },
  'detect.clearBelow': { min: 0, max: 1 },
  'detect.clearAfterEvals': { min: 1, max: 24 },
  'detect.minBaselineSamples': { min: 12, max: 1008 },
  'detect.probeWeight': { min: 0, max: 1 },
  'detect.fleetBreakerPct': { min: 1, max: 100 },
  'detect.fleetRotationsPerDay': { min: 0, max: 500 },
  'detect.sustainedChecks': { min: 3, max: 500 },
  'detect.sustainedNetworks': { min: 2, max: 10 },
  'detect.sustainedMinutes': { min: 30, max: 2880 },
  'drainHold.maxDays': { min: 0, max: 90 },
  'drainHold.releaseAtKeys': { min: 0, max: 100_000 },
  'replacement.reblockHours': { min: 0, max: 168 },
  'replacement.freshBlockHours': { min: 0, max: 168 },
  'trust.promoteAfterDays': { min: 0, max: 365 },
  'trust.windowDays': { min: 1, max: 14 },
  'trust.firstWaveHours': { min: 0, max: 72 },
  'trust.maxFreshHolders': { min: 1, max: 500 },
  'trust.strikeSpacingHours': { min: 0, max: 168 },
  'trust.strikesToSuspect': { min: 1, max: 20 },
  'trust.strikeDays': { min: 1, max: 90 },
  'lanes.openReplacesPerDay': { min: 0, max: 50 },
  'lanes.openReplacesPerFleetDay': { min: 0, max: 500 },
  'audience.replacesPerDay': { min: 0, max: MAX_AUDIENCE_REPLACES_PER_DAY },
  'l7.maxSameProviderReplacementsPerDay': { min: 0, max: 50 },
  'names.moveQuietDays': { min: 0, max: 365 },
  'lists.jumpFactor': { min: 2, max: 100 },
  'lists.minOverlap': { min: 0, max: 1 },
  'lists.heldDays': { min: 1, max: 90 },
  'lists.staleDays': { min: 1, max: 365 },
  'lists.defaultFetchHours': { min: 1, max: 168 },
  'render.namesPerEndpoint': { min: 1, max: 5 },
  'render.backupNames': { min: 1, max: 5 },
  'probe.intervalMinutes': { min: 5, max: 1440 },
  'probe.suspectedIntervalMinutes': { min: 1, max: 1440 },
  'probe.perCountryLimit': { min: 1, max: 10 },
  'probe.hourlyBudget': { min: 0, max: 10_000 },
  'probe.agreementVantages': { min: 2, max: 10 },
  'probe.globalpingTestsPerHour': { min: 0, max: 100_000 },
  'country.minProbes': { min: 2, max: 10 },
  'country.minNetworks': { min: 1, max: 5 },
  'country.minControls': { min: 1, max: 5 },
  'country.blockedRounds': { min: 1, max: 5 },
  'country.windowDays': { min: 1, max: 60 },
  'country.standbyRecheckHours': { min: 1, max: 168 },
  'country.preUseWaitMinutes': { min: 0, max: 60 },
  'country.minProvenForExclusive': { min: 1, max: 5 },
  'country.minWorking': { min: 1, max: 5 },
  'render.clients.maxEntries': { min: 0, max: 20 },
};

/**
 * The config as flat `path: value` pairs (`detect.windowMinutes`, …), with the
 * per-family render rules kept as objects under `render.clients.<family>`. The
 * CMS diffs and resets against this shape.
 */
/** Settings stored as one object (a map), never walked into dotted paths. */
export const EDGE_OBJECT_PATHS: readonly string[] = ['audience.replacesPerDayByCountry'];

export function flattenEdgeConfig(cfg: EdgeConfig): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const walk = (obj: Record<string, unknown>, prefix: string) => {
    for (const [k, val] of Object.entries(obj)) {
      const path = prefix ? `${prefix}.${k}` : k;
      if (EDGE_OBJECT_PATHS.includes(path)) {
        out[path] = val;
        continue;
      }
      if (path === 'render.clients') {
        for (const [fam, rule] of Object.entries(val as Record<string, unknown>))
          out[`render.clients.${fam}`] = rule;
        continue;
      }
      if (val && typeof val === 'object' && !Array.isArray(val))
        walk(val as Record<string, unknown>, path);
      else out[path] = val;
    }
  };
  walk(cfg as unknown as Record<string, unknown>, '');
  return out;
}
