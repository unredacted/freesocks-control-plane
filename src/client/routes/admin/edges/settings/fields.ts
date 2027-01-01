/**
 * The settings page as data: which knob lives in which group, its label, unit,
 * one line of consequence, and extra words a search should find it by. Every
 * flat path of the `edge.*` namespace appears in exactly ONE group (pinned by
 * settings.test.ts) so a per-group save is unambiguous. Bounds and defaults
 * are NOT here: they come from the server (`EdgeConfigView.bounds` /
 * `.defaults`). The groups themselves are in ./groups.ts; the search over this
 * catalog is ./search.ts.
 */
import type { SettingsGroupId } from './groups';
import { KNOBS, KNOB_GROUPS } from '../names/lib/sniKnobs';

type FieldCopy = {
  path: string;
  label: string;
  helper: string;
  /** Other words for it (old names, what an operator might type). */
  keywords?: readonly string[];
};
type FieldShape =
  | { kind: 'switch' }
  | { kind: 'number'; unit?: string; step?: number }
  | { kind: 'select'; options: ReadonlyArray<{ value: string; label: string }> }
  | { kind: 'text'; maxLength: number };

/** A knob as written below, before its group is stamped on. */
export type FieldDef = FieldCopy & FieldShape;
export type Field = FieldDef & { group: SettingsGroupId };

const inGroup = (group: SettingsGroupId, defs: readonly FieldDef[]): Field[] =>
  defs.map((d) => ({ ...d, group }));

export const BASIC_SWITCHES: Field[] = inGroup('automatic', [
  {
    kind: 'switch',
    path: 'enabled',
    keywords: ['automation', 'master switch', 'detector', 'address automation'],
    label: 'Block detector',
    helper:
      'On: suspected blocks show under Action needed. Off: only what you start by hand. Automatically replace blocked addresses, under Common, turns this on and off with it. On alone, FCP only watches.',
  },
  {
    kind: 'switch',
    path: 'autoRotate',
    keywords: ['automatic replacement', 'rotate', 'replace blocked addresses'],
    label: 'Automatic replacement',
    helper:
      'On: an address that looks blocked is replaced without asking, on nodes that opted in. Off: suspicions only show under Action needed.',
  },
  {
    kind: 'switch',
    path: 'clientCheck.enabled',
    keywords: ['spare', 'tested location'],
    label: 'Replace without a spare using the app check',
    helper:
      "On: nobody has to test an address by hand. A new address in a node's locations is checked with FCP's sing-box and Xray clients, and a pass counts as the test. Off: the check only advises, and a new address waits for a test with a real session before it goes live.",
  },
  {
    kind: 'switch',
    path: 'render.enabled',
    keywords: ['subscription', 'edge-required'],
    label: 'Put fronted addresses into subscriptions',
    helper:
      'On: members of a fronted-only node get fronted addresses. Off: those members get no subscription.',
  },
  {
    kind: 'switch',
    path: 'probe.enabled',
    keywords: ['reachability', 'probes'],
    label: 'Reachability checks',
    helper:
      'On: addresses in use are checked from the watched countries on a schedule. Off: the detector has only member reports.',
  },
  {
    kind: 'switch',
    path: 'l7.autoSelect',
    keywords: ['cdn', 'hostname front', 'l7'],
    label: 'Let automation pick CDN fronts',
    helper:
      'On: automatic replacements and auto-provisioning may choose an L7 account. Off: CDN fronts are only made when you ask for one.',
  },
]);

export const BASIC_NUMBERS: Field[] = inGroup('automatic', [
  {
    kind: 'number',
    path: 'desiredPublishedDefault',
    keywords: ['pool size', 'addresses per node', 'in use'],
    label: 'Addresses in use per node',
    unit: 'addresses',
    helper: 'The pool size a new node starts with. Each node can override it.',
  },
  {
    kind: 'number',
    path: 'standbyPerRelay',
    keywords: ['spare', 'standby', 'reserve'],
    label: 'Spare addresses per node',
    unit: 'addresses',
    helper: 'Ready addresses kept spare so a replacement is instant. Each one is billed.',
  },
  {
    kind: 'number',
    path: 'standbyPerListener',
    keywords: ['spare', 'standby', 'transport', 'spares per transport'],
    label: 'Extra spares per transport',
    unit: 'addresses',
    helper:
      'Ready addresses per deployed transport, on top of Spare addresses per node under Common. Turning on automatic replacement sets this to 1 unless the app check is ready. Each one is billed.',
  },
  {
    kind: 'number',
    path: 'cooldownMinutes',
    keywords: ['rest', 'replacement'],
    label: 'Cooldown between replacements',
    unit: 'min',
    helper: 'How long a node rests after a replacement before automation may replace again.',
  },
  {
    kind: 'number',
    path: 'maxRotationsPerRelayPerDay',
    keywords: ['replacements per day', 'daily cap'],
    label: 'Replacements per node per day',
    unit: 'per day',
    helper: 'The daily cap on automatic replacements on one node.',
  },
  {
    kind: 'number',
    path: 'drainMinutes',
    keywords: ['retiring', 'destroy', 'replaced address'],
    label: 'Retiring time of a replaced address',
    unit: 'min',
    helper:
      'How long a replaced address keeps serving members before it is destroyed. Billed while it is retiring.',
  },
]);

export const AUTO_PROVISION: Field = inGroup('automatic', [
  {
    kind: 'switch',
    path: 'autoProvisionToDesired',
    keywords: ['buy', 'provision', 'pool size'],
    label: 'Provision up to the desired pool size automatically',
    helper:
      'On: addresses are bought without asking until every node reaches its pool size. Never while a spare waits for the slot, and never for an address that could only be a spare. Off: you add each address yourself.',
  },
])[0]!;

export const REPLACEMENT_FIELDS: Field[] = inGroup('replacement', [
  {
    kind: 'switch',
    path: 'autoPublishStandby',
    keywords: ['spare', 'put in use'],
    label: 'Put a spare in use when a pool slot is empty',
    helper:
      'On: a ready spare fills a missing slot on its own. Off: you put it in use by hand, and no address is bought for that slot meanwhile.',
  },
  {
    kind: 'switch',
    path: 'requireProviderHealth',
    keywords: ['health check', 'verify'],
    label: 'Wait for the provider health check',
    helper:
      'On: an address is verified only once the provider reports the node behind it healthy, where the provider can tell. Off: a successful connect is enough.',
  },
  {
    kind: 'switch',
    path: 'refreshMirrorsAfterFlip',
    keywords: ['storage mirrors', 's3'],
    label: 'Refresh stored mirrors after the pool changes',
    helper:
      'On: mirrored subscription copies are rebuilt right after the pool changes. Off: they catch up on the next scheduled refresh.',
  },
  {
    kind: 'number',
    path: 'burnedDrainMinutes',
    keywords: ['blocked', 'drain', 'retiring'],
    label: 'Retiring time of a blocked address',
    unit: 'min',
    helper:
      'A blocked address stays this long for members outside the blocking country who have not refreshed. 0 destroys it at once. A replaced address that is not blocked uses the retiring time under Common.',
  },
  {
    kind: 'number',
    path: 'updateIntervalHours',
    keywords: ['refresh interval', 'profile-update-interval', 'subscription'],
    label: 'How often apps check for a new address',
    unit: 'hours',
    helper:
      "Sent with a fronted node's subscription. Apps that honour it refetch this often and pick up a replaced address.",
  },
  {
    kind: 'switch',
    path: 'drainHold.enabled',
    keywords: ['drain hold', 'keep up', 'stale apps'],
    label: 'Keep replaced CDN fronts up for apps that have not refreshed',
    helper:
      'Most apps never refresh on their own. On: a replaced or blocked CDN front stays up after it retires until its apps refresh, or until the limit below. It costs next to nothing. Load balancer addresses are never kept.',
  },
  {
    kind: 'number',
    path: 'drainHold.maxDays',
    keywords: ['drain hold'],
    label: 'Keep a replaced CDN front up for at most',
    unit: 'days',
    helper:
      'Counted from when it was replaced. 0 never keeps one. An account at its address limit lets its oldest kept front go first.',
  },
  {
    kind: 'number',
    path: 'drainHold.releaseAtKeys',
    keywords: ['drain hold', 'keys'],
    label: 'Let it go when this few apps may still use it',
    unit: 'apps',
    helper:
      'Counted hourly: keys that fetched while the front was in use and not since. Unused keys never refresh, so this is rarely 0.',
  },
  {
    kind: 'number',
    path: 'sniDrainMinutes',
    keywords: ['server name', 'reality', 'drain'],
    label: 'Grace time of a retired SNI',
    unit: 'min',
    helper: 'How long a retired SNI stays valid on the node for members who still hold it.',
  },
  {
    kind: 'number',
    path: 'maxConcurrentRotations',
    keywords: ['replacements at once', 'concurrent'],
    label: 'Replacements running at once',
    unit: 'runs',
    helper: 'Fleet-wide limit. Further replacements are refused until one finishes.',
  },
  {
    kind: 'number',
    path: 'replacement.reblockHours',
    keywords: ['blocked again', 'hold', 'automatic replacement'],
    label: 'Hold when a replacement is blocked again within',
    unit: 'hours',
    helper:
      'If a replacement looks blocked this soon after going into use, automatic replacement of that transport on that node stops until you resume it. 0 never holds.',
  },
  {
    kind: 'number',
    path: 'replacement.freshBlockHours',
    keywords: ['fresh hostname', 'cdn blocked', 'pause'],
    label: 'Pause when a new hostname is blocked before use for',
    unit: 'hours',
    helper:
      'A new CDN hostname blocked in a country before anyone got it means the whole CDN is refused there. Automatic replacement for that country pauses this long and the address in use stays. Then one new hostname is tried. 0 never pauses.',
  },
  {
    kind: 'number',
    path: 'audience.replacesPerDay',
    keywords: ['own addresses', 'country budget', 'audience'],
    label: "A country's own addresses replaced per node",
    unit: 'a day',
    helper:
      "Replacements per day for a country on its own addresses on a node, per transport. Separate from the node's daily cap. 0 means by hand only.",
  },
]);

/** Trusted and open addresses, and suspicion (docs/edges.md "Address enumeration"). */
export const TRUST_FIELDS: Field[] = inGroup('trust', [
  {
    kind: 'number',
    path: 'trust.promoteAfterDays',
    keywords: ['trusted', 'free accounts', 'lanes'],
    label: 'Trusted addresses after',
    unit: 'days',
    helper:
      'On a node with trusted addresses, a free account this old is handed them; younger ones get the open addresses. Paid members get them at once.',
  },
  {
    kind: 'number',
    path: 'lanes.openReplacesPerDay',
    keywords: ['open lane', 'budget'],
    label: 'Open addresses replaced per node',
    unit: 'a day',
    helper:
      'Open addresses are expected to be blocked. They have their own budget, apart from the daily cap for trusted addresses.',
  },
  {
    kind: 'number',
    path: 'lanes.openReplacesPerFleetDay',
    keywords: ['open lane', 'budget', 'fleet'],
    label: 'Open addresses replaced in all',
    unit: 'a day',
    helper: 'The same budget across every node.',
  },
  {
    kind: 'number',
    path: 'trust.strikesToSuspect',
    keywords: ['suspicion', 'enumeration'],
    label: 'Suspect an account after',
    unit: 'strikes',
    helper:
      'A strike is a trusted address blocked soon after the account first got it, while few others had it. A suspected account gets open addresses only.',
  },
  {
    kind: 'number',
    path: 'trust.strikeDays',
    label: 'Strikes count for',
    unit: 'days',
    helper: 'Older strikes are deleted, so suspicion ends by itself.',
  },
  {
    kind: 'number',
    path: 'trust.strikeSpacingHours',
    label: 'At most one strike per account every',
    unit: 'hours',
    helper: 'One mass block never counts as several strikes.',
  },
  {
    kind: 'number',
    path: 'trust.windowDays',
    label: 'Handed out recently means within',
    unit: 'days',
    helper:
      'Only accounts that first got the address within this long before the block can get a strike. Records of who got which trusted address last as long as the address.',
  },
  {
    kind: 'number',
    path: 'trust.firstWaveHours',
    label: 'Not counted in an address\u2019s first',
    unit: 'hours',
    helper:
      'Accounts get a new address because it outranks theirs. A block in this window strikes none of them.',
  },
  {
    kind: 'number',
    path: 'trust.maxFreshHolders',
    label: 'No strike when more accounts got it recently than',
    unit: 'accounts',
    helper:
      'A brand-new address handed to many members at once tells nothing about any one of them.',
  },
]);

const IPV6_GLOBAL = [
  { value: 'both', label: 'IPv4 and IPv6 entries' },
  { value: 'auto-group-only', label: 'IPv6 only inside the automatic group' },
  { value: 'off', label: 'No IPv6 entries' },
] as const;

const PROBE_NETWORK_OPTIONS = [
  { value: 'home', label: 'Home networks only' },
  { value: 'home_first', label: 'Home networks first, topped up with data centres' },
  { value: 'any', label: 'Any network' },
] as const;

export const RENDER_GLOBAL_FIELDS: Field[] = inGroup('subscriptions', [
  {
    kind: 'number',
    path: 'render.namesPerEndpoint',
    keywords: ['sni', 'server names'],
    label: 'SNIs per member',
    unit: 'SNIs',
    helper:
      'SNIs one member gets for their main address. Apps with an Auto group get them all and skip a blocked one. Plain lists get the first only. Only for transports with growth-stable SNI selection.',
  },
  {
    kind: 'number',
    path: 'render.backupNames',
    keywords: ['sni', 'backup'],
    label: 'SNIs on the backup address',
    unit: 'SNIs',
    helper:
      'The same for the backup address, also only in apps with an Auto group. They differ from the main SNIs where possible.',
  },
  {
    kind: 'select',
    path: 'render.ipv6Mode',
    keywords: ['ipv6', 'ipv4'],
    label: 'IPv6 entries',
    helper: 'Whether members get the IPv6 entry of an address next to its IPv4 one.',
    options: IPV6_GLOBAL,
  },
  {
    kind: 'switch',
    path: 'render.preferDistinctProviders',
    keywords: ['providers', 'backup'],
    label: 'Spread a member across providers',
    helper:
      'On: the primary and backup entries of one member come from different providers when the pool allows. Off: assignment ignores the provider.',
  },
]);

/** Per-family rule fields (keys of `ClientRenderRule`). */
export type RuleField =
  | { kind: 'switch'; key: string; label: string; helper: string }
  | { kind: 'number'; key: string; label: string; helper: string; unit?: string }
  | { kind: 'text'; key: string; label: string; helper: string; maxLength: number }
  | {
      kind: 'select';
      key: string;
      label: string;
      helper: string;
      options: ReadonlyArray<{ value: string; label: string }>;
    };

export const RULE_FIELDS: RuleField[] = [
  {
    kind: 'switch',
    key: 'enabled',
    label: 'Give these apps a subscription',
    helper: 'Off: members using these apps on a fronted-only node get no subscription.',
  },
  {
    kind: 'switch',
    key: 'includeBackup',
    label: 'Include backup entries',
    helper: 'Off: only the primary address is handed out.',
  },
  {
    kind: 'switch',
    key: 'autoGroup',
    label: 'Add an automatic group',
    helper:
      'The "⚡ Auto (fastest)" group that picks the fastest entry, in formats that have groups.',
  },
  {
    kind: 'switch',
    key: 'dropTemplateEntries',
    label: "Drop the template's own node entries",
    helper: 'On: the entry that points at the node itself never reaches the member.',
  },
  {
    kind: 'number',
    key: 'maxEntries',
    label: 'Most entries',
    unit: 'entries',
    helper: '0 means no limit.',
  },
  {
    kind: 'select',
    key: 'order',
    label: 'Entry order',
    helper: 'Which entry a client lists first.',
    options: [
      { value: 'primary-first', label: 'Primary first' },
      { value: 'backup-first', label: 'Backup first' },
    ],
  },
  {
    kind: 'select',
    key: 'ipv6Mode',
    label: 'IPv6 entries',
    helper: 'Follow the fleet setting or override it for these apps.',
    options: [{ value: 'inherit', label: 'Follow the fleet setting' }, ...IPV6_GLOBAL],
  },
  {
    kind: 'select',
    key: 'encryption',
    label: 'Encrypted connections',
    helper:
      'Where a connection also exists with VLESS Encryption, which one these apps get. Changes nothing for a connection without one.',
    options: [
      { value: 'prefer', label: 'Encrypted first, plain as a fallback' },
      { value: 'only', label: 'Encrypted only' },
      { value: 'plain', label: 'Plain only' },
    ],
  },
];

export const FAMILY_LABELS: Record<string, string> = {
  singbox: 'sing-box clients',
  mihomo: 'Mihomo and Clash clients',
  'xray-links': 'Xray link lists',
  happ: 'Happ',
  hiddify: 'Hiddify',
  streisand: 'Streisand',
  v2rayng: 'v2rayNG',
  other: 'Every other client',
};
export const familyLabel = (family: string): string => FAMILY_LABELS[family] ?? family;
export const rulePath = (family: string): string => `render.clients.${family}`;

export const DETECTOR_FIELDS: Field[] = inGroup('detection', [
  {
    kind: 'number',
    path: 'detect.windowMinutes',
    label: 'Evaluation window',
    unit: 'min',
    helper: 'Member reports newer than this count toward a suspicion.',
  },
  {
    kind: 'number',
    path: 'detect.minReporters',
    label: 'Reporters needed per node',
    unit: 'members',
    helper: 'Distinct members that must report before reports can raise a suspicion.',
  },
  {
    kind: 'number',
    path: 'detect.minEdgeReporters',
    label: 'Reporters needed per address',
    unit: 'members',
    helper: 'Distinct members on one address before that address counts as the blocked one.',
  },
  {
    kind: 'number',
    path: 'detect.spikeFactor',
    label: 'Report spike factor',
    unit: 'x',
    step: 0.5,
    helper: 'How many times the usual report rate counts as a spike.',
  },
  {
    kind: 'number',
    path: 'detect.loadDropPct',
    label: 'Load drop',
    unit: '%',
    helper: 'The fall in connected users, against the same time of day, that corroborates a block.',
  },
  {
    kind: 'number',
    path: 'detect.minLoadUsers',
    label: 'Users needed for a load signal',
    unit: 'users',
    helper: 'Below this baseline a load drop is noise and is ignored.',
  },
  {
    kind: 'switch',
    path: 'detect.requireLoadCorroboration',
    label: 'Reports need a load drop to act',
    helper:
      'On: member reports alone never replace an address. Off: a report spike is enough on its own.',
  },
  {
    kind: 'number',
    path: 'detect.staleWeight',
    label: 'Weight of a stale report',
    step: 0.05,
    helper: 'A report from a member whose subscription predates the current pool counts this much.',
  },
  {
    kind: 'number',
    path: 'detect.probeWeight',
    label: 'Weight of reachability checks',
    step: 0.05,
    helper: 'How much a reachable to unreachable change in a country adds to the score.',
  },
  {
    kind: 'switch',
    path: 'detect.allowProbeOnlyAutoRotate',
    label: 'Reachability checks alone may replace',
    helper:
      'On: agreeing outside checks can trigger an automatic replacement without any member report. Off: they can only raise a suspicion.',
  },
  {
    kind: 'number',
    path: 'detect.suspectAt',
    label: 'Suspect at score',
    step: 0.05,
    helper: 'A node becomes suspected at or above this score.',
  },
  {
    kind: 'number',
    path: 'detect.clearBelow',
    label: 'Clear below score',
    step: 0.05,
    helper:
      'A suspicion starts clearing under this score. The server keeps it at least 0.05 under the suspect score.',
  },
  {
    kind: 'number',
    path: 'detect.clearAfterEvals',
    label: 'Quiet evaluations to clear',
    unit: 'evaluations',
    helper: 'Consecutive low scores before a suspicion is dropped.',
  },
  {
    kind: 'number',
    path: 'detect.minBaselineSamples',
    label: 'Baseline samples',
    unit: 'samples',
    helper:
      'Load samples needed before the baseline is trusted. Until then load cannot corroborate.',
  },
  {
    kind: 'number',
    path: 'detect.fleetBreakerPct',
    keywords: ['circuit breaker', 'brake', 'mass block'],
    label: 'Fleet brake',
    unit: '%',
    helper:
      'When more than this share of nodes, and at least three, look blocked at once, every automatic replacement is held. 100 turns the brake off.',
  },
  {
    kind: 'number',
    path: 'detect.fleetRotationsPerDay',
    keywords: ['fleet cap', 'automatic replacement'],
    label: 'Automatic replacements per day, all nodes',
    unit: 'per day',
    helper: 'A cap across the whole fleet, on top of the cap per node. 0 = none at all.',
  },
  {
    kind: 'number',
    path: 'detect.sustainedChecks',
    keywords: ['never reached', 'blocked'],
    label: 'Failed checks for an address never reached',
    unit: 'checks',
    helper:
      'An address never reached from a listed country counts as blocked there after this many failed checks, if the node’s other addresses are reached from there.',
  },
  {
    kind: 'number',
    path: 'detect.sustainedNetworks',
    label: 'Networks among those checks',
    unit: 'networks',
    helper: 'The failed checks must come from at least this many networks.',
  },
  {
    kind: 'number',
    path: 'detect.sustainedMinutes',
    label: 'Over at least',
    unit: 'min',
    helper: 'Time between the first failed check and the newest.',
  },
]);

export const PROBE_SOURCE_FIELDS: Field[] = inGroup('probes', [
  {
    kind: 'switch',
    path: 'probe.sources.globalping',
    label: 'Globalping',
    helper: 'Community vantage points. A token raises the free allowance.',
  },
  {
    kind: 'switch',
    path: 'probe.sources.checkhost',
    label: 'check-host',
    helper: 'A second public network of vantage points, no credential needed.',
  },
  {
    kind: 'switch',
    path: 'probe.sources.ripeatlas',
    label: 'RIPE Atlas',
    helper: 'Needs an API key with credits. Measurements are created private.',
  },
  {
    kind: 'switch',
    path: 'probe.sources.internal',
    label: 'Internal connect check',
    helper:
      'A connect from the control plane itself. Proves the address is up, not that a country can reach it.',
  },
]);

export const PROBE_FIELDS: Field[] = inGroup('probes', [
  {
    kind: 'number',
    path: 'probe.intervalMinutes',
    label: 'Check interval',
    unit: 'min',
    helper: 'How often every address in use is checked.',
  },
  {
    kind: 'number',
    path: 'probe.suspectedIntervalMinutes',
    label: 'Interval while suspected',
    unit: 'min',
    helper: 'A suspected node is checked this often instead.',
  },
  {
    kind: 'number',
    path: 'probe.perCountryLimit',
    label: 'Vantage points per country',
    unit: 'vantages',
    helper: 'How many vantage points one run asks for in each country.',
  },
  {
    kind: 'number',
    path: 'probe.agreementVantages',
    label: 'Vantages that must agree',
    unit: 'vantages',
    helper: 'Distinct networks that must fail before a country counts as unreachable.',
  },
  {
    kind: 'number',
    path: 'probe.hourlyBudget',
    keywords: ['budget', 'runs'],
    label: 'Hourly budget',
    unit: 'runs per hour',
    helper: 'Outside check runs allowed per hour. 0 stops outside checks.',
  },
  {
    kind: 'select',
    path: 'probe.networks',
    keywords: ['globalping', 'residential', 'home networks', 'eyeball', 'data centres'],
    label: 'Globalping probe networks',
    helper:
      'Which networks Globalping checks come from. Home networks see what members see, but a country with few of them gets fewer results. Control countries use any probe.',
    options: PROBE_NETWORK_OPTIONS,
  },
  {
    kind: 'switch',
    path: 'probe.ipv6',
    keywords: ['ipv6'],
    label: 'Check IPv6 paths',
    helper: 'Applies to node and custom targets. Address targets follow the IPv6 entries setting.',
  },
  {
    kind: 'number',
    path: 'probe.globalpingTestsPerHour',
    keywords: ['budget', 'credits', 'cost'],
    label: 'Globalping tests per hour',
    unit: 'tests per hour',
    helper:
      'All Globalping tests per hour, for reachability rounds, in-country SNI checks and SNI timing. SNI checks keep their share. A reachability round over the rest runs without Globalping. Past the free 500 an hour with a token, each test costs a credit.',
  },
]);

/** Checks of every edge from each censored country (edgeCountry.ts). */
export const COUNTRY_FIELDS: Field[] = inGroup('country-checks', [
  {
    kind: 'switch',
    path: 'country.enabled',
    keywords: ['per country', 'censored countries', 'controls'],
    label: 'Check addresses from each country',
    helper:
      'On: each address and spare gets a result per country, with a few uncensored control countries asked too. Off: reachability checks work as before.',
  },
  {
    kind: 'text',
    path: 'country.controlCountries',
    keywords: ['controls', 'uncensored'],
    label: 'Control countries',
    maxLength: 20,
    helper:
      'Country codes, like DE US JP. One vantage each per run. They tell a blocked address from a broken one.',
  },
  {
    kind: 'number',
    path: 'country.minProbes',
    label: 'Vantages needed',
    unit: 'vantages',
    helper: 'Fewer vantages with an answer from a country decide nothing there.',
  },
  {
    kind: 'number',
    path: 'country.minNetworks',
    label: 'Networks needed',
    unit: 'networks',
    helper: 'Those vantages must sit in at least this many networks.',
  },
  {
    kind: 'number',
    path: 'country.minControls',
    label: 'Controls that must work',
    unit: 'controls',
    helper:
      'Blocked needs this many controls to reach the address in the same round. The control plane counts as one. Otherwise the address is down, not blocked.',
  },
  {
    kind: 'number',
    path: 'country.blockedRounds',
    label: 'Blocked rounds before it counts',
    unit: 'rounds',
    helper: 'At least 30 minutes apart. Working again takes one round.',
  },
  {
    kind: 'number',
    path: 'country.windowDays',
    label: 'How long a result stands',
    unit: 'days',
    helper: 'Without a new decided round, a result lapses to not known after this.',
  },
  {
    kind: 'number',
    path: 'country.standbyRecheckHours',
    label: 'Spare check interval',
    unit: 'h',
    helper: 'Spares are checked from every country this often.',
  },
  {
    kind: 'number',
    path: 'country.preUseWaitMinutes',
    label: 'Wait for the first round',
    unit: 'min',
    helper:
      'A new address waits this long for its first check before a setup run or a replacement goes on. Not known never holds it.',
  },
  {
    kind: 'number',
    path: 'country.minProvenForExclusive',
    label: 'Working addresses before they are used alone',
    unit: 'addresses',
    helper:
      'With members ordered by country and fewer working addresses than this, working and not yet known addresses are shared out together.',
  },
  {
    kind: 'number',
    path: 'country.minWorking',
    keywords: ['automatic replacement', 'backup'],
    label: 'Working addresses to keep in each country',
    unit: 'addresses',
    helper:
      'An address blocked in a country is replaced automatically while fewer than this many others work there. With 1, it is replaced only when no other works there.',
  },
]);

export const L7_FIELDS: Field[] = inGroup('cdn-fronts', [
  {
    kind: 'number',
    path: 'l7.maxSameProviderReplacementsPerDay',
    keywords: ['cdn', 'same provider'],
    label: 'Same-provider replacements per node per day',
    unit: 'per day',
    helper:
      'A new hostname on the same CDN shares its addresses, so repeating it rarely helps. 0 forbids it.',
  },
]);

/** Names for load balancer addresses; the zones are a checklist of their own (`names.zones`). */
export const NAMES_FIELDS: Field[] = inGroup('address-hostnames', [
  {
    kind: 'switch',
    path: 'names.enabled',
    keywords: ['dns', 'hostname', 'load balancer', 'ip'],
    label: 'Give load balancer addresses a hostname',
    helper:
      'On: each new address gets a hostname in one of the zones below, and members dial it. Apps with an Auto group also get the IP as a fallback. Off: members get IPs again. Existing hostnames stay until their address goes.',
  },
  {
    kind: 'number',
    path: 'names.moveQuietDays',
    keywords: ['dns', 'hostname', 'move'],
    label: 'Move a hostname to its replacement at most every',
    unit: 'days',
    helper:
      'A replaced address passes its hostname to the new one, so members need no update. If the new address is blocked within this window, the next one gets a new hostname. 0 never moves one.',
  },
]);

/** Country lists (convex/countryLists.ts): community lists of what works, or is blocked, in a country. */
export const LIST_FIELDS: Field[] = inGroup('country-lists', [
  {
    kind: 'switch',
    path: 'lists.enabled',
    keywords: ['country lists', 'evidence', 'community'],
    label: 'Use country lists',
    helper:
      'On: lists are fetched on schedule and count as evidence. Off: nothing fetches or reads them. You can still add and read lists by hand.',
  },
  {
    kind: 'number',
    path: 'lists.jumpFactor',
    label: 'Hold a version that grew or shrank by more than',
    unit: 'times',
    helper: 'A list that changes this much is likely broken. It waits for you.',
  },
  {
    kind: 'number',
    path: 'lists.minOverlap',
    label: 'Hold a version sharing less than',
    unit: 'share (0 to 1)',
    step: 0.05,
    helper:
      'How much a new version must share with the one in use. Below this it waits for you, even at the same size.',
  },
  {
    kind: 'number',
    path: 'lists.heldDays',
    label: 'Throw away a waiting version after',
    unit: 'days',
    helper: 'A version nobody decided on goes after this long. The one in use stays.',
  },
  {
    kind: 'number',
    path: 'lists.staleDays',
    label: 'A list is stale after',
    unit: 'days',
    helper:
      'When its source has not confirmed it for this long, nothing reads it. A fetch with the same content confirms it again.',
  },
  {
    kind: 'number',
    path: 'lists.defaultFetchHours',
    label: 'A new list is fetched every',
    unit: 'hours',
    helper: 'Each list can change its own schedule.',
  },
  {
    kind: 'switch',
    path: 'lists.preferNames',
    keywords: ['allowlist', 'prefer', 'sni', 'works there'],
    label: 'Prefer SNIs on allowlists',
    helper:
      'On: members in a country get the SNIs on its lists of what works before ones nobody has judged, for each list set to prefer its SNIs. SNIs marked Works there still come first, and one marked Blocked there is never given. Off: no list changes what members get.',
  },
]);

/** The per-country budgets' own path (`{IR: 2}`; a country left out follows the line above). */
export const AUDIENCE_BUDGETS_PATH = 'audience.replacesPerDayByCountry';

/** The zone checklist's own path (a list of zone ids). */
export const NAME_ZONES_PATH = 'names.zones';

/** The knobs of each group, in page order. */
export const GROUP_FIELDS: Record<SettingsGroupId, readonly Field[]> = {
  automatic: [...BASIC_SWITCHES, ...BASIC_NUMBERS, AUTO_PROVISION],
  replacement: REPLACEMENT_FIELDS,
  trust: TRUST_FIELDS,
  detection: DETECTOR_FIELDS,
  probes: [...PROBE_SOURCE_FIELDS, ...PROBE_FIELDS],
  'country-checks': COUNTRY_FIELDS,
  countries: [],
  snis: [],
  subscriptions: RENDER_GLOBAL_FIELDS,
  'cdn-fronts': L7_FIELDS,
  'address-hostnames': NAMES_FIELDS,
  'country-lists': LIST_FIELDS,
  delivery: [],
  'client-check': [],
};

/** Every knob of the catalog. */
export const ALL_FIELDS: readonly Field[] = Object.values(GROUP_FIELDS).flat();

/**
 * Every flat config path a group saves with its one Save. Subscriptions also
 * owns each client family's rule (`families`, known only from the server view).
 */
export function groupPaths(group: SettingsGroupId, families: readonly string[] = []): string[] {
  const own = GROUP_FIELDS[group].map((f) => f.path);
  if (group === 'replacement') return [...own, AUDIENCE_BUDGETS_PATH];
  if (group === 'address-hostnames') return [...own, NAME_ZONES_PATH];
  if (group === 'subscriptions') return [...own, ...families.map(rulePath)];
  return own;
}

/**
 * One row of the page a search can find: a knob from above, or a control that
 * is not one knob (a write-only credential, a checklist, a card with its own
 * actions).
 */
export interface SettingEntry {
  /** The flat path of a knob, else a stable id of its own. */
  id: string;
  group: SettingsGroupId;
  label: string;
  helper: string;
  keywords?: readonly string[];
  /** The stored key, as the docs and the API spell it (`edge.drainMinutes`). */
  key?: string;
  /** The config paths it shows: it is changed when any of them is off its default. */
  paths: readonly string[];
}

const fieldEntry = (f: Field): SettingEntry => ({
  id: f.path,
  group: f.group,
  label: f.label,
  helper: f.helper,
  keywords: f.keywords,
  key: `edge.${f.path}`,
  paths: [f.path],
});

/** The rows that are not one knob, by id. */
export const ENTRY_IDS = {
  globalpingToken: 'secrets.globalpingToken',
  ripeAtlasKey: 'secrets.ripeAtlasKey',
  probeCountries: 'probe.countries',
  countryBudgets: AUDIENCE_BUDGETS_PATH,
  trustCounts: 'trust.counts',
  runCost: 'country.runCost',
  clientRules: 'render.clients',
  nameZones: NAME_ZONES_PATH,
  freedom: 'freedom.edgesOnly',
  deliveryPlaces: 'delivery.places',
  clientCheck: 'clientCheck.status',
  /** Everyday rows only (settings/everyday.ts): no Advanced group holds them. */
  pause: 'maintenance.pause',
  panelRead: 'manage.observe',
  panelChanges: 'manage.enabled',
  fleetToken: 'nodes.fleetToken',
  censored: 'countries.censored',
  countryDelivery: 'countries.delivery',
  sniLists: 'sni.enabled',
  sniAutoTest: 'sni.autoConfirm',
  sniRouter: 'sni.routerEnabled',
  sniChecksInside: 'sni.vantage',
  sniFinding: 'sni.finding',
} as const;

/** The search entry of one numeric SNI knob (names/lib/sniKnobs.ts), by the knob's id. */
/** Knobs whose `edge.sni.*` key is not their own name (convex/lib/sniConfig.ts `SNI_KEYS`). */
const SNI_KNOB_PATHS: Record<string, string> = {
  autoTestRetryAfterHours: 'autoTest.retryAfterHours',
  routerGuardHourUtc: 'router.guardHourUtc',
};
export const sniKnobEntryId = (knobId: string): string => `sni.knob.${knobId}`;

/** Every row a search can find, in page order. `families` are the server view's client families. */
export function settingEntries(families: readonly string[] = []): SettingEntry[] {
  const fields = (group: SettingsGroupId) => GROUP_FIELDS[group].map(fieldEntry);
  const E = ENTRY_IDS;
  return [
    ...fields('automatic'),
    ...fields('replacement'),
    {
      id: E.countryBudgets,
      group: 'replacement',
      label: "Each country's own budget",
      helper:
        'One number per censored country for its own addresses. A blank follows the line above.',
      keywords: ['own addresses', 'country budget', 'audience', 'per country'],
      key: `edge.${AUDIENCE_BUDGETS_PATH}`,
      paths: [AUDIENCE_BUDGETS_PATH],
    },
    ...fields('trust'),
    {
      id: E.trustCounts,
      group: 'trust',
      label: 'Suspected accounts',
      helper: "How many accounts are suspected now, and today's strikes. Counts only.",
      keywords: ['strikes', 'suspicion'],
      paths: [],
    },
    ...fields('detection'),
    ...PROBE_SOURCE_FIELDS.map(fieldEntry),
    {
      id: E.globalpingToken,
      group: 'probes',
      label: 'Globalping token',
      helper: 'Write only. A token raises the free Globalping allowance.',
      keywords: ['credentials', 'api key', 'secret'],
      paths: [],
    },
    {
      id: E.ripeAtlasKey,
      group: 'probes',
      label: 'RIPE Atlas key',
      helper: 'Write only. RIPE Atlas needs an API key with credits.',
      keywords: ['credentials', 'api key', 'secret'],
      paths: [],
    },
    {
      id: E.probeCountries,
      group: 'probes',
      label: 'Countries to check from',
      helper: 'The censored countries with "Check addresses from here" on.',
      keywords: ['vantage', 'censored countries', 'coverage'],
      key: 'edge.probe.countries',
      paths: [],
    },
    ...PROBE_FIELDS.map(fieldEntry),
    {
      id: E.runCost,
      group: 'country-checks',
      label: 'Vantage points per Globalping run',
      helper: 'What one run for an IPv4 address asks for, as typed.',
      keywords: ['globalping', 'cost', 'budget', 'credits', 'tests'],
      paths: [],
    },
    ...fields('country-checks'),
    {
      id: E.censored,
      group: 'countries',
      label: 'Censored countries',
      helper: 'The countries FCP watches, and which ones addresses and SNIs are checked from.',
      keywords: ['censored list', 'add a country', 'watched countries', 'check from here'],
      key: 'delivery.censoredCountries',
      paths: [],
    },
    {
      id: E.countryDelivery,
      group: 'countries',
      label: 'Delivery by country',
      helper: 'Which modes and exits members in each censored country get first.',
      keywords: ['delivery', 'steer', 'exit', 'country modes', 'ask the country'],
      paths: [],
    },
    {
      id: E.sniLists,
      group: 'snis',
      label: 'SNI lists',
      helper: 'FCP checks the SNIs of every SNI list and can send them to nodes.',
      keywords: ['sni', 'reality', 'server names'],
      key: 'edge.sni.enabled',
      paths: [],
    },
    {
      id: E.sniAutoTest,
      group: 'snis',
      label: 'Test new SNIs with the app check',
      helper: 'A new SNI is tested on each node by FCP itself, not by hand.',
      keywords: ['auto confirm', 'app check', 'client check', 'sing-box', 'xray'],
      key: 'edge.sni.autoConfirm',
      paths: [],
    },
    {
      id: E.sniRouter,
      group: 'snis',
      label: 'Lists with a site per SNI',
      helper: 'A new list can send each SNI to its own site, through a router on the node.',
      keywords: ['router', 'cover site', 'per sni'],
      key: 'edge.sni.router.enabled',
      paths: [],
    },
    {
      id: E.sniChecksInside,
      group: 'snis',
      label: 'Checks from inside',
      helper: 'SNIs are checked from networks inside the censored countries.',
      keywords: ['vantage', 'inside', 'in-country', 'checks from inside'],
      key: 'edge.sni.vantage.enabled',
      paths: [],
    },
    {
      id: E.sniFinding,
      group: 'snis',
      label: 'Finding SNIs',
      helper: 'Networks searched for new SNIs, the top-sites search and imports.',
      keywords: ['hunt', 'find more', 'networks', 'top sites', 'import'],
      paths: [],
    },
    ...KNOBS.map((k): SettingEntry => ({
      id: sniKnobEntryId(k.id),
      group: 'snis',
      key: `edge.sni.${k.group === 'find' ? 'hunt.' : k.group === 'checks' ? 'vantage.' : ''}${SNI_KNOB_PATHS[k.key] ?? k.key}`,
      label: k.label,
      helper: k.help,
      keywords: [KNOB_GROUPS.find((g) => g.id === k.group)?.title ?? '', k.unit],
      paths: [],
    })),
    ...fields('subscriptions'),
    {
      id: E.clientRules,
      group: 'subscriptions',
      label: 'Apps',
      helper:
        'For each kind of app: whether it gets a subscription, backup entries, the automatic group, the most entries, entry order and IPv6.',
      keywords: [
        ...Object.values(FAMILY_LABELS),
        ...RULE_FIELDS.map((f) => f.label),
        'rendering',
        'apps',
      ],
      key: 'edge.render.clients',
      paths: families.map(rulePath),
    },
    ...fields('cdn-fronts'),
    ...fields('address-hostnames'),
    {
      id: E.nameZones,
      group: 'address-hostnames',
      label: 'Zones for hostnames',
      helper: 'The DNS zones FCP writes address hostnames in.',
      keywords: ['dns', 'domain', 'records'],
      key: `edge.${NAME_ZONES_PATH}`,
      paths: [NAME_ZONES_PATH],
    },
    ...fields('country-lists'),
    {
      id: E.freedom,
      group: 'delivery',
      label: 'Freedom modes only through fronted addresses',
      helper: "Freedom members get fronted addresses or nothing, never a node's own address.",
      keywords: ['direct', 'held back', 'withheld'],
      key: 'edge.freedom.edgesOnly',
      paths: [],
    },
    {
      id: E.deliveryPlaces,
      group: 'delivery',
      label: 'Places that get fronted addresses only',
      helper:
        'Places whose members get fronted addresses or nothing. Release one whose node was deleted.',
      keywords: ['delivery bindings', 'keep dark', 'release', 'direct delivery', 'unavailable'],
      paths: [],
    },
    {
      id: E.clientCheck,
      group: 'client-check',
      label: 'App check',
      helper: 'Whether the app check answers, and the clients it runs. Check now asks again.',
      keywords: ['client check', 'sing-box', 'xray', 'mihomo', 'health', 'service', 'check now'],
      paths: [],
    },
  ];
}
