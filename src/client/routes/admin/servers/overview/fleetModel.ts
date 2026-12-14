/**
 * The Overview's hero, Nodes card, country cards, Getting started card and the
 * Servers top bar (fleet chip + search), as data (pure; unit-tested in
 * fleetModel.test.ts). overviewModel.ts keeps the Action needed list; this
 * module only reads what the page already holds:
 *
 *   actionSummary(severities)   THE problem count: Action needed's lines, by severity;
 *                               the badge and fleet chip show the total
 *   overviewVerdict(input)      the highest priority condition
 *   overviewHeadline(input)     online nodes and connected people
 *   heroStats(input)            Fronted nodes, Traffic today, Countries with a block
 *                               (a figure not known is left out, never shown as 0)
 *   nodeLines(rows, nodes)      the Nodes card's rows, worst first (sortNodeLines)
 *   waysInChip(row)             "Fronted · 3", "Direct", "Added by hand"
 *   mergeBars(lists)            the worst mark per half hour over several bar lists
 *   countryCards(countries, nodes)  one card per censored country
 *   gettingStarted(input)       the next task until the first node is fronted
 *   fleetTones(rows)            one tone per node for the fleet chip's dots
 *   fleetChipWords(a, tones, incomplete)  the fleet chip's words
 *   searchFleet(query, input)   the top bar's search: nodes, countries, addresses
 *
 * Words follow docs/servers.md: plain, short, no dashes.
 */
import type { CheckMark, NodeView } from '@shared/contracts/servers';
import { splitLead } from '@client/lib/splitLead';
import { countryLabel, type NodeHint } from '../lib/words';
import { ROW_PILL, rowHref, type NodeRow, type RowDot } from '../lib/nodesTable';
import { serversPaths } from '../lib/routes';
import { edgesPaths } from '../../edges/lib/routes';
import { formatBytes } from '../../edges/lib/format';
import { countryCard, wayCount } from '../../edges/countries/countriesWords';
import type { PillKind, UiTone } from '../ui/parts';
import type { Severity } from './overviewModel';

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString('en')} ${n === 1 ? one : many}`;

/** One stat (the shape ui/StatTiles.svelte draws). */
export interface Stat {
  label: string;
  value: string | number | null;
  unit?: string;
  sub?: string;
  qualifier?: string;
}

// --- the problem count ------------------------------------------------------------------------------

/**
 * Count issues by kind. Notes have their own count and never add to the total. The
 * Overview and the fleet chip on the other tabs use the same total.
 */
export interface ActionSummary {
  total: number;
  critical: number;
  warnings: number;
  notes: number;
  /** The worst line's tone ('muted' when there is none). */
  tone: UiTone;
}

export function actionSummary(severities: readonly Severity[]): ActionSummary {
  const critical = severities.filter((s) => s === 'critical').length;
  const warnings = severities.filter((s) => s === 'warning').length;
  const notes = severities.length - critical - warnings;
  return {
    total: critical + warnings,
    critical,
    warnings,
    notes,
    tone: critical > 0 ? 'bad' : warnings > 0 ? 'warn' : notes > 0 ? 'info' : 'muted',
  };
}

// --- the verdict ------------------------------------------------------------------------------------

export interface VerdictInput {
  /** A row can report a problem before there is a matching Action needed group. */
  tones?: readonly UiTone[];
  countries?: readonly CountryCardInput[];
  /** The fleet's node numbers (`fleetNodeCounts`; null: no node listed). */
  nodes: { online: number; total: number; offline?: number } | null;
  /** The severity of each Action needed line ("For later" left out). */
  severities: readonly Severity[];
  /** A personal acknowledgment does not establish good health. */
  acknowledged?: Severity;
  /** A failed contributing read prevents a healthy verdict. */
  incomplete: boolean;
  /** A backend's panel could not be read. */
  nodesUnread: boolean;
  stale?: boolean;
  /** Any backend at all. */
  anyBackend: boolean;
}

export interface Verdict {
  tone: UiTone;
  label: string;
}

function nodeWarning(tones: readonly UiTone[]): Verdict | null {
  const critical = tones.filter((t) => t === 'bad').length;
  const warnings = tones.filter((t) => t === 'warn').length;
  if (critical) return { tone: 'bad', label: plural(critical, 'critical node') };
  if (warnings)
    return {
      tone: 'warn',
      label: plural(warnings, 'node') + (warnings === 1 ? ' needs review' : ' need review'),
    };
  return null;
}

/** The count badge already gives the total. Lead with the most important condition. */
export function overviewVerdict(v: VerdictInput): Verdict {
  const a = actionSummary(v.severities);
  const nodes = v.nodes && v.nodes.total > 0 ? v.nodes : null;
  const offline = nodes ? (nodes.offline ?? nodes.total - nodes.online) : 0;
  if (nodes && nodes.online === 0 && offline > 0 && !v.nodesUnread && !v.stale && !v.incomplete)
    return { tone: 'bad', label: 'No nodes online' };
  if (a.critical > 0) return { tone: 'bad', label: plural(a.critical, 'critical issue') };
  if (v.nodesUnread) return { tone: 'warn', label: 'Backend data incomplete' };
  if (v.incomplete) return { tone: 'warn', label: 'Some checks unavailable' };
  if (v.stale) return { tone: 'warn', label: 'Last known status' };
  if (offline > 0) return { tone: 'warn', label: `${plural(offline, 'node')} offline` };
  const warning = nodeWarning(v.tones ?? []);
  if (warning?.tone === 'bad') return warning;
  if (a.warnings > 0) return { tone: 'warn', label: plural(a.warnings, 'warning') };
  if (warning) return warning;
  if (v.countries?.some(countryBlocks)) return { tone: 'warn', label: 'Country blocks detected' };
  if (v.acknowledged && v.acknowledged !== 'info')
    return { label: 'Acknowledged', tone: v.acknowledged === 'critical' ? 'bad' : 'warn' };
  if (a.notes > 0) return { tone: 'info', label: plural(a.notes, 'note') };
  if (!v.anyBackend) return { tone: 'muted', label: 'Not set up yet' };
  if (!nodes) return { tone: 'muted', label: 'No nodes yet' };
  if (nodes.online === 0) return { tone: 'muted', label: 'No active nodes' };
  if (v.countries?.some((c) => c.totals.addresses.unknown > 0 || !hasCountryResult(c)))
    return { tone: 'info', label: 'Country checks incomplete' };
  return { tone: 'ok', label: 'All working' };
}

// --- the headline -----------------------------------------------------------------------------------

/** The fleet's node numbers: the hero's headline, the verdict and the Nodes card all read these. */
export interface NodeCounts {
  /** Every row the Nodes card lists (and the Nodes tab): nodes, retiring nodes, origins added by hand. */
  total: number;
  /** Rows serving members now. */
  online: number;
  /** Rows that should serve and do not (a switched-off or retiring node is not offline). */
  offline: number;
}

/**
 * One count over the Nodes card's rows (nodesTable.ts `buildNodeRows`), so the
 * hero's "N nodes online" and the card's "All N nodes" can never disagree. A
 * backend node is online when its panel says so; an origin added by hand by
 * its checks: green or amber serves, red does not. A node missing from
 * `nodes` (pass only panels that were read) and a backend node's origin with
 * no node row are listed but neither online nor offline. Null when there is no row, or when no row's state is known (the
 * hero then says the status could not be read).
 */
export function fleetNodeCounts(rows: readonly NodeRow[], nodes: NodeIndex): NodeCounts | null {
  let online = 0;
  let offline = 0;
  let unread = 0;
  for (const row of rows) {
    if (row.kind === 'retiring') continue;
    if (row.kind === 'node') {
      const view =
        row.backend && row.nodeUuid
          ? nodes.get(nodeKey(row.backend.slug, row.nodeUuid))
          : undefined;
      if (!view) unread++;
      else if (view.isDisabled) continue;
      else if (view.online) online++;
      else if (!row.restarting) offline++;
    } else if (!row.byHand) unread++;
    else if (row.dot === 'green' || row.dot === 'amber') online++;
    else if (row.dot === 'red') offline++;
  }
  if (rows.length === 0 || (online + offline === 0 && unread > 0)) return null;
  return { total: rows.length, online, offline };
}

export function overviewHeadline(h: {
  nodes: { online: number; total: number } | null;
  people: number | null;
  nodesUnread: boolean;
  partial?: boolean;
  lastKnown?: boolean;
}): Stat[] {
  const n = h.nodes;
  if ((!n || !n.total) && !h.nodesUnread) return [{ label: 'No nodes yet', value: null }];
  const qualifier = h.partial ? 'Partial' : h.lastKnown ? 'Last known' : undefined;
  const stats: Stat[] = [
    {
      label: 'Nodes online',
      value: n?.online ?? null,
      unit: n ? 'of ' + n.total.toLocaleString('en') : undefined,
      qualifier,
    },
  ];
  if (h.people !== null || h.nodesUnread)
    stats.push({ label: 'People connected', value: h.people, qualifier });
  return stats;
}

/** People online over these nodes, from their numbers (else the backend's count); null for none. */
export function peopleOnline(
  nodes: ReadonlyArray<Pick<NodeView, 'online' | 'isDisabled' | 'usersOnline' | 'numbers'>>,
): number | null {
  const on = nodes.filter((n) => !n.isDisabled);
  if (on.length === 0) return null;
  return on.reduce((sum, n) => sum + (n.numbers.online?.now ?? (n.online ? n.usersOnline : 0)), 0);
}

// --- the three stats --------------------------------------------------------------------------------

/** A country on the censored-country list (`countries/summary`, the fields read here). */
export interface CountryCardInput {
  country: string;
  totals: {
    addresses: { proven: number; blocked: number; unknown: number };
    names: { proven: number; blocked: number; unknown: number };
    originsAtRisk: number;
  };
}

/** The country is blocking something: a node at risk, a blocked address or SNI. */
export const countryBlocks = (c: CountryCardInput): boolean =>
  c.totals.originsAtRisk > 0 || c.totals.addresses.blocked > 0 || c.totals.names.blocked > 0;

const hasCountryResult = (c: CountryCardInput) =>
  countryBlocks(c) || c.totals.addresses.proven > 0 || c.totals.names.proven > 0;

export interface StatsInput {
  nodes: { online: number; total: number } | null;
  /** Fronted nodes (null: not read). */
  fronted: number | null;
  /** Bytes moved today over every node that reports it (null: none does). */
  trafficToday: number | null;
  countries: readonly CountryCardInput[] | null;
  frontedFailed?: boolean;
  countriesFailed?: boolean;
  trafficQualifier?: string;
}

/** Up to three stats. A failed source gets an explicit unknown or last known value. */
export function heroStats(s: StatsInput): Stat[] {
  const out: Stat[] = [];
  if (s.frontedFailed || (s.nodes && s.nodes.total > 0 && s.fronted !== null && s.fronted > 0))
    out.push({
      label: 'Fronted nodes',
      value: s.fronted,
      qualifier: s.frontedFailed ? 'Last known' : undefined,
    });
  if (s.trafficToday !== null) {
    const [num, unit] = formatBytes(s.trafficToday).split(' ');
    out.push({
      label: 'Traffic today',
      value: num ?? null,
      unit,
      sub: 'since 00:00 UTC',
      qualifier: s.trafficQualifier,
    });
  } else if (s.trafficQualifier) out.push({ label: 'Traffic today', value: null });
  const checked = s.countries?.filter(hasCountryResult);
  if (checked?.length) {
    const blocked = checked.filter(countryBlocks);
    const names = blocked.map((c) => countryLabel(c.country) ?? c.country);
    out.push({
      label: 'Countries with a block',
      value: blocked.length,
      qualifier: s.countriesFailed
        ? 'Last known'
        : checked.length !== s.countries?.length
          ? 'Partial'
          : undefined,
      unit: `of ${checked.length}${checked.length === s.countries?.length ? '' : ' checked'}`,
      sub:
        names.length === 0
          ? undefined
          : names.length <= 2
            ? names.join(', ')
            : `${names.slice(0, 2).join(', ')} and ${names.length - 2} more`,
    });
  } else if (s.countriesFailed) out.push({ label: 'Countries with a block', value: null });
  return out;
}

/** Bytes moved today over these nodes; null when none reports it. */
export function trafficToday(nodes: ReadonlyArray<Pick<NodeView, 'numbers'>>): number | null {
  const known = nodes.flatMap((n) =>
    n.numbers.trafficToday ? [n.numbers.trafficToday.bytes] : [],
  );
  return known.length === 0 ? null : known.reduce((a, b) => a + b, 0);
}

// --- the Nodes card ---------------------------------------------------------------------------------

export interface WaysIn {
  label: string;
  tone: 'accent' | 'muted';
}

/** How members reach the node: through fronted addresses, directly, or by hand. */
export function waysInChip(row: Pick<NodeRow, 'byHand' | 'origin' | 'status'>): WaysIn {
  if (row.byHand) return { label: 'Added by hand', tone: 'muted' };
  if (!row.origin) return { label: 'Direct', tone: 'muted' };
  const published = row.status?.published ?? row.origin.relay.publishedCount;
  return published > 0
    ? { label: `Fronted · ${published}`, tone: 'accent' }
    : { label: 'Fronted · none yet', tone: 'muted' };
}

/** One row of the Nodes card. */
export interface NodeLine {
  key: string;
  name: string;
  countryCode: string | null;
  /** The country's name ("Germany"), the place we know. */
  place: string | null;
  pill: { kind: PillKind; label: string };
  dot: RowDot;
  backend: string | null;
  hint?: NodeHint;
  /** Detailed status for the linked node. */
  sentence: string;
  attention: boolean;
  /** 48 half hours, or null when nothing was checked. */
  bars: CheckMark[] | null;
  online: number | null;
  /** CPU load as a share (0 to 1); null: not known. */
  load: number | null;
  waysIn: WaysIn;
  href: string | null;
}

const DOT_RANK: Record<RowDot, number> = { red: 4, amber: 3, blue: 2, grey: 1, green: 0 };

/** Worst first: red, amber, in progress, quiet, healthy; then busiest; then by name. */
export function sortNodeLines<L extends Pick<NodeLine, 'dot' | 'attention' | 'online' | 'name'>>(
  lines: readonly L[],
): L[] {
  return [...lines].sort(
    (a, b) =>
      DOT_RANK[b.dot] - DOT_RANK[a.dot] ||
      Number(b.attention) - Number(a.attention) ||
      (b.online ?? -1) - (a.online ?? -1) ||
      a.name.localeCompare(b.name),
  );
}

/** A node's view by `<backend slug>:<node uuid>`. */
export type NodeIndex = ReadonlyMap<string, NodeView>;
export const nodeKey = (slug: string, uuid: string) => `${slug}:${uuid}`;

// Group only identical remedies shared by the entire fleet, including rows
// below the preview limit. A node with a higher-priority issue keeps its own.
export function commonNodeHint(lines: readonly NodeLine[]): string | null {
  const kind = lines[0]?.hint?.common;
  if (!kind || lines.length < 2 || !lines.every((l) => l.hint?.common === kind)) return null;
  return kind === 'profile'
    ? `All ${lines.length} nodes need a config profile. Assign one on each node’s backend.`
    : `All ${lines.length} nodes lack an active transport. Enable one on each node’s backend.`;
}

function nodeHint(row: NodeRow): NodeHint | undefined {
  if (row.hint || row.dot === 'green') return row.hint;
  // The winning origin or lifecycle sentence already carries its reason.
  // Use the lead as the status. A setup run's second sentence gives the task.
  const { lead, rest } = splitLead(row.sentence);
  if (!lead) return undefined;
  return {
    label: lead.replace(/\.$/, ''),
    next: row.status?.kind === 'needs-you' && row.status.runId ? rest : undefined,
  };
}

/** The Nodes card's rows from the Nodes table's rows (nodesTable.ts), worst first. */
export function nodeLines(rows: readonly NodeRow[], nodes: NodeIndex): NodeLine[] {
  return sortNodeLines(
    rows.map((row): NodeLine => {
      const view =
        row.kind === 'node' && row.backend && row.nodeUuid
          ? (nodes.get(nodeKey(row.backend.slug, row.nodeUuid)) ?? null)
          : null;
      const cpu = view?.numbers.cpu ?? null;
      return {
        key: row.key,
        name: row.name,
        countryCode: row.countryCode,
        place: countryLabel(row.countryCode),
        backend: row.backend?.name ?? null,
        hint: nodeHint(row),
        pill: ROW_PILL[row.dot],
        dot: row.dot,
        sentence: row.sentence,
        attention: row.attention,
        bars: view?.checks?.bars ?? null,
        online: view ? (view.numbers.online?.now ?? row.usersOnline) : row.usersOnline,
        load: cpu ? cpu.percent / 100 : null,
        waysIn: waysInChip(row),
        href: rowHref(row),
      };
    }),
  );
}

// --- country cards ----------------------------------------------------------------------------------

const MARK_RANK: Record<CheckMark, number> = { none: 0, ok: 1, warn: 2, bad: 3 };

/**
 * The worst mark per half hour over several lists of bars, aligned at the
 * newest end (each list's last bar is the current half hour). Null when no
 * list has any bar.
 */
export function mergeBars(
  lists: ReadonlyArray<readonly CheckMark[] | null | undefined>,
): CheckMark[] | null {
  const real = lists.filter((l): l is readonly CheckMark[] => !!l && l.length > 0);
  if (real.length === 0) return null;
  const len = Math.max(...real.map((l) => l.length));
  const out = Array<CheckMark>(len).fill('none');
  for (const l of real) {
    const offset = len - l.length;
    l.forEach((m, i) => {
      if (MARK_RANK[m] > MARK_RANK[out[offset + i]!]) out[offset + i] = m;
    });
  }
  return out;
}

/** Every bar list of a country over these nodes: their transports' and their addresses'. */
function countryBars(nodes: ReadonlyArray<Pick<NodeView, 'checks'>>, country: string) {
  const code = country.toUpperCase();
  return nodes.flatMap((n) => [
    ...(n.checks?.transports ?? []).flatMap((t) =>
      t.countries.filter((c) => c.country.toUpperCase() === code).map((c) => c.bars),
    ),
    ...(n.checks?.addresses ?? []).flatMap((a) =>
      a.countries.filter((c) => c.country.toUpperCase() === code).map((c) => c.bars),
    ),
  ]);
}

export interface CountryCard {
  reachable: number;
  total: number;
  code: string;
  name: string;
  pill: { kind: PillKind; label: string };
  /** One line: how many ways in are reachable there, then the rest (countriesWords `countryCard`). */
  summary: string;
  bars: CheckMark[] | null;
  href: string;
}

/**
 * "8 of 9 ways in reachable, 1 blocked": the Countries tab's card model
 * (countriesWords `countryCard`), its ways line and then what the rest are.
 */
function countrySummary(t: CountryCardInput['totals']): string {
  const card = countryCard(t);
  if (!card.ways) return 'No address checked from there yet';
  return card.rest ? `${card.ways}, ${card.rest}` : card.ways;
}

/** One card per censored country, worst first (then by name), with its 24 h bars. */
export function countryCards(
  countries: readonly CountryCardInput[],
  nodes: ReadonlyArray<Pick<NodeView, 'checks'>>,
): CountryCard[] {
  const RANK: Record<PillKind, number> = { bad: 4, warn: 3, busy: 2, info: 2, muted: 1, ok: 0 };
  return countries
    .map((c) => ({
      code: c.country.toUpperCase(),
      name: countryLabel(c.country) ?? c.country,
      // The Countries tab's pill, never a second rule (countriesWords `countryCard`).
      reachable: c.totals.addresses.proven,
      total: wayCount(c.totals),
      pill: countryCard(c.totals).pill,
      summary: countrySummary(c.totals),
      bars: mergeBars(countryBars(nodes, c.country)),
      href: edgesPaths.country(c.country.toUpperCase()),
    }))
    .sort((a, b) => RANK[b.pill.kind] - RANK[a.pill.kind] || a.name.localeCompare(b.name));
}

// --- Getting started --------------------------------------------------------------------------------

export type StartAction =
  | { kind: 'link'; label: string; href: string }
  | { kind: 'front'; label: string }
  | { kind: 'account'; label: string };

export interface StartStep {
  title: string;
  line: string;
  action: StartAction;
  optional: boolean;
}

export interface StartInput {
  backends: number | null;
  nodes: number | null;
  countries: number | null;
  providerAccounts: number | null;
  fronted: number | null;
}

/** Only offer the next task. An unread source isn't evidence of a missing prerequisite. */
export function gettingStarted(i: StartInput): StartStep | null {
  if (i.fronted !== 0 || i.nodes === null || i.backends === null) return null;
  if (i.nodes === 0) {
    // Setup knows whether the backend is ready, still needs consent or has an unfinished run.
    const fresh = i.backends === 0;
    return {
      optional: false,
      title: fresh ? 'Connect a backend' : 'Set up your first node',
      line: fresh
        ? 'Your backend issues keys. A node is the machine members connect to.'
        : 'Finish configuring your backend and connect the machine members will use.',
      action: {
        kind: 'link',
        label: fresh ? 'Set up FCP' : 'Continue setup',
        href: serversPaths.setup(),
      },
    };
  }
  if (i.countries === null || i.providerAccounts === null) return null;
  if (i.countries === 0)
    return {
      optional: true,
      title: 'Country checks',
      line: 'Choose where to check whether members can connect.',
      action: { kind: 'link', label: 'Choose countries', href: edgesPaths.countries() },
    };
  if (i.providerAccounts === 0)
    return {
      optional: true,
      title: 'Connect a provider account',
      line: 'A provider supplies addresses that members use to reach a node.',
      action: { kind: 'account', label: 'Connect an account' },
    };
  return {
    optional: true,
    title: 'Set up fronting',
    line: "Members get a provider address instead of the node's own.",
    action: { kind: 'front', label: 'Front a node' },
  };
}

// --- the top bar ------------------------------------------------------------------------------------

const DOT_TONE: Record<RowDot, UiTone> = {
  green: 'ok',
  amber: 'warn',
  red: 'bad',
  blue: 'info',
  grey: 'muted',
};

/** One tone per listed node (a retired or by-hand row counts like any other). */
export const fleetTones = (rows: ReadonlyArray<Pick<NodeRow, 'dot'>>): UiTone[] =>
  rows.map((r) => DOT_TONE[r.dot]);

export const reviewTones = (rows: readonly Pick<NodeRow, 'dot' | 'attention'>[]): UiTone[] =>
  rows.map((r) =>
    !r.attention && (r.dot === 'amber' || r.dot === 'red') ? 'muted' : DOT_TONE[r.dot],
  );

/**
 * The fleet chip's words: the Action needed count (`actionSummary`, the same
 * number as the Overview's queue), else what the dots say.
 * `incomplete`: a source could not be read, so "All working" would be a guess.
 */
export function fleetChipWords(
  a: ActionSummary,
  tones: readonly UiTone[],
  incomplete: boolean,
  acknowledged?: Severity,
): { label: string; tone: UiTone } {
  if (a.total > 0) return { label: plural(a.total, 'issue'), tone: a.tone };
  if (tones.length === 0) return { label: 'No nodes', tone: 'muted' };
  if (incomplete) return { label: 'Not all read', tone: 'muted' };
  const warning = nodeWarning(tones);
  if (warning) return { label: 'Check nodes', tone: warning.tone };
  // Keep the zero-count chip short enough for the mobile navigation.
  if (acknowledged && acknowledged !== 'info')
    return { label: 'Reviewed', tone: acknowledged === 'critical' ? 'bad' : 'warn' };
  if (a.notes) return { label: plural(a.notes, 'note'), tone: 'info' };
  if (tones.includes('ok')) return { label: 'All working', tone: 'ok' };
  return { label: 'Not checked yet', tone: 'muted' };
}

export interface SearchHit {
  kind: 'node' | 'country' | 'address';
  key: string;
  label: string;
  /** A short second part: the node's country, the address's node. */
  hint: string | null;
  countryCode: string | null;
  href: string;
}

export interface SearchInput {
  rows: readonly NodeRow[];
  nodes: NodeIndex;
  countries: readonly string[];
}

/**
 * The top bar's search, by plain substring (case ignored): nodes by name,
 * machine name or origin; censored countries by name or code; addresses (a
 * node's own, its transports' addresses) by host or IP. At most `max` per kind.
 */
export function searchFleet(query: string, input: SearchInput, max = 6): SearchHit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const has = (s: string | null | undefined) => !!s && s.toLowerCase().includes(q);

  const nodes: SearchHit[] = [];
  const addresses: SearchHit[] = [];
  const seenAddr = new Set<string>();
  for (const row of input.rows) {
    const href = rowHref(row);
    if (!href) continue;
    if (
      nodes.length < max &&
      (has(row.name) ||
        has(row.machine) ||
        has(row.origin?.relay.slug) ||
        has(row.origin?.relay.label))
    )
      nodes.push({
        kind: 'node',
        key: row.key,
        label: row.name,
        hint: countryLabel(row.countryCode),
        countryCode: row.countryCode,
        href,
      });
    const view =
      row.backend && row.nodeUuid ? input.nodes.get(nodeKey(row.backend.slug, row.nodeUuid)) : null;
    const hosts = [
      view?.address ?? null,
      ...(view?.transports ?? []).flatMap((t) => t.addresses.map((a) => a.address)),
    ];
    for (const host of hosts) {
      if (addresses.length >= max || !host || !has(host) || seenAddr.has(host)) continue;
      seenAddr.add(host);
      addresses.push({
        kind: 'address',
        key: `${row.key}:${host}`,
        label: host,
        hint: row.name,
        countryCode: row.countryCode,
        href,
      });
    }
  }
  const countries = input.countries
    .filter((c) => has(c) || has(countryLabel(c)))
    .slice(0, max)
    .map((c): SearchHit => ({
      kind: 'country',
      key: `country:${c}`,
      label: countryLabel(c) ?? c,
      hint: null,
      countryCode: c,
      href: edgesPaths.country(c.toUpperCase()),
    }));
  return [...nodes, ...countries, ...addresses];
}
