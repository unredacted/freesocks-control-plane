/**
 * The Overview's hero, Nodes card, country cards, Getting started card and the
 * Servers top bar (fleet chip + search), as data (pure; unit-tested in
 * fleetModel.test.ts). overviewModel.ts keeps the Action needed list; this
 * module only reads what the page already holds:
 *
 *   actionSummary(severities)   THE problem count: Action needed's lines, by severity;
 *                               the verdict, the Action needed badge and the fleet chip
 *                               all show its total ("3 to look at")
 *   overviewVerdict(input)      the one-line verdict: "Works, 3 to look at"
 *   overviewHeadline(input)     "9 nodes online" + "1,284 people connected"
 *   heroStats(input)            Nodes online, Traffic today, Countries with a block
 *                               (a figure not known is left out, never shown as 0)
 *   nodeLines(rows, nodes)      the Nodes card's rows, worst first (sortNodeLines)
 *   waysInChip(row)             "Fronted · 3", "Direct", "Added by hand"
 *   mergeBars(lists)            the worst mark per half hour over several bar lists
 *   countryCards(countries, nodes)  one card per censored country
 *   gettingStarted(input)       the first-run steps, until the first node is fronted
 *   fleetTones(rows)            one tone per node for the fleet chip's dots
 *   fleetChipWords(a, tones, incomplete)  the fleet chip's words
 *   searchFleet(query, input)   the top bar's search: nodes, countries, addresses
 *
 * Words follow docs/servers.md: plain, short, no dashes.
 */
import type { CheckMark, NodeView } from '@shared/contracts/servers';
import { countryLabel } from '../lib/words';
import { ROW_PILL, rowHref, type NodeRow, type RowDot } from '../lib/nodesTable';
import { serversPaths } from '../lib/routes';
import { edgesPaths } from '../../edges/lib/routes';
import { formatBytes } from '../../edges/lib/format';
import { waysReachable } from '../../edges/countries/countriesWords';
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
}

// --- the problem count ------------------------------------------------------------------------------

/**
 * How many lines Action needed lists ("For later" left out), by severity. The
 * ONE count the Overview and the top bar show: the hero's verdict, the Action
 * needed badge and the fleet chip all say `total`, so they never disagree.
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
    total: severities.length,
    critical,
    warnings,
    notes,
    tone: critical > 0 ? 'bad' : warnings > 0 ? 'warn' : notes > 0 ? 'info' : 'muted',
  };
}

/** "1 to look at", "10 to look at": the count's words, the same everywhere. */
export const toLookAt = (n: number) => `${n.toLocaleString('en')} to look at`;

// --- the verdict ------------------------------------------------------------------------------------

export interface VerdictInput {
  /** The fleet's node numbers (`fleetNodeCounts`; null: no node listed). */
  nodes: { online: number; total: number; offline?: number } | null;
  /** The severity of each Action needed line ("For later" left out). */
  severities: readonly Severity[];
  /** A source could not be read (edge attention): never "Works" with nothing behind it. */
  incomplete: boolean;
  /** A backend's panel could not be read. */
  nodesUnread: boolean;
  /** Any backend at all. */
  anyBackend: boolean;
}

export interface Verdict {
  tone: UiTone;
  label: string;
}

/**
 * The verdict above the headline: what members get, in a few words, with the
 * Action needed count (`actionSummary`) whenever it is not 0. No node online
 * first, then critical lines, then nodes offline and the other lines; "Works"
 * alone only when nothing is listed and every source was read.
 */
export function overviewVerdict(v: VerdictInput): Verdict {
  if (!v.anyBackend && v.severities.length === 0) return { tone: 'muted', label: 'Not set up yet' };
  const a = actionSummary(v.severities);
  const count = a.total > 0 ? toLookAt(a.total) : null;
  const nodes = v.nodes && v.nodes.total > 0 ? v.nodes : null;
  if (nodes && nodes.online === 0)
    return { tone: 'bad', label: ['Down, no node online', count].filter(Boolean).join(', ') };
  if (a.critical > 0) return { tone: 'bad', label: `${count}, ${a.critical} critical` };
  const offline = nodes ? (nodes.offline ?? nodes.total - nodes.online) : 0;
  const parts = ['Works'];
  if (offline > 0) parts.push(`${plural(offline, 'node')} offline`);
  if (count) parts.push(count);
  if (parts.length > 1)
    return { tone: offline > 0 || a.warnings > 0 ? 'warn' : 'info', label: parts.join(', ') };
  if (v.nodesUnread) return { tone: 'warn', label: 'Works, a backend could not be read' };
  if (v.incomplete) return { tone: 'warn', label: 'Works, some checks could not be read' };
  if (!nodes) return { tone: 'muted', label: 'No nodes yet' };
  return { tone: 'ok', label: 'Works' };
}

// --- the headline -----------------------------------------------------------------------------------

/** The fleet's node numbers: the hero's headline and stat, the verdict and the Nodes card all read these. */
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
      else offline++;
    } else if (!row.byHand) unread++;
    else if (row.dot === 'green' || row.dot === 'amber') online++;
    else if (row.dot === 'red') offline++;
  }
  if (rows.length === 0 || (online + offline === 0 && unread > 0)) return null;
  return { total: rows.length, online, offline };
}

/** "9 nodes online" (or "8 of 9 nodes online") and "1,284 people connected" (null: not known). */
export function overviewHeadline(h: {
  nodes: { online: number; total: number } | null;
  people: number | null;
  nodesUnread: boolean;
}): { lead: string; people: string | null } {
  const n = h.nodes;
  let lead: string;
  if (n && n.total > 0)
    lead =
      n.online === n.total
        ? `${plural(n.total, 'node')} online`
        : `${n.online.toLocaleString('en')} of ${plural(n.total, 'node')} online`;
  else if (h.nodesUnread) lead = 'Node status could not be read';
  else lead = 'No nodes yet';
  const people =
    h.people !== null && n && n.total > 0
      ? `${plural(h.people, 'person', 'people')} connected`
      : null;
  return { lead, people };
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

export interface StatsInput {
  nodes: { online: number; total: number } | null;
  /** Fronted nodes (null: not read). */
  fronted: number | null;
  /** Bytes moved today over every node that reports it (null: none does). */
  trafficToday: number | null;
  countries: readonly CountryCardInput[] | null;
}

/** Up to three stats; one whose number is not known is left out. */
export function heroStats(s: StatsInput): Stat[] {
  const out: Stat[] = [];
  if (s.nodes && s.nodes.total > 0)
    out.push({
      label: 'Nodes online',
      value: s.nodes.online,
      unit: `of ${s.nodes.total.toLocaleString('en')}`,
      sub: s.fronted !== null ? `${s.fronted.toLocaleString('en')} fronted` : undefined,
    });
  if (s.trafficToday !== null) {
    const [num, unit] = formatBytes(s.trafficToday).split(' ');
    out.push({ label: 'Traffic today', value: num ?? null, unit, sub: 'since 00:00 UTC' });
  }
  if (s.countries && s.countries.length > 0) {
    const blocked = s.countries.filter(countryBlocks);
    const names = blocked.map((c) => countryLabel(c.country) ?? c.country);
    out.push({
      label: 'Countries with a block',
      value: blocked.length,
      unit: `of ${s.countries.length}`,
      sub:
        names.length === 0
          ? 'none'
          : names.length <= 2
            ? names.join(', ')
            : `${names.slice(0, 2).join(', ')} and ${names.length - 2} more`,
    });
  }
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
  /** Why the pill says what it says (hover). */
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
  code: string;
  name: string;
  pill: { kind: PillKind; label: string };
  /** One line: how many ways in are reachable there (countriesWords `waysReachable`). */
  summary: string;
  bars: CheckMark[] | null;
  href: string;
}

/** The pill of a country: a node at risk, something blocked, all reachable, or not checked. */
function countryPill(t: CountryCardInput['totals']): { kind: PillKind; label: string } {
  if (t.originsAtRisk > 0)
    return { kind: 'bad', label: `${plural(t.originsAtRisk, 'node')} at risk` };
  const blocked = t.addresses.blocked + t.names.blocked;
  if (blocked > 0) return { kind: 'warn', label: `${blocked.toLocaleString('en')} blocked` };
  if (t.addresses.proven > 0) return { kind: 'ok', label: 'Reachable' };
  if (t.addresses.unknown > 0) return { kind: 'muted', label: 'Not known yet' };
  return { kind: 'muted', label: 'Not checked' };
}

/** "8 of 9 ways in reachable, 1 blocked": the Countries tab's phrase, then what the rest are. */
function countrySummary(t: CountryCardInput['totals']): string {
  const a = t.addresses;
  const head = waysReachable(a);
  if (!head) return 'No address checked from there yet';
  const parts = [head];
  if (a.blocked > 0) parts.push(`${a.blocked} blocked`);
  if (a.unknown > 0) parts.push(`${a.unknown} not known`);
  return parts.join(', ');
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
      pill: countryPill(c.totals),
      summary: countrySummary(c.totals),
      bars: mergeBars(countryBars(nodes, c.country)),
      href: edgesPaths.country(c.country.toUpperCase()),
    }))
    .sort((a, b) => RANK[b.pill.kind] - RANK[a.pill.kind] || a.name.localeCompare(b.name));
}

// --- Getting started --------------------------------------------------------------------------------

export type StartStepId = 'backend' | 'node' | 'countries' | 'provider' | 'front';
export type StartAction =
  | { kind: 'link'; label: string; href: string }
  | { kind: 'front'; label: string }
  | { kind: 'account'; label: string };

export interface StartStep {
  id: StartStepId;
  title: string;
  /** One sentence: what doing it gives. */
  line: string;
  state: 'done' | 'current' | 'upcoming';
  action: StartAction;
}

export interface StartInput {
  backends: number | null;
  /** Nodes over every backend read (null: none read yet). */
  nodes: number | null;
  countries: number | null;
  providerAccounts: number | null;
  fronted: number | null;
}

const START_STEPS: ReadonlyArray<{
  id: StartStepId;
  title: string;
  line: string;
  action: StartAction;
  done: (i: StartInput) => boolean;
}> = [
  {
    id: 'backend',
    title: 'Add a backend',
    line: 'The panel FCP gives out keys from.',
    // Set up FCP resumes where it stopped (`/admin/setup`).
    action: { kind: 'link', label: 'Set up FCP', href: serversPaths.setup() },
    done: (i) => (i.backends ?? 0) > 0,
  },
  {
    id: 'node',
    title: 'Add a node',
    line: 'A machine members connect to.',
    action: { kind: 'link', label: 'Add a node', href: serversPaths.setup('node') },
    done: (i) => (i.nodes ?? 0) > 0,
  },
  {
    id: 'countries',
    title: 'Choose the censored countries',
    line: 'FCP checks every way in from each of them.',
    action: { kind: 'link', label: 'Choose countries', href: edgesPaths.countries() },
    done: (i) => (i.countries ?? 0) > 0,
  },
  {
    id: 'provider',
    title: 'Connect a provider account',
    line: 'Where FCP makes the addresses that front a node.',
    action: { kind: 'account', label: 'Connect an account' },
    done: (i) => (i.providerAccounts ?? 0) > 0,
  },
  {
    id: 'front',
    title: 'Front a node',
    line: "Members get a provider address instead of the node's own.",
    action: { kind: 'front', label: 'Front a node' },
    done: (i) => (i.fronted ?? 0) > 0,
  },
];

/**
 * The first-run steps: each done from what is already there, the first one
 * not done is current. `show` is false once a node is fronted, and while the
 * fronted count is not read (the card never flashes on a busy fleet).
 */
export function gettingStarted(i: StartInput): { show: boolean; done: number; steps: StartStep[] } {
  const firstOpen = START_STEPS.findIndex((s) => !s.done(i));
  const steps = START_STEPS.map((s, idx): StartStep => ({
    id: s.id,
    title: s.title,
    line: s.line,
    state: s.done(i) ? 'done' : idx === firstOpen ? 'current' : 'upcoming',
    action: s.action,
  }));
  return {
    show: i.fronted === 0,
    done: steps.filter((s) => s.state === 'done').length,
    steps,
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

/**
 * The fleet chip's words: the Action needed count (`actionSummary`, the same
 * number as the Overview's verdict and badge), else what the dots say.
 * `incomplete`: a source could not be read, so "All working" would be a guess.
 */
export function fleetChipWords(
  a: ActionSummary,
  tones: readonly UiTone[],
  incomplete: boolean,
): { label: string; tone: UiTone } {
  if (a.total > 0) return { label: toLookAt(a.total), tone: a.tone };
  if (tones.length === 0) return { label: 'No nodes', tone: 'muted' };
  if (incomplete) return { label: 'Not all read', tone: 'muted' };
  if (tones.some((t) => t === 'ok' || t === 'warn' || t === 'bad'))
    return { label: 'All working', tone: 'ok' };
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
