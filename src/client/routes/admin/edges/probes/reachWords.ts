/**
 * Countries -> Reachability (the old Probes page): its model and words (pure;
 * unit-tested in reachWords.test.ts). Reachability is the checks from outside:
 * vantages of outside sources in each country try every address FCP watches.
 *
 * Exports:
 *   REACH_GROUPS / reachGroups(targets, country?)  the matrix's row groups, worst row first
 *   reachCell(target, country)                     one cell: a CheckState and its word
 *   targetName(target)                             what a row is called (the address, not an id)
 *   targetWhere(target)                            its second line ("node-a · In use")
 *   sourcePill(words)                              a source's StatusPill from its words
 *   reachMeta(matrix)                              the page's one line
 *   probeButton(n)                                 "Probe now" / "Probe 2 now"
 *   APP_CHECK / reachCountry(code, name)           a country's name; FCP's own check is "App check"
 *   comparedWith(codes, name)                      a round's control countries in words
 *   failedShare(fail, ok) / chartTiles(totals)     "Results over time": real numbers only
 *   CHART_VIEWS / chartSeriesLabel(key)            its two views and its series names
 */
import type { ProbeMatrixTarget, ProbeReachabilityMatrix } from '@shared/contracts/edges';
import { publicationLabel, type Tone } from '@client/lib/edgeCodes';
import type { CheckState, PillKind } from '../../servers/ui/parts';
import { INTERNAL_COUNTRY } from './matrix';

export type ReachKind = ProbeMatrixTarget['kind'];

/** The row groups, in order, with the glossary's words. */
export const REACH_GROUPS: ReadonlyArray<{ kind: ReachKind; label: string; note: string | null }> =
  [
    { kind: 'edge', label: 'Fronted addresses', note: 'A block here can start a replacement.' },
    {
      kind: 'relay',
      label: "Nodes' own addresses",
      note: 'For your eyes only: nothing acts on it.',
    },
    { kind: 'domain', label: 'Base domains', note: 'A block here blocks every name under it.' },
    { kind: 'custom', label: 'Custom targets', note: 'For your eyes only: nothing acts on it.' },
  ];

export interface ReachCell {
  state: CheckState;
  label: string;
}

const VERDICT: Record<string, ReachCell> = {
  reachable: { state: 'ok', label: 'Reachable' },
  unreachable: { state: 'bad', label: 'Unreachable' },
  mixed: { state: 'warn', label: 'Some networks' },
  unknown: { state: 'none', label: 'Not known' },
};

/** One cell: the last IPv4 verdict from that country (FCP's own check under the code XX). */
export function reachCell(t: ProbeMatrixTarget, country: string): ReachCell {
  const c = t.reachability.byCountry.find((x) => x.country === country);
  if (!c) return { state: 'none', label: 'Not checked' };
  return VERDICT[c.verdict] ?? VERDICT.unknown!;
}

/** A row's name: its address (an IP, a name, a host), else the server's label. */
export const targetName = (t: Pick<ProbeMatrixTarget, 'address' | 'label'>): string =>
  t.address ?? t.label;

/** A row's second line: the node and, for a way in, whether it is in use. */
export function targetWhere(t: ProbeMatrixTarget): string {
  const parts: string[] = [];
  if (t.node) parts.push(t.node);
  if (t.kind === 'edge') {
    const publication = t.detail.split(' · ')[0];
    if (publication)
      parts.push(publication === 'published' ? 'Published' : publicationLabel(publication));
  } else if (t.kind === 'relay')
    parts.push(t.enabled ? 'Checked every round' : 'Checked on demand');
  else if (t.kind === 'domain') {
    const n = Number(t.detail);
    parts.push(n > 0 ? `${n} ${n === 1 ? 'name' : 'names'} under it` : 'No name uses it now');
  } else parts.push(t.enabled ? 'Checked every round' : 'Checked on demand');
  return parts.join(' · ');
}

const RANK: Record<CheckState, number> = { bad: 0, warn: 1, none: 2, ok: 3 };

/** The worst cell of a row over these countries. */
export function rowWorst(t: ProbeMatrixTarget, countries: readonly string[]): CheckState {
  let worst: CheckState = 'ok';
  let any = false;
  for (const c of countries) {
    const cell = reachCell(t, c);
    if (cell.label === 'Not checked') continue;
    any = true;
    if (RANK[cell.state] < RANK[worst]) worst = cell.state;
  }
  return any ? worst : 'none';
}

export interface ReachGroup {
  kind: ReachKind;
  label: string;
  note: string | null;
  targets: ProbeMatrixTarget[];
}

/**
 * The matrix rows by group (empty groups left out), worst row first inside a
 * group. With `country`, only rows that country has a verdict on.
 */
export function reachGroups(
  targets: readonly ProbeMatrixTarget[],
  countries: readonly string[],
  only?: string | null,
): ReachGroup[] {
  const cols = only ? [only] : countries;
  return REACH_GROUPS.map((g) => ({
    ...g,
    targets: targets
      .filter((t) => t.kind === g.kind)
      .filter((t) => !only || t.reachability.byCountry.some((c) => c.country === only))
      .sort(
        (a, b) =>
          RANK[rowWorst(a, cols)] - RANK[rowWorst(b, cols)] ||
          targetName(a).localeCompare(targetName(b)),
      ),
  })).filter((g) => g.targets.length > 0);
}

/** A source's pill from its words' badge tone. */
export function sourcePill(w: { label: string; tone: Tone }): { kind: PillKind; label: string } {
  const kind: PillKind =
    w.tone === 'success'
      ? 'ok'
      : w.tone === 'warning'
        ? 'warn'
        : w.tone === 'danger'
          ? 'bad'
          : 'muted';
  // "Failing: timeout" is a long label; the pill says the state, the detail says why.
  return { kind, label: w.label.split(':')[0]! };
}

/** "3 sources · 14 addresses from 4 countries" (the page's one line). */
export function reachMeta(
  m: Pick<ProbeReachabilityMatrix, 'countries' | 'targets' | 'sources'>,
): string {
  const sources = m.sources.length;
  const targets = m.targets.length;
  const countries = m.countries.filter((c) => c !== INTERNAL_COUNTRY).length;
  const s = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
  return `${s(sources, 'source', 'sources')} · ${s(targets, 'address', 'addresses')} from ${s(countries, 'country', 'countries')}`;
}

export const probeButton = (n: number): string => (n > 0 ? `Probe ${n} now` : 'Probe now');

export const REACH_LEAD =
  'Checks from outside: vantages in each country try every address FCP watches.';
export const REACH_OFF =
  'Scheduled checks are off, so the matrix only changes when you use Probe now.';
export const REACH_EMPTY =
  'Nothing to check yet. Front a node, check a node from outside, or add a custom target.';
export const SOURCES_EMPTY =
  'No source is in use: checks are off, or no source is switched on with its key.';
export const SOURCE_NOTE =
  'A failing source never reads as a block. Countries only it covers read as not known until it works again.';
/** FCP's own connect check (the pseudo country XX), by its glossary name. */
export const APP_CHECK = 'App check';
export const FCP_COLUMN =
  "App check: FCP's own connect check. Failing here too means the address is down, not blocked.";
export const HISTORY_PICK = 'Pick a row in the matrix to see its runs.';

/** A country by name for the Reachability page; FCP's own check is the App check. */
export const reachCountry = (code: string, name: (code: string) => string): string =>
  code === INTERNAL_COUNTRY ? APP_CHECK : name(code);

/**
 * The control countries of a round (uncensored countries asked in the same
 * measurement, to tell a block from an outage) in plain words:
 * "compared with Germany", "compared with Germany and France". Empty: ''.
 */
export function comparedWith(codes: readonly string[], name: (code: string) => string): string {
  const names = codes.map(name);
  if (names.length === 0) return '';
  const list =
    names.length === 1 ? names[0]! : `${names.slice(0, -1).join(', ')} and ${names.at(-1)!}`;
  return `compared with ${list}`;
}

/** The share of networks that failed, as a whole percent; null when none answered. */
export const failedShare = (fail: number, ok: number): string | null =>
  fail + ok === 0 ? null : `${Math.round((fail / (fail + ok)) * 100)}%`;

/** One tile of "Results over time" (the shape StatTiles draws). */
export interface ChartTile {
  label: string;
  value: number | string;
  unit?: string;
}

/**
 * The tiles over the chart: runs, networks that reached it, networks that
 * failed, and the failed share only when some network answered (never a tile
 * with nothing to say).
 */
export function chartTiles(t: { runs: number; ok: number; fail: number }): ChartTile[] {
  const tiles: ChartTile[] = [
    { label: 'Runs finished', value: t.runs },
    { label: 'Networks reached', value: t.ok },
    { label: 'Networks failed', value: t.fail },
  ];
  const share = failedShare(t.fail, t.ok);
  if (share !== null) tiles.push({ label: 'Failed share', value: share });
  return tiles;
}

/** The chart's two views, as filter chips. */
export const CHART_VIEWS = [
  { id: 'country', label: 'Failed by country' },
  { id: 'outcome', label: 'Reached and failed' },
] as const;
export type ChartView = (typeof CHART_VIEWS)[number]['id'];

/** A series name in the chart's legend. */
export const chartSeriesLabel = (key: 'ok' | 'fail'): string =>
  key === 'ok' ? 'networks that reached it' : 'networks that failed';
