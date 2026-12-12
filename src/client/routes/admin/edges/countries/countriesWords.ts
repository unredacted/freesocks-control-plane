/**
 * The Countries tab's model and words (pure; unit-tested in countriesWords.test.ts):
 * one card per censored country and the "Ways in by country" matrix under them.
 *
 * ONE count: a country's "ways in" are its addresses in use (published edge
 * addresses), counted by the server in `totals.addresses` (convex/lib/edges/country/view.ts).
 * The card's "N of M ways in reachable", its pill, the matrix's cells and the
 * country page's header all read that one count, so a card and its matrix column
 * always agree: green cells = `proven`, red cells = `blocked`, the rest = `unknown`.
 * A node's own address (a direct node) is not a way in here, as it is not in the totals.
 *
 * Exports:
 *   countryPill(totals)                     the card's StatusPill
 *   countryCard(totals)                     the pill, the ways line and the rest: THE card model, here and on the Overview
 *   waysReachable(addresses)                "8 of 9 ways in reachable": THE phrase, here and on the Overview's cards
 *   waysLine(totals, networks)              "8 of 9 ways in reachable · 5 networks checked"
 *   networksChecked(view)                   the most networks one round reached, or null
 *   failingLine(totals, blocked)            "Blocked: a.example" / null
 *   wayCell(address)                        one matrix cell from one country's view
 *   waysMatrix(views)                       every address against every country, worst first
 *   cellCounts(matrix, country)             how many cells of a column are ok / bad / other
 *   countriesMeta(cards)                    the page's one line ("4 censored countries · 1 with a block")
 *   COUNTRY_MANAGE_LINE                     the one-line link to the list editor and Delivery
 */
import type {
  CountryViewAddress,
  CountryViewResponse,
  CountryViewTotals,
} from '../../../../../shared/contracts/edges';
import { protocolLine } from '../lib/format';

// Relative imports only, and the two UI types spelled here (they match servers/ui/parts.ts):
// convex/edgeCountryView.test.ts runs this module under the convex tsconfig, which has no aliases.
type CheckState = 'ok' | 'warn' | 'bad' | 'none';
type PillKind = 'ok' | 'warn' | 'bad' | 'info' | 'muted' | 'busy';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** What a country's card is read from: its ways in and the nodes with none working there. */
export type CardTotals = Pick<CountryViewTotals, 'addresses' | 'originsAtRisk'>;

export const wayCount = (t: CardTotals): number =>
  t.addresses.proven + t.addresses.blocked + t.addresses.unknown;

/**
 * The card's pill: blocked first (red when a node has no working way in left), then a node at
 * risk, then not known, then reachable.
 * The Countries tab's cards and the Overview's country cards both show this one (`countryCard`).
 */
export function countryPill(t: CardTotals): { kind: PillKind; label: string } {
  const total = wayCount(t);
  if (total === 0) return { kind: 'muted', label: 'No ways in' };
  const blocked = t.addresses.blocked;
  if (blocked > 0)
    return { kind: t.originsAtRisk > 0 ? 'bad' : 'warn', label: `${blocked} blocked` };
  // A node with no working way in there is never "Reachable", even with nothing blocked.
  if (t.originsAtRisk > 0)
    return { kind: 'bad', label: `${plural(t.originsAtRisk, 'node')} at risk` };
  if (t.addresses.proven === 0) return { kind: 'muted', label: 'Not known yet' };
  // Reachable only when every way in is known to work there.
  if (t.addresses.unknown > 0) return { kind: 'info', label: `${t.addresses.unknown} not known` };
  return { kind: 'ok', label: 'Reachable' };
}

/**
 * "8 of 9 ways in reachable" (null: no way in). The one phrase for a country's ways in: the
 * Countries cards and the Overview's country cards (servers/overview/fleetModel.ts) both use it.
 */
export function waysReachable(a: {
  proven: number;
  blocked: number;
  unknown: number;
}): string | null {
  const total = a.proven + a.blocked + a.unknown;
  if (total === 0) return null;
  return `${a.proven} of ${plural(total, 'way in', 'ways in')} reachable`;
}

/**
 * A country's card as ONE model, so the Countries tab and the Overview never
 * disagree: the pill, "8 of 9 ways in reachable" (null: no way in) and what
 * the others are ("1 blocked, 2 not known"; null when every one is reachable).
 */
export function countryCard(t: CardTotals): {
  pill: { kind: PillKind; label: string };
  ways: string | null;
  rest: string | null;
} {
  const a = t.addresses;
  const rest = [
    a.blocked > 0 ? `${a.blocked} blocked` : null,
    a.unknown > 0 ? `${a.unknown} not known` : null,
  ].filter((x): x is string => x !== null);
  return {
    pill: countryPill(t),
    ways: waysReachable(a),
    rest: rest.length > 0 ? rest.join(', ') : null,
  };
}

/** "8 of 9 ways in reachable · 5 networks checked" (null: no way in). */
export function waysLine(t: CardTotals, networks: number | null): string | null {
  const head = countryCard(t).ways;
  if (!head) return null;
  return networks && networks > 0 ? `${head} · ${plural(networks, 'network')} checked` : head;
}

/** The most networks one check round reached from this country over its ways in (null: no round yet). */
export function networksChecked(view: CountryViewResponse | undefined): number | null {
  if (!view) return null;
  let most = 0;
  for (const a of waysOf(view)) most = Math.max(most, a.address.evidence.round?.networks ?? 0);
  return most > 0 ? most : null;
}

/** "Blocked: a.example, b.example and 2 more" (null when no block is known). */
export function failingLine(t: CountryViewTotals, blocked: readonly string[]): string | null {
  if (wayCount(t) === 0) return null;
  if (t.addresses.blocked === 0) return null;
  // The names come from the country's own view; before it loads, the count alone.
  if (blocked.length === 0) return `${plural(t.addresses.blocked, 'way in', 'ways in')} blocked`;
  const shown = blocked.slice(0, 2).join(', ');
  const more = blocked.length - 2;
  return more > 0 ? `Blocked: ${shown} and ${more} more` : `Blocked: ${shown}`;
}

// --- the matrix ----------------------------------------------------------------------------------

export interface WayCell {
  state: CheckState;
  /** The word ("Works", "Blocked", "Some networks", "Not known"). */
  label: string;
}

/** One country's verdict on one way in (the server's state; `mixed` checks only colour an unknown one). */
export function wayCell(a: CountryViewAddress): WayCell {
  if (a.state === 'proven') return { state: 'ok', label: 'Works' };
  if (a.state === 'blocked')
    return a.v6?.serves
      ? { state: 'ok', label: 'Works over IPv6' }
      : { state: 'bad', label: 'Blocked' };
  if (a.evidence.probes?.verdict === 'mixed') return { state: 'warn', label: 'Some networks' };
  return { state: 'none', label: 'Not known' };
}

export interface WayRow {
  /** The edge id (the row's key). */
  id: string;
  address: string;
  node: string;
  /** The node's origin slug (its page). */
  nodeSlug: string;
  transport: string;
  /** Per country code; a country whose view is missing has no cell. */
  cells: Record<string, WayCell>;
  /** Newest check of it from any country (ms), or null. */
  lastAt: number | null;
}

export interface WaysMatrix {
  countries: string[];
  rows: WayRow[];
}

interface WayOf {
  address: CountryViewAddress;
  node: string;
  nodeSlug: string;
  transport: string;
}

/** A country's ways in: the published edge addresses of every node, once each. */
function waysOf(view: CountryViewResponse): WayOf[] {
  const out: WayOf[] = [];
  for (const o of view.origins)
    for (const l of o.listeners)
      for (const a of l.addresses)
        if (a.kind === 'edge' && a.publication === 'published')
          out.push({
            address: a,
            node: o.label ?? o.nodeName ?? o.slug,
            nodeSlug: o.slug,
            transport: protocolLine(l),
          });
  return out;
}

const RANK: Record<CheckState, number> = { bad: 0, warn: 1, none: 2, ok: 3 };

/** Worst first: most blocked countries, then most partial, then least known, then by address. */
function worse(a: WayRow, b: WayRow): number {
  const tally = (r: WayRow) => {
    const t = { bad: 0, warn: 0, none: 0, ok: 0 };
    for (const c of Object.values(r.cells)) t[c.state]++;
    return t;
  };
  const x = tally(a);
  const y = tally(b);
  return y.bad - x.bad || y.warn - x.warn || y.none - x.none || a.address.localeCompare(b.address);
}

/**
 * Every way in against every country, in the order of `views` (the censored
 * list's order), worst row first. A way in missing from one country's view has
 * no cell there.
 */
export function waysMatrix(views: readonly CountryViewResponse[]): WaysMatrix {
  const rows = new Map<string, WayRow>();
  for (const v of views) {
    for (const w of waysOf(v)) {
      const id = w.address.edgeId ?? w.address.address;
      const row: WayRow = rows.get(id) ?? {
        id,
        address: w.address.address,
        node: w.node,
        nodeSlug: w.nodeSlug,
        transport: w.transport,
        cells: {},
        lastAt: null,
      };
      row.cells[v.country] = wayCell(w.address);
      const at = Math.max(
        w.address.evidence.probes?.lastAt ?? 0,
        w.address.evidence.round?.at ?? 0,
      );
      if (at > 0) row.lastAt = Math.max(row.lastAt ?? 0, at);
      rows.set(id, row);
    }
  }
  return { countries: views.map((v) => v.country), rows: [...rows.values()].sort(worse) };
}

/** A column's cells by kind: `ok` = the totals' proven, `bad` = blocked, `other` = unknown. */
export function cellCounts(
  m: WaysMatrix,
  country: string,
): { ok: number; bad: number; other: number } {
  const out = { ok: 0, bad: 0, other: 0 };
  for (const r of m.rows) {
    const c = r.cells[country];
    if (!c) continue;
    if (c.state === 'ok') out.ok++;
    else if (c.state === 'bad') out.bad++;
    else out.other++;
  }
  return out;
}

/** The worst cell state of a row (its first column in a narrow screen). */
export function rowWorst(r: WayRow): CheckState {
  let worst: CheckState = 'ok';
  for (const c of Object.values(r.cells)) if (RANK[c.state] < RANK[worst]) worst = c.state;
  return Object.keys(r.cells).length === 0 ? 'none' : worst;
}

/** The blocked ways in of one country (addresses, worst rows first). */
export function blockedIn(m: WaysMatrix, country: string): string[] {
  return m.rows.filter((r) => r.cells[country]?.state === 'bad').map((r) => r.address);
}

// --- the page ------------------------------------------------------------------------------------

/** "4 censored countries · 1 with a block" (the page's one line). */
export function countriesMeta(totals: readonly CountryViewTotals[]): string {
  const n = totals.length;
  if (n === 0) return 'No censored country yet';
  const blocked = totals.filter((t) => t.addresses.blocked > 0).length;
  const head = plural(n, 'censored country', 'censored countries');
  const unknown = totals.filter((t) => t.addresses.unknown > 0).length;
  const empty = totals.filter((t) => wayCount(t) === 0).length;
  return [
    head,
    blocked && `${blocked} with a block`,
    unknown && `${unknown} with missing evidence`,
    empty && `${empty} without ways in`,
    !blocked && !unknown && !empty && 'all ways in reachable',
  ]
    .filter(Boolean)
    .join(' · ');
}

// Preserve the configured order within each group.
export function countryPriority(t: CardTotals): number {
  if (t.originsAtRisk > 0) return 0;
  if (t.addresses.blocked) return 1;
  if (t.addresses.unknown) return 2;
  return wayCount(t) === 0 ? 3 : 4;
}

/** How many rows the matrix shows before "Show all". */
export const MATRIX_ROWS = 8;

/**
 * The matrix's head when it holds more rows than it shows: how many show, of
 * how many, and the button's word. Null when every row fits. The numbers are
 * the rows actually drawn, so the head never promises a row it hides.
 */
export function matrixMore(
  total: number,
  showAll: boolean,
): { shown: string; button: string } | null {
  if (total <= MATRIX_ROWS) return null;
  return showAll
    ? { shown: `All ${total} shown`, button: 'Show fewer' }
    : { shown: `${MATRIX_ROWS} of ${total} shown`, button: 'Show all' };
}

export const MATRIX_EMPTY = 'No way in is in use yet. Front a node and its addresses show here.';

/** The one line that leads to the censored-country list and Delivery (Settings -> Advanced -> Countries). */
export const COUNTRY_MANAGE_LINE = 'Which countries are censored, and how members there get keys.';
export const COUNTRY_MANAGE_LINK = 'Settings';
