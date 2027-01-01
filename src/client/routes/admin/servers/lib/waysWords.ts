/**
 * The node page's Ways in and Checks tabs, as pure functions and words
 * (unit-tested in waysWords.test.ts; the glossary scan in
 * src/client/lib/adminCopy.test.ts reads every string here).
 *
 * Ways in draws how members reach the node: the checked countries on top,
 * every way in under them (the node's own address when members are given it,
 * then each address of its locations), the node at the bottom. A line's colour
 * is what that country sees of that way in. One address is open at a time
 * (`?address=`), with its facts, how each country sees it and its actions.
 *
 * Checks is one matrix: a row per transport, a column for FCP's app check and
 * one per checked country, each cell with its 24 h bars, worst row first. A
 * row opens into the app check, the networks that failed and what to do.
 *
 * Exports:
 *   WayTone, toneOfCountry(tone), worstTone(tones), TONE_RANK
 *   WayState, WAY_STATES, wayState(edge, replacing), replacingEdgeIds(rotations)
 *   wayKind(layer), wayTitle(kind, place)
 *   networksWords(lastRound), SeenRow, seenRows(lines, now)
 *   shortAge(ms), SinceEdge, sinceWords(state, edge, now), stateLine(state, edge, now)
 *   fillSeen(seen, countries), countriesOf(...lists)
 *   WayEntry, entryTone(entry, country), orderEntries(entries)
 *   shownAddresses(edges, listeners), drawnAddresses(entries), waysInCount(input)   the ways in: the tab's number and the diagram's
 *   testedLine(edge, retiring, now)        the panel's Tested row
 *   spread(n), curve(x1, y1, x2, y2)       the diagram's positions (per mille) and lines
 *   CheckCell, cellOf(bars), rowRank(row), orderCheckRows(rows), hourly(bars)
 *   MatrixRow, checkMatrix(input)          the matrix from the node's 24 h checks
 *   addressMatrix(input)                   the matrix of a node added by hand (no history)
 *   matrixRank(row), worstAddress(row), verdictOfTone(tone)
 *   checkTodo(input)                       the row's "What to do"
 *   WAYS_WORDS, CHECKS_WORDS, LEGEND
 */
import { codeLabel, type Tone } from '@client/lib/edgeCodes';
import { countryName } from '@client/lib/countries';
import type { CheckMark } from '@shared/contracts/servers';
import type { PillKind } from '../ui/parts';
import type { CountryLineWords } from '../../edges/lib/statusWords';
import { agoWords, lastVerdict, type CheckRow, type Verdict } from './nodeOverview';

// --- tones -------------------------------------------------------------------

/** A line or a dot: reachable, some networks, blocked, not checked yet. */
export type WayTone = 'ok' | 'warn' | 'bad' | 'idle';

export const TONE_RANK: Record<WayTone, number> = { idle: 0, ok: 1, warn: 2, bad: 3 };

/** What a country line's tone (statusWords.countryLine) draws as. */
export function toneOfCountry(tone: Tone): WayTone {
  if (tone === 'success') return 'ok';
  if (tone === 'danger') return 'bad';
  if (tone === 'warning') return 'warn';
  return 'idle';
}

/** The worst of several tones ('idle' when there are none). */
export function worstTone(tones: readonly WayTone[]): WayTone {
  return tones.reduce<WayTone>((w, t) => (TONE_RANK[t] > TONE_RANK[w] ? t : w), 'idle');
}

/** The legend under the diagram, in the order the colours rank. */
export const LEGEND: ReadonlyArray<{ tone: WayTone; label: string }> = [
  { tone: 'ok', label: 'Reachable' },
  { tone: 'warn', label: 'Some networks' },
  { tone: 'bad', label: 'Blocked' },
  { tone: 'idle', label: 'Not checked yet' },
];

// --- the state of one address --------------------------------------------------

export type WayState = 'in_use' | 'spare' | 'replacing' | 'retiring';

/** One state per address, as a pill. */
export const WAY_STATES: Record<WayState, { label: string; kind: PillKind }> = {
  in_use: { label: 'Published', kind: 'muted' },
  spare: { label: 'Spare', kind: 'info' },
  replacing: { label: 'Replacing', kind: 'warn' },
  retiring: { label: 'Retiring', kind: 'muted' },
};

/** The addresses a replacement still running is taking out of use. */
export function replacingEdgeIds(
  rotations: ReadonlyArray<{ kind: string; terminal: boolean; targetEdgeId: string | null }>,
): Set<string> {
  return new Set(
    rotations
      .filter((r) => r.kind === 'replace' && !r.terminal && r.targetEdgeId)
      .map((r) => r.targetEdgeId!),
  );
}

/** In use, Spare, Replacing (a replacement of it is running) or Retiring (drained, or being deleted). */
export function wayState(
  e: { id: string; publication: string; status: string },
  replacing: ReadonlySet<string>,
): WayState {
  if (e.publication === 'draining' || e.status === 'destroying') return 'retiring';
  if (e.publication === 'published') return replacing.has(e.id) ? 'replacing' : 'in_use';
  return 'spare';
}

// --- what an address is ----------------------------------------------------------

/** A CDN name (an L7 front) or a load balancer address (L4). */
export function wayKind(layer: string): string {
  return layer === 'l7' ? 'CDN' : 'Load balancer';
}

/** "Load balancer · Frankfurt", "CDN"; the place when the location has a name. */
export function wayTitle(kind: string, place: string | null): string {
  return place ? `${kind} · ${place}` : kind;
}

// --- how each country sees it ------------------------------------------------------

/** One country under an address: its tone, a short word and the networks line. */
export interface SeenRow {
  country: string;
  tone: WayTone;
  /** "Reachable", "Blocked for 41 min", "Not checked yet". */
  label: string;
  /** "1 of 4 checks failed · 3 networks", the reason, both when nothing is decided, or null. */
  detail: string | null;
}

/**
 * "1 of 4 checks failed · 3 networks" / "5 checks passed · 4 networks" from the
 * newest round there; null with no round. `ok` and `fail` count checks, and
 * several checks can share one network, so neither is ever "of" the networks.
 */
export function networksWords(
  round: { ok: number; fail: number; networks: number } | null | undefined,
): string | null {
  if (!round || round.networks <= 0) return null;
  const total = round.ok + round.fail;
  const checks = total === 1 ? 'check' : 'checks';
  const networks = `${round.networks} ${round.networks === 1 ? 'network' : 'networks'}`;
  return round.fail > 0
    ? `${round.fail} of ${total} ${checks} failed · ${networks}`
    : `${total} ${checks} passed · ${networks}`;
}

/** Whether a networks line (`networksWords`) says that some check failed. */
export const saysFailed = (line: string | null | undefined): line is string =>
  !!line?.includes(' failed · ');

/**
 * Each checked country's line, worded for the address panel and the table. The
 * counts stand for the reason once a country is decided. While it is not
 * ("Not known"), they can all have passed, so the line also says why.
 */
export function seenRows(
  lines: ReadonlyArray<{
    words: CountryLineWords;
    round?: { ok: number; fail: number; networks: number } | null;
  }>,
): SeenRow[] {
  return lines.map(({ words, round }) => {
    const tone = toneOfCountry(words.tone);
    const label = words.label === 'Works' ? 'Reachable' : words.label;
    const counts = networksWords(round);
    const undecided = words.from === null;
    return {
      country: words.country,
      tone,
      label,
      detail:
        counts && undecided && words.reason
          ? `${counts}. ${words.reason}`
          : (counts ?? words.reason),
    };
  });
}

/**
 * Every country in `countries`, in that order: a country with no line of its
 * own reads "Not checked yet", so every way in lists the same countries.
 */
export function fillSeen(seen: readonly SeenRow[], countries: readonly string[]): SeenRow[] {
  return countries.map(
    (country) =>
      seen.find((s) => s.country === country) ?? {
        country,
        tone: 'idle',
        label: 'Not checked yet',
        detail: null,
      },
  );
}

/** The countries of several ways in, first seen first. */
export function countriesOf(...lists: ReadonlyArray<readonly string[]>): string[] {
  const out: string[] = [];
  for (const l of lists) for (const cc of l) if (!out.includes(cc)) out.push(cc);
  return out;
}

// --- ages -------------------------------------------------------------------------

/** "40 min", "7 h", "12 d". */
export function shortAge(ms: number): string {
  const min = Math.max(0, Math.round(ms / 60_000));
  if (min < 60) return `${min} min`;
  const h = Math.round(min / 60);
  if (h < 48) return `${h} h`;
  return `${Math.round(h / 24)} d`;
}

/** The fields an address's age is read from. */
export interface SinceEdge {
  status: string;
  publishedAt: string | null;
  createdAt: string;
  statusChangedAt: string;
  drainUntil: string | null;
}

/**
 * What is true of a retiring address now, short (the table's Since column) and
 * as a line (the address panel's State row): its retiring time runs ("ends in
 * 3 h"), its deletion gave up ("stuck 5 h"), the provider deletes it
 * ("deleting 4 min"), its time is up and the deletion has not started ("ended
 * 2 h ago"), else how long it has been retiring.
 */
function retiringWords(e: SinceEdge, now: number): { short: string; line: string } {
  const changed = shortAge(now - Date.parse(e.statusChangedAt));
  if (e.status === 'needs_operator')
    return { short: `stuck ${changed}`, line: `Retiring, deletion stuck for ${changed}` };
  if (e.status === 'destroying')
    return { short: `deleting ${changed}`, line: `Being deleted for ${changed}` };
  const until = e.drainUntil ? Date.parse(e.drainUntil) : null;
  if (until !== null && until > now) {
    const left = shortAge(until - now);
    return { short: `ends in ${left}`, line: `Retiring, deleted in ${left}` };
  }
  if (until !== null) {
    const over = shortAge(now - until);
    return { short: `ended ${over} ago`, line: `Retiring time ended ${over} ago, deleted next` };
  }
  return { short: changed, line: `Retiring for ${changed}` };
}

/** How long it has been what it is: in use since it went in use, a spare since it was made. */
export function sinceWords(state: WayState, e: SinceEdge, now: number): string {
  if (state === 'retiring') return retiringWords(e, now).short;
  const from = state === 'spare' ? e.createdAt : (e.publishedAt ?? e.createdAt);
  return shortAge(now - Date.parse(from));
}

/** "Published for 6 d", "Retiring, deleted in 3 h", for the address panel. */
export function stateLine(state: WayState, e: SinceEdge, now: number): string {
  if (state === 'retiring') return retiringWords(e, now).line;
  return `${WAY_STATES[state].label} for ${sinceWords(state, e, now)}`;
}

// --- the entries --------------------------------------------------------------------

/** One way in: the node's own address, or one address of a location. */
export interface WayEntry {
  /** The edge id, or `direct` for the node's own address. */
  id: string;
  kind: 'direct' | 'address';
  /** "Direct", "Load balancer · Frankfurt", "CDN". */
  title: string;
  /** The main form: a name, else IPv4, else IPv6. */
  address: string;
  /** Null for the node's own address. */
  state: WayState | null;
  seen: SeenRow[];
}

/** What the entry's box shows: the picked country's tone, else the worst of every country. */
export function entryTone(e: Pick<WayEntry, 'seen'>, country: string | null): WayTone {
  if (country) return e.seen.find((s) => s.country === country)?.tone ?? 'idle';
  return worstTone(e.seen.map((s) => s.tone));
}

const STATE_ORDER: Record<WayState, number> = { replacing: 0, in_use: 1, spare: 2, retiring: 3 };

/** Direct first, then in use (a replacing one first), spares, retiring; worst first within each. */
export function orderEntries<T extends WayEntry>(entries: readonly T[]): T[] {
  return [...entries].sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === 'direct' ? -1 : 1;
    const s = (a.state ? STATE_ORDER[a.state] : 0) - (b.state ? STATE_ORDER[b.state] : 0);
    if (s !== 0) return s;
    return TONE_RANK[entryTone(b, null)] - TONE_RANK[entryTone(a, null)];
  });
}

/**
 * The addresses a node page lists: those of a transport still served, in use,
 * spare (active) or retiring (draining, or being deleted at the provider).
 */
export function shownAddresses<
  T extends { listenerId: string; publication: string; status: string },
>(edges: readonly T[], liveListenerIds: ReadonlySet<string>): T[] {
  return edges.filter(
    (e) =>
      e.status !== 'destroyed' &&
      liveListenerIds.has(e.listenerId) &&
      (e.publication !== 'unpublished' || e.status === 'active' || e.status === 'destroying'),
  );
}

/** What the diagram draws: the addresses in use (a replacing one too), else the spares while none is. */
export function drawnAddresses<T extends { state: WayState | null }>(entries: readonly T[]): T[] {
  const inUse = entries.filter((x) => x.state === 'in_use' || x.state === 'replacing');
  return inUse.length > 0 ? inUse : entries.filter((x) => x.state === 'spare');
}

/**
 * How many ways in a node has, the number its tab and its diagram both show:
 * the node's own address when members are given it, plus the addresses drawn.
 */
export function waysInCount(input: {
  direct: boolean;
  edges: ReadonlyArray<{ id: string; publication: string; status: string }>;
  replacing?: ReadonlySet<string>;
}): number {
  const states = input.edges.map((e) => ({ state: wayState(e, input.replacing ?? new Set()) }));
  return (input.direct ? 1 : 0) + drawnAddresses(states).length;
}

/**
 * The address panel's Tested line: when it was tested ("7 min ago", "7 min
 * ago by FCP's app"), what is missing ("Not tested yet"), or null when no time
 * is on record or no test is asked of it (the row is then left out).
 */
export function testedLine(
  e: {
    verification: {
      required: boolean;
      current: boolean | null;
      stale: boolean | null;
      record: { at: string; method: string } | null;
      learnedAddress?: string | null;
    };
  },
  retiring: boolean,
  now: number,
): { text: string; warn: boolean } | null {
  const v = e.verification;
  if (!v.required || retiring) return null;
  if (v.current && v.learnedAddress)
    return { text: `New address ${v.learnedAddress} not served until tested`, warn: true };
  if (v.current) {
    if (!v.record?.at) return null;
    const ago = agoWords(v.record.at, now);
    return { text: v.record.method === 'client_check' ? `${ago} by FCP's app` : ago, warn: false };
  }
  if (v.stale) return { text: 'Retest needed', warn: true };
  return { text: 'Not tested yet', warn: true };
}

// --- the diagram ----------------------------------------------------------------------

/** `n` centres spread over 0..1000 (per mille of the width). */
export function spread(n: number): number[] {
  return Array.from({ length: n }, (_, i) => Math.round((1000 * (i + 0.5)) / n));
}

/** A line from (x1, y1) down to (x2, y2), bending halfway. */
export function curve(x1: number, y1: number, x2: number, y2: number): string {
  const mid = Math.round((y1 + y2) / 2);
  return `M${x1} ${y1} C${x1} ${mid} ${x2} ${mid} ${x2} ${y2}`;
}

// --- Checks ---------------------------------------------------------------------------

/** One cell of the matrix: the newest verdict and the bars it came from. */
export interface CheckCell {
  verdict: Verdict | null;
  bars: CheckMark[];
}

/** A decided state in the matrix's words (as a check round's verdict reads). */
const DECIDED_VERDICT: Record<'blocked' | 'proven', Verdict> = {
  blocked: { tone: 'bad', word: 'blocked' },
  proven: { tone: 'ok', word: 'OK' },
};

export function cellOf(bars: readonly CheckMark[] | null | undefined): CheckCell {
  return { verdict: lastVerdict(bars), bars: bars ? [...bars] : [] };
}

const VERDICT_RANK: Record<string, number> = { bad: 3, warn: 2, ok: 1 };

/** The worst newest verdict of a row (0 none, 1 ok, 2 some networks, 3 blocked). */
export function rowRank(row: Pick<CheckRow, 'app' | 'countries'>): number {
  return Math.max(
    0,
    ...[row.app, ...Object.values(row.countries)].map((v) => (v ? (VERDICT_RANK[v.tone] ?? 0) : 0)),
  );
}

/** Worst row first; the node's own order otherwise. */
export function orderCheckRows<T extends Pick<CheckRow, 'app' | 'countries'>>(
  rows: readonly T[],
): T[] {
  return rows
    .map((r, i) => ({ r, i }))
    .sort((a, b) => rowRank(b.r) - rowRank(a.r) || a.i - b.i)
    .map((x) => x.r);
}

/** A transport's "What to do", from what its row shows. */
export interface CheckTodo {
  title: string;
  body: string;
  /** The button: replace an address (Ways in), front the node, open the transport or its groups, or none. */
  action: 'replace' | 'front' | 'transport' | 'groups' | null;
  label: string | null;
}

export function checkTodo(input: {
  app: Verdict | null;
  blockedIn: string[];
  someIn: string[];
  fronted: boolean | null;
  /** Automatic replacement is on for the node. */
  auto: boolean;
  /**
   * The node's last automatic replacement failed and the alert for it is still
   * up: its reason code ('' when the server gave none). Absent: none failed.
   */
  failed?: string | null;
}): CheckTodo {
  const { app, blockedIn, someIn, fronted, auto } = input;
  const failed = input.failed ?? null;
  if (app && app.tone !== 'ok')
    return {
      title: 'Look at the transport',
      body: "FCP's own app could not connect through it. Check the transport's settings and the node's log.",
      action: 'transport',
      label: 'Open Transports',
    };
  if (blockedIn.length > 0 || someIn.length > 0) {
    const names = (ccs: string[]) => ccs.map((cc) => countryName(cc, 'en')).join(', ');
    const where = [
      blockedIn.length > 0 ? `Blocked in ${names(blockedIn)}.` : null,
      someIn.length > 0 ? `Blocked on some networks in ${names(someIn)}.` : null,
    ]
      .filter(Boolean)
      .join(' ');
    if (fronted)
      return {
        title: 'Replace the address',
        body: !auto
          ? `${where} A fresh address usually works again for days. Automatic replacement is off, so replace it here.`
          : failed !== null
            ? `${where} FCP tried to replace it and the last try failed${failed ? `: ${codeLabel(failed)}` : ''}. Replace it here, or see the run under Activity.`
            : `${where} A fresh address usually works again for days. FCP replaces it on its own when the block holds.`,
        action: 'replace',
        label: 'Open its addresses',
      };
    return {
      title: 'Front this node',
      body: `${where} Members there reach the node's own address. Fronting gives them addresses that can be replaced when one is blocked.`,
      action: fronted === null ? null : 'front',
      label: fronted === null ? null : 'Front this node',
    };
  }
  return {
    title: 'Nothing to do',
    body: 'Every check passed at its last run.',
    action: null,
    label: null,
  };
}

/** 48 half hours as 24 hours, the worst of each pair: a table cell has room for 24 bars. */
export function hourly(bars: readonly CheckMark[]): CheckMark[] {
  const RANK: Record<CheckMark, number> = { none: 0, ok: 1, warn: 2, bad: 3 };
  const out: CheckMark[] = [];
  // Pairs counted from the newest end, so the current half hour is never left alone.
  const start = bars.length % 2;
  if (start === 1) out.push(bars[0]!);
  for (let i = start; i < bars.length; i += 2) {
    const a = bars[i]!;
    const b = bars[i + 1] ?? 'none';
    out.push(RANK[b] > RANK[a] ? b : a);
  }
  return out;
}

/** One address's checks under a transport row. */
export interface AddressChecks {
  key: string;
  /** "198.51.100.22", "Direct · port 443". */
  label: string;
  /** The edge it is, to open it under Ways in (null: the node's own address). */
  edgeId: string | null;
  app: CheckCell;
  countries: Record<string, CheckCell>;
}

/** One row of the Checks matrix. */
export interface MatrixRow {
  tag: string;
  name: string;
  where: string;
  app: CheckCell;
  countries: Record<string, CheckCell>;
  /** "3 of 5 checks failed · 4 networks" per country, where a round counted networks. */
  networks: Record<string, string | null>;
  addresses: AddressChecks[];
  todo: CheckTodo;
}

type CountryBarsIn = ReadonlyArray<{ country: string; bars: CheckMark[] }>;
type MatrixNode = {
  checks: {
    transports: ReadonlyArray<{ tag: string; app: CheckMark[] | null; countries: CountryBarsIn }>;
    addresses: ReadonlyArray<{
      targetKind: 'edge' | 'relay';
      targetRef: string;
      port: number | null;
      tag: string | null;
      app: CheckMark[] | null;
      countries: CountryBarsIn;
    }>;
  } | null;
};

/** A matrix row's worst newest verdict, as rowRank reads a CheckRow. */
export function matrixRank(m: Pick<MatrixRow, 'app' | 'countries'>): number {
  return rowRank({
    app: m.app.verdict,
    countries: Object.fromEntries(Object.entries(m.countries).map(([k, c]) => [k, c.verdict])),
  });
}

const byRank = (rows: MatrixRow[]): MatrixRow[] =>
  rows
    .map((m, i) => ({ m, i, rank: matrixRank(m) }))
    .sort((a, b) => b.rank - a.rank || a.i - b.i)
    .map((x) => x.m);

const blockedWhere = (countries: Record<string, CheckCell>) => ({
  blockedIn: Object.entries(countries)
    .filter(([, c]) => c.verdict?.tone === 'bad')
    .map(([cc]) => cc),
  someIn: Object.entries(countries)
    .filter(([, c]) => c.verdict?.tone === 'warn')
    .map(([cc]) => cc),
});

/**
 * The matrix, worst row first: each transport's app check and countries as
 * cells, its addresses under it, the networks line per country and what to do.
 */
export function checkMatrix(input: {
  node: MatrixNode;
  rows: readonly CheckRow[];
  /** An edge's address in words (null: not one of this node's addresses any more). */
  edgeLabel: (edgeId: string) => string | null;
  /** The networks line of a transport in a country. */
  networks: (tag: string, country: string) => string | null;
  /** Whether the transport reaches members through addresses (null: not known). */
  frontedOf: (tag: string) => boolean | null;
  auto: boolean;
  /** As checkTodo's `failed`. */
  failed?: string | null;
  /**
   * FCP's decided state of an address in a country (its country check or a
   * mark: what delivery uses and Ways in says), or null when none is decided.
   * A decided state is the address cell's word; the newest round stays in its
   * bars and the networks line, so both tabs say the same of one address.
   */
  decided?: (edgeId: string, country: string) => 'blocked' | 'proven' | null;
}): MatrixRow[] {
  const { node, rows, edgeLabel, networks, frontedOf, auto, failed, decided } = input;
  const byTag = new Map((node.checks?.transports ?? []).map((t) => [t.tag, t]));
  return byRank(
    rows.map((r): MatrixRow => {
      const t = byTag.get(r.tag);
      const countries = Object.fromEntries(
        (t?.countries ?? []).map((c) => [c.country, cellOf(c.bars)]),
      );
      const addresses: AddressChecks[] = [];
      for (const a of node.checks?.addresses ?? []) {
        if (a.tag !== r.tag) continue;
        const label =
          a.targetKind === 'edge'
            ? edgeLabel(a.targetRef)
            : `Direct${a.port !== null ? ` · port ${a.port}` : ''}`;
        if (!label) continue;
        addresses.push({
          key: `${a.targetKind}:${a.targetRef}:${a.port ?? ''}`,
          label,
          edgeId: a.targetKind === 'edge' ? a.targetRef : null,
          app: cellOf(a.app),
          countries: Object.fromEntries(
            a.countries.map((c) => {
              const cell = cellOf(c.bars);
              const state = a.targetKind === 'edge' ? decided?.(a.targetRef, c.country) : null;
              return [c.country, state ? { ...cell, verdict: DECIDED_VERDICT[state] } : cell];
            }),
          ),
        });
      }
      return {
        tag: r.tag,
        name: r.name,
        where: r.where,
        app: cellOf(t?.app),
        countries,
        networks: Object.fromEntries(Object.keys(countries).map((cc) => [cc, networks(r.tag, cc)])),
        addresses,
        todo: checkTodo({
          app: r.app,
          ...blockedWhere(countries),
          fronted: frontedOf(r.tag),
          auto,
          failed,
        }),
      };
    }),
  );
}

const TONE_VERDICT: Record<Exclude<WayTone, 'idle'>, Verdict> = {
  ok: { tone: 'ok', word: 'OK' },
  warn: { tone: 'warn', word: 'some networks' },
  bad: { tone: 'bad', word: 'blocked' },
};

/** A country tone as a matrix verdict (null: not checked yet). */
export function verdictOfTone(t: WayTone): Verdict | null {
  return t === 'idle' ? null : TONE_VERDICT[t];
}

type Round = { ok: number; fail: number; networks: number };

/**
 * The matrix of a node FCP has no history for (one added by hand): a row per
 * transport from its addresses' newest country checks, no bars (none are
 * kept), no app check. Worst row first.
 */
export function addressMatrix(input: {
  transports: ReadonlyArray<{
    key: string;
    name: string;
    where: string;
    edges: ReadonlyArray<{
      id: string;
      label: string;
      seen: readonly SeenRow[];
      /** The newest round per country, for the networks line. */
      rounds: Readonly<Record<string, Round | null>>;
    }>;
  }>;
  auto: boolean;
  /** As checkTodo's `failed`. */
  failed?: string | null;
}): MatrixRow[] {
  return byRank(
    input.transports.map((t): MatrixRow => {
      const countries: Record<string, CheckCell> = {};
      const networks: Record<string, string | null> = {};
      const all = [...new Set(t.edges.flatMap((e) => e.seen.map((s) => s.country)))];
      for (const cc of all) {
        const tones = t.edges.map((e) => e.seen.find((s) => s.country === cc)?.tone ?? 'idle');
        countries[cc] = { verdict: verdictOfTone(worstTone(tones)), bars: [] };
        const worst = t.edges
          .map((e) => e.rounds[cc] ?? null)
          .filter((r): r is Round => !!r && r.networks > 0)
          .sort((a, b) => b.fail - a.fail)[0];
        networks[cc] = networksWords(worst);
      }
      return {
        tag: t.key,
        name: t.name,
        where: t.where,
        app: { verdict: null, bars: [] },
        countries,
        networks,
        addresses: t.edges.map((e) => ({
          key: e.id,
          label: e.label,
          edgeId: e.id,
          app: { verdict: null, bars: [] },
          countries: Object.fromEntries(
            e.seen.map((s) => [s.country, { verdict: verdictOfTone(s.tone), bars: [] }]),
          ),
        })),
        todo: checkTodo({
          app: null,
          ...blockedWhere(countries),
          fronted: true,
          auto: input.auto,
          failed: input.failed,
        }),
      };
    }),
  );
}

/** The worst address of a transport in a country it is blocked in, to open under Ways in. */
export function worstAddress(row: Pick<MatrixRow, 'addresses'>): string | null {
  let best: { id: string; rank: number } | null = null;
  for (const a of row.addresses) {
    if (!a.edgeId) continue;
    const rank = Math.max(
      0,
      ...Object.values(a.countries).map((c) =>
        c.verdict ? (VERDICT_RANK[c.verdict.tone] ?? 0) : 0,
      ),
    );
    if (!best || rank > best.rank) best = { id: a.edgeId, rank };
  }
  return best?.id ?? null;
}

// --- words ---------------------------------------------------------------------------

export const WAYS_WORDS = {
  head: 'Addresses',
  seenFrom: 'Seen from',
  allCountries: 'All countries',
  diagramLabel: 'How members reach this node, from each checked country',
  direct: 'Direct',
  add: 'Add a spare address',
  addLocation: 'Add a location',
  frontThis: 'Front this node',
  noTransport: 'This node has no transport FCP can front yet.',
  noCountries: 'No country checks yet. Lines turn green, amber or red once a country is checked.',
  pickOne: 'Pick a way in to see it here.',
  auto: 'Replace automatically',
  locations: 'Locations',
  change: 'Change',
  trusted: 'Trusted addresses',
  spread: 'Spread members over the addresses',
  spareReady: (address: string) => `Tested spare available: ${address}.`,
  spareUntested: (address: string) => `Spare ${address} waits for a test before it can take over.`,
  importExisting: 'Bring in an address you already run',
  directNotGiven:
    'Members are not given this address while the node is fronted. It is here so you can see how each country reaches the node itself.',
  directGiven:
    "Members reach the node's own address. Fronting puts addresses in front that can be replaced when one is blocked.",
  directOnly: (n: number) =>
    n === 0
      ? 'No transport of this node is served on its own address.'
      : `Serves ${n} ${n === 1 ? 'transport' : 'transports'} on its own address.`,
  checking: 'Checking from every country. Results in a few minutes.',
} as const;

export const CHECKS_WORDS = {
  head: 'Checks from outside and inside',
  transport: 'Transport',
  app: 'App check',
  appDetail: (name: string) => `App check · ${name}`,
  from: (country: string) => `From ${country}`,
  todo: 'What to do',
  addresses: 'By address',
  noBars: 'No check in the last 24 hours.',
  open: (name: string) => `Show why for ${name}`,
  byHandNote:
    "Countries come from each address's newest check, every 30 min. FCP keeps no history for a node added by hand, so there are no bars and no app check.",
} as const;
