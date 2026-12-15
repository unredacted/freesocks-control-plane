/**
 * What a node page's Overview and Activity tabs show, as data (pure; unit-tested
 * in nodeOverview.test.ts). The components only lay it out.
 *
 *   waysStrip(input)            the four ways in: Direct, Load balancer, CDN, Exit
 *   lastVerdict(bars)           the newest check in a row of bars, in words
 *   checkRows(node, names)      one row per transport: its bars, the app check, each country
 *   checkCountries(rows)        the country columns, in first-seen order
 *   peopleStats(numbers, now)   Online now, Traffic today, Keys on this node (a null one is left out)
 *   sparkPath(values, w, h)     the 24 h line as SVG path data (line and area)
 *   modesServed(...)            keys per mode group
 *   machineRows(...)            CPU, Xray, set up by (a line with no reading is left out)
 *   activityKind(entry)         which Activity filter chip an event belongs to
 *   dayGroups(entries, now)     events under Today / Yesterday / a weekday / a date
 *   shortWhen(iso, now), whenLabel(iso, now)   a short list's time column, and in full
 *
 * Every number comes from the server (`node.numbers`, `node.checks`, docs/servers.md
 * "Node numbers"); nothing here guesses one. No em-dashes.
 */
import type { CheckMark, NodeNumbers, NodeView } from '../../../../../shared/contracts/servers';
import type { UiTone } from '../ui/parts';
import { LOAD_WORDS, loadLevel } from '../ui/parts';

const n = (x: number) => x.toLocaleString('en-US');
const plural = (count: number, one: string, many = `${one}s`) =>
  `${n(count)} ${count === 1 ? one : many}`;

// --- Ways in ----------------------------------------------------------------

export interface WayCell {
  key: 'direct' | 'l4' | 'l7' | 'exit';
  unused?: boolean;
  title: string;
  tone: UiTone;
  /** The dot in words, for a screen reader ("Reachable", "Some blocked", "Not in use"). */
  state: string;
  value: string;
  /** The value is an address: mono. */
  mono: boolean;
  sub: string;
}

/**
 * How the checked countries see a way in, the Ways in tab's tone
 * (waysWords `entryTone` with no country picked): reachable, blocked on some
 * networks, blocked, or not checked yet.
 */
export type SeenTone = 'ok' | 'warn' | 'bad' | 'idle';

/** An edge as the strip needs it (EdgeAdmin, the fields read here). */
export interface WayEdge {
  layer: 'l4' | 'l7';
  publication: 'unpublished' | 'published' | 'draining';
  status: string;
  health: 'online' | 'offline' | 'degraded' | 'unknown';
  addresses: { v4: string | null; v6: string | null; hostname: string | null };
  /** The worst of what the checked countries see of it (absent: not checked yet). */
  seen?: SeenTone;
}

export interface WaysInput {
  node: { address: string | null; online: boolean; isDisabled: boolean } | null;
  /** The mode names members reach directly ("Maximum privacy"), with the transport word. */
  direct: readonly string[];
  /** The worst of what the checked countries see of the node's own address (absent: not checked). */
  directSeen?: SeenTone;
  /** An origin fronts the node: true, false, or null while not known. */
  fronted: boolean | null;
  edges: readonly WayEdge[];
  /**
   * WARP on this node: its backend's state and the node's; null: no WARP;
   * 'unknown': FCP does not run the machine (an origin added by hand).
   */
  warp:
    | 'unknown'
    | {
        backend: 'off' | 'provision' | 'active';
        node: 'ready' | 'waiting' | 'unverified' | null;
        rules: number;
      }
    | null;
}

/** The strip's words for its dots, as the Ways in tab says them. */
export const WAY_STATE_WORDS = {
  ok: 'Reachable',
  warn: 'Some blocked',
  bad: 'Not reachable',
  idle: 'Not in use',
} as const;

const live = (e: WayEdge) => e.status !== 'destroyed' && e.status !== 'failed';
const edgeAddress = (e: WayEdge) => e.addresses.hostname ?? e.addresses.v4 ?? e.addresses.v6 ?? '';

/**
 * One address in use, as the strip colours it: offline at the provider is not
 * reachable; blocked anywhere (or degraded) is some blocked; else reachable.
 * A provider that reports no health and a country not checked yet are not
 * problems: the Ways in tab shows the same address in use and reachable.
 */
function inUseTone(e: WayEdge): 'ok' | 'warn' | 'bad' {
  if (e.health === 'offline') return 'bad';
  if (e.health === 'degraded' || e.seen === 'bad' || e.seen === 'warn') return 'warn';
  return 'ok';
}

function layerCell(key: 'l4' | 'l7', title: string, input: WaysInput): WayCell {
  const idle = (value: string, sub: string): WayCell => ({
    key,
    title,
    tone: 'muted',
    state: WAY_STATE_WORDS.idle,
    value,
    mono: false,
    sub,
  });
  // Still reading the addresses: say it is loading, never a state it is not in.
  if (input.fronted === null) return { ...idle('Loading…', ''), state: 'Loading' };
  const edges = input.edges.filter((e) => e.layer === key && live(e));
  const inUse = edges.filter((e) => e.publication === 'published');
  const spares = edges.filter((e) => e.publication === 'unpublished');
  const retiring = edges.filter((e) => e.publication === 'draining');
  if (edges.length === 0)
    return {
      ...idle(
        'None',
        input.fronted ? 'This node has no address of this kind' : 'The node is not fronted',
      ),
      unused: true,
    };
  const sub = [
    `Published ${n(inUse.length)}`,
    spares.length ? `Spare ${n(spares.length)}` : null,
    retiring.length ? `Retiring ${n(retiring.length)}` : null,
  ]
    .filter(Boolean)
    .join(', ');
  // None in use: grey, like an address the Ways in tab lists as a spare or retiring.
  if (inUse.length === 0) return idle(spares.length ? 'Spare only' : 'Retiring', sub);
  const tones = inUse.map(inUseTone);
  const tone: 'ok' | 'warn' | 'bad' = tones.every((t) => t === 'bad')
    ? 'bad'
    : tones.some((t) => t !== 'ok')
      ? 'warn'
      : 'ok';
  return {
    key,
    title,
    tone,
    state: WAY_STATE_WORDS[tone],
    value: inUse.length === 1 ? edgeAddress(inUse[0]!) : `${n(inUse.length)} addresses`,
    mono: inUse.length === 1,
    sub,
  };
}

/** The four ways in, left to right. */
export function waysStrip(input: WaysInput): WayCell[] {
  const node = input.node;
  const directTone: 'ok' | 'warn' | 'bad' | 'muted' =
    !node?.address || node.isDisabled || (node.online && input.direct.length === 0)
      ? 'muted'
      : !node.online
        ? 'bad'
        : input.directSeen === 'bad' || input.directSeen === 'warn'
          ? 'warn'
          : 'ok';
  const direct: WayCell = {
    key: 'direct',
    title: 'Direct',
    tone: directTone,
    state: WAY_STATE_WORDS[directTone === 'muted' ? 'idle' : directTone],
    value: node?.address ?? 'No address',
    mono: !!node?.address,
    sub: node?.isDisabled
      ? 'Turned off'
      : input.direct.length > 0
        ? input.direct.join(' · ')
        : 'Members do not get it',
  };
  const w = input.warp === 'unknown' ? null : input.warp;
  const exit: WayCell =
    input.warp === 'unknown'
      ? {
          key: 'exit',
          title: 'Exit',
          tone: 'muted',
          state: 'Not known',
          value: 'Not known',
          mono: false,
          sub: 'FCP does not run this machine',
        }
      : w && w.backend === 'active' && w.node === 'ready'
        ? {
            key: 'exit',
            title: 'Exit',
            tone: 'ok',
            state: 'Working',
            value: 'Direct + WARP',
            mono: false,
            sub: w.rules > 0 ? `${plural(w.rules, 'rule')} through WARP` : 'Every site direct',
          }
        : w && w.backend !== 'off'
          ? {
              key: 'exit',
              title: 'Exit',
              tone: w.node === 'unverified' ? 'warn' : 'info',
              state: w.node === 'unverified' ? 'Not confirmed' : 'Getting ready',
              value: 'Direct',
              mono: false,
              sub: w.node === 'unverified' ? 'WARP not confirmed here' : 'WARP getting ready',
            }
          : {
              key: 'exit',
              title: 'Exit',
              tone: 'ok',
              state: 'Working',
              value: 'Direct',
              mono: false,
              sub: 'Every site from the node',
            };
  return [direct, layerCell('l4', 'Load balancer', input), layerCell('l7', 'CDN', input), exit];
}

// --- Checks -----------------------------------------------------------------

export interface Verdict {
  tone: UiTone;
  word: string;
}

const MARK_VERDICT: Record<Exclude<CheckMark, 'none'>, Verdict> = {
  ok: { tone: 'ok', word: 'OK' },
  warn: { tone: 'warn', word: 'some networks' },
  bad: { tone: 'bad', word: 'blocked' },
};

/** The newest check of a row of bars (oldest first), or null when none ran. */
export function lastVerdict(bars: readonly CheckMark[] | null | undefined): Verdict | null {
  if (!bars) return null;
  for (let i = bars.length - 1; i >= 0; i--) {
    const m = bars[i]!;
    if (m !== 'none') return MARK_VERDICT[m];
  }
  return null;
}

const RANK: Record<CheckMark, number> = { none: 0, ok: 1, warn: 2, bad: 3 };

/** The worst mark of each half hour across several rows of bars. */
export function worstBars(rows: readonly (readonly CheckMark[])[]): CheckMark[] {
  const len = Math.max(0, ...rows.map((r) => r.length));
  const out: CheckMark[] = [];
  for (let i = 0; i < len; i++) {
    let worst: CheckMark = 'none';
    for (const r of rows) {
      // Rows are aligned on their newest end.
      const m = r[r.length - len + i];
      if (m && RANK[m] > RANK[worst]) worst = m;
    }
    out.push(worst);
  }
  return out;
}

export interface CheckRow {
  tag: string;
  name: string;
  /** "tcp/443", "port 8443 behind the front server". */
  where: string;
  /** The row's bars: the app check where it ran, else the worst of the countries. */
  bars: CheckMark[];
  app: Verdict | null;
  countries: Record<string, Verdict | null>;
}

type CheckedNode = Pick<NodeView, 'checks' | 'transports'>;

/** One row per transport the node serves, in the node's order. */
export function checkRows(node: CheckedNode, nameOf: (tag: string) => string): CheckRow[] {
  const byTag = new Map((node.checks?.transports ?? []).map((t) => [t.tag, t]));
  return node.transports.map((t) => {
    const c = byTag.get(t.tag);
    const countryBars = (c?.countries ?? []).map((x) => x.bars);
    const appRan = !!c?.app && c.app.some((m) => m !== 'none');
    const loopback = t.port !== null && !!t.listen && /^(127\.|::1|localhost)/.test(t.listen);
    return {
      tag: t.tag,
      name: nameOf(t.tag),
      where:
        t.port === null
          ? 'several ports'
          : loopback
            ? `port ${t.port} behind the front server`
            : `${t.network === 'hysteria' ? 'udp' : 'tcp'}/${t.port}`,
      bars: appRan ? [...c!.app!] : worstBars(countryBars),
      app: lastVerdict(c?.app),
      countries: Object.fromEntries(
        (c?.countries ?? []).map((x) => [x.country, lastVerdict(x.bars)]),
      ),
    };
  });
}

/** The country columns: every country any row was checked from, first seen first. */
export function checkCountries(rows: readonly CheckRow[], max = Infinity): string[] {
  const seen: string[] = [];
  for (const r of rows)
    for (const cc of Object.keys(r.countries)) if (!seen.includes(cc)) seen.push(cc);
  return seen.slice(0, max);
}

// --- People and traffic -----------------------------------------------------

export interface StatModel {
  label: string;
  value: string;
  unit?: string;
  sub?: string;
}

/** "412" + "GB", "8.4" + "GB", "640" + "MB". */
export function bytesParts(bytes: number): { value: string; unit: string } {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = bytes;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return { value: v >= 10 || i === 0 ? n(Math.round(v)) : v.toFixed(1), unit: units[i]! };
}

const clock = (iso: string) => {
  const d = new Date(iso);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
};

/** The three numbers of People and traffic; one the server did not send is left out. */
export function peopleStats(numbers: NodeNumbers): StatModel[] {
  const out: StatModel[] = [];
  if (numbers.online) {
    const o = numbers.online;
    out.push({
      label: 'Online now',
      value: n(o.now),
      ...(o.peak24h !== null
        ? { sub: `peak ${n(o.peak24h)}${o.peakAt ? ` at ${clock(o.peakAt)}` : ''}` }
        : {}),
    });
  }
  if (numbers.trafficToday) {
    const b = bytesParts(numbers.trafficToday.bytes);
    out.push({ label: 'Traffic today', value: b.value, unit: b.unit, sub: 'up and down together' });
  }
  if (numbers.keys)
    out.push({
      label: 'Keys on this node',
      value: n(numbers.keys.total),
      sub: 'apps that fetched',
    });
  return out;
}

/** The 24 h line as SVG path data: `line` (stroke) and `area` (fill to the bottom). */
export function sparkPath(
  values: readonly number[],
  width = 600,
  height = 46,
): { line: string; area: string } | null {
  if (values.length < 2) return null;
  const max = Math.max(...values, 1);
  const pad = 3;
  const pts = values.map((v, i) => {
    const x = (i / (values.length - 1)) * width;
    const y = height - pad - (v / max) * (height - pad * 2);
    return `${x.toFixed(1)} ${y.toFixed(1)}`;
  });
  const line = `M${pts.join(' L')}`;
  return { line, area: `${line} L${width} ${height} L0 ${height}Z` };
}

// --- Modes it serves --------------------------------------------------------

export interface ModeServed {
  name: string;
  /** How it is served here ("REALITY, direct"). */
  hint: string;
  /** Keys whose app is on this node; null when not counted yet. */
  keys: number | null;
}

const TRANSPORT_WORD = (
  t: Pick<NodeView['transports'][number], 'security' | 'network' | 'protocol'>,
) =>
  t.protocol === 'hysteria'
    ? 'Hysteria 2'
    : t.security === 'reality'
      ? t.network === 'xhttp'
        ? 'XHTTP with REALITY'
        : 'REALITY'
      : t.network === 'ws'
        ? 'WebSocket'
        : t.network === 'xhttp'
          ? 'XHTTP'
          : t.network.toUpperCase();

/**
 * The mode groups this node serves, the most keys first: each with how it is
 * served and how many keys' apps are on this node (from `numbers.keys`).
 */
export function modesServed(
  node: Pick<NodeView, 'transports' | 'numbers'>,
  reachOf: (transportUuid: string) => string,
): ModeServed[] {
  const groups = new Map<string, ModeServed>();
  for (const t of node.transports)
    for (const g of t.modeGroups) {
      const hint = `${TRANSPORT_WORD(t)}, ${reachOf(t.transportUuid)}`;
      const had = groups.get(g.groupUuid);
      if (had) {
        if (!had.hint.split(' · ').includes(hint)) had.hint = `${had.hint} · ${hint}`;
      } else groups.set(g.groupUuid, { name: g.name, hint, keys: null });
    }
  const counted = node.numbers.keys;
  if (counted)
    for (const b of counted.byGroup) {
      const g = groups.get(b.groupUuid);
      if (g) g.keys = b.keys;
    }
  return [...groups.values()].sort((a, b) => (b.keys ?? -1) - (a.keys ?? -1));
}

// --- The machine ------------------------------------------------------------

export interface MachineRow {
  key: 'cpu' | 'xray' | 'setup' | 'machine';
  label: string;
  value: string;
  /** A share from 0 to 1 for a bar (CPU). */
  fraction?: number;
}

export interface MachineInput {
  numbers: NodeNumbers;
  xrayVersion: string | null;
  /** The node role's view of it, when it is enrolled. */
  intent: { adopted: boolean; roleSeenAt: string | null; machineName: string | null } | null;
  machineName: string | null;
  now: number;
}

/** "just now", "12 min ago", "3 h ago", "3 days ago". */
export function agoWords(iso: string, now: number): string {
  const ms = Math.max(0, now - Date.parse(iso));
  const min = Math.round(ms / 60_000);
  if (min < 1) return 'just now';
  if (min < 60) return `${min} min ago`;
  const h = Math.round(min / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}

export function machineRows(m: MachineInput): MachineRow[] {
  const out: MachineRow[] = [];
  const cpu = m.numbers.cpu;
  if (cpu)
    out.push({
      key: 'cpu',
      label: 'CPU',
      value: `${Math.round(cpu.percent)}% · load ${cpu.load5.toFixed(2)} on ${plural(cpu.cores, 'core')}`,
      fraction: Math.min(1, Math.max(0, cpu.percent / 100)),
    });
  if (m.xrayVersion) out.push({ key: 'xray', label: 'Xray', value: m.xrayVersion });
  if (m.machineName) out.push({ key: 'machine', label: 'Machine', value: m.machineName });
  out.push({
    key: 'setup',
    label: 'Set up by',
    value: !m.intent
      ? 'By hand'
      : m.intent.adopted
        ? 'Adopted, by hand'
        : m.intent.roleSeenAt
          ? `Node role, ${agoWords(m.intent.roleSeenAt, m.now)}`
          : 'Node role',
  });
  return out;
}

/** The header's load word ("Load low"), or null with no reading. */
export function loadWords(numbers: NodeNumbers): string | null {
  if (!numbers.cpu) return null;
  return LOAD_WORDS[loadLevel(numbers.cpu.percent / 100)];
}

// --- Activity ---------------------------------------------------------------

export const ACTIVITY_FILTERS = ['all', 'problems', 'addresses', 'people', 'role'] as const;
export type ActivityFilter = (typeof ACTIVITY_FILTERS)[number];
export const ACTIVITY_FILTER_LABELS: Record<ActivityFilter, string> = {
  all: 'All',
  problems: 'Problems',
  addresses: 'Addresses',
  people: 'Changes by people',
  role: 'Node role',
};

export interface ActivityLike {
  action: string;
  actorType: string;
  createdAt: string;
}

const PROBLEM = /(block|burn|quarantin|fail|unreach|offline|suspect|held|refus|down)/;

/** Every filter an event matches (besides All). */
export function activityKinds(e: ActivityLike): ActivityFilter[] {
  const out: ActivityFilter[] = [];
  if (PROBLEM.test(e.action)) out.push('problems');
  if (/^(admin\.)?edge\./.test(e.action) || e.action.startsWith('relay.edge'))
    out.push('addresses');
  if (e.actorType === 'admin') out.push('people');
  if (e.action === 'relay.registered' || e.action === 'relay.upsert' || e.actorType === 'webhook')
    out.push('role');
  return out;
}

export const matchesFilter = (e: ActivityLike, f: ActivityFilter): boolean =>
  f === 'all' || activityKinds(e).includes(f);

/** The tone of an event's dot: a problem amber or red, an admin's change blue, else green. */
export function activityTone(e: ActivityLike): UiTone {
  if (/(fail|burn|quarantin|offline)/.test(e.action)) return 'bad';
  if (PROBLEM.test(e.action)) return 'warn';
  if (e.actorType === 'admin') return 'info';
  return 'ok';
}

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const MONTHS = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

const dayStart = (t: number) => {
  const d = new Date(t);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
};

/** "Today", "Yesterday", a weekday within the week, else "3 December". */
export function dayLabel(iso: string, now: number): string {
  const t = Date.parse(iso);
  const days = Math.round((dayStart(now) - dayStart(t)) / 86_400_000);
  if (days <= 0) return 'Today';
  if (days === 1) return 'Yesterday';
  const d = new Date(t);
  if (days < 7) return WEEKDAYS[d.getDay()]!;
  return `${d.getDate()} ${MONTHS[d.getMonth()]}`;
}

/** "09:40". */
export const timeLabel = (iso: string): string => clock(iso);

/**
 * The time column of a short list (the Overview's Recently card): "09:40"
 * today, a weekday's first three letters within the week ("Tue", yesterday
 * included), else "3 Dec". At most six characters, so the 44px column
 * never cuts a word ("Yesterday" read "Yes"); `whenLabel` says it in full.
 */
export function shortWhen(iso: string, now: number): string {
  const t = Date.parse(iso);
  const days = Math.round((dayStart(now) - dayStart(t)) / 86_400_000);
  if (days <= 0) return clock(iso);
  const d = new Date(t);
  if (days < 7) return WEEKDAYS[d.getDay()]!.slice(0, 3);
  return `${d.getDate()} ${MONTHS[d.getMonth()]!.slice(0, 3)}`;
}

/** "Yesterday, 09:40", "Today, 09:40", "3 December, 09:40": the short label in full. */
export const whenLabel = (iso: string, now: number): string =>
  `${dayLabel(iso, now)}, ${clock(iso)}`;

/** Events (newest first) under their day, in order. */
export function dayGroups<E extends ActivityLike>(
  entries: readonly E[],
  now: number,
): { label: string; entries: E[] }[] {
  const out: { label: string; entries: E[] }[] = [];
  for (const e of entries) {
    const label = dayLabel(e.createdAt, now);
    const last = out[out.length - 1];
    if (last && last.label === label) last.entries.push(e);
    else out.push({ label, entries: [e] });
  }
  return out;
}

// --- Action needed (the node's own rows; edge attention items are drawn by AttentionList) ---

export interface NodeProblem {
  key: string;
  condition?: unknown;
  severity: 'critical' | 'warning' | 'info';
  title: string;
  fact: string;
  /** The node tab where it is fixed: its machine (address, port) or its transports. */
  tab: 'advanced' | 'transports';
}

export interface ProblemsInput {
  /** `nodeWords(node)`: the node's own state. */
  status?: { dot: 'green' | 'amber' | 'red' | 'blue' | 'grey'; sentence: string };
  /** `needsYou(tree)` rows about this node. */
  needs: readonly { key: string; text: string; condition?: unknown }[];
  /** `nodeNotes(node)`. */
  notes: readonly string[];
}

const SEVERITY_RANK = { critical: 0, warning: 1, info: 2 } as const;

/** The node's own problems, the worst first. A turned-off node is no problem: it was turned off. */
export function nodeProblems(input: ProblemsInput): NodeProblem[] {
  const out: NodeProblem[] = [];
  if (input.status?.dot === 'red')
    out.push({
      key: 'status',
      severity: 'critical',
      title: 'Node is down',
      fact: input.status.sentence,
      tab: 'advanced',
    });
  else if (input.status?.dot === 'amber')
    out.push({
      key: 'status',
      severity: 'warning',
      title: 'Node needs a look',
      fact: input.status.sentence,
      tab: 'advanced',
    });
  for (const n of input.needs)
    out.push({
      key: n.key,
      condition: n.condition,
      severity: n.key.startsWith('key:') ? 'critical' : 'warning',
      title: n.key.startsWith('key:') ? 'Key does not match' : 'Address with no node',
      fact: n.text,
      tab: 'transports',
    });
  input.notes.forEach((text, i) =>
    out.push({
      key: `note:${i}`,
      severity: 'info',
      title: 'Transport setup incomplete',
      fact: text,
      tab: 'transports',
    }),
  );
  return out
    .map((p, i) => ({ p, i }))
    .sort((a, b) => SEVERITY_RANK[a.p.severity] - SEVERITY_RANK[b.p.severity] || a.i - b.i)
    .map(({ p }) => p);
}

/** How many rows count as warnings in the header pill (notes do not). */
export const warningCount = (severities: readonly string[]): number =>
  severities.filter((s) => s === 'critical' || s === 'warning').length;

/** The projection gives half-hour buckets, never an exact probe time. */
export function checkAge(
  from: string | undefined,
  bars: readonly CheckMark[],
  now: number,
): string | null {
  const i = bars.findLastIndex((mark) => mark !== 'none');
  if (!from || i < 0) return null;
  const minutes = Math.ceil((now - Date.parse(from)) / 60000) - i * 30;
  if (!Number.isFinite(minutes) || minutes < 0) return null;
  if (minutes <= 30) return 'Within 30 min';
  return minutes < 120
    ? `${minutes - 30}–${minutes} min ago`
    : `About ${Math.round((minutes - 15) / 60)} h ago`;
}
