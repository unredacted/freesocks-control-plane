/**
 * The SNIs tab as the Servers rehaul draws it (pure, unit-tested in
 * snisModel.test.ts): every SNI in one of four groups, each row with ONE
 * state pill and a cell per censored country (works, blocked, may work, may
 * be blocked, reported, or its place in that country's order); the problems worth an operator's time;
 * and each SNI list as a card.
 *
 *   Preferred   the picked country's order (sni/preferences)
 *   Usable      a transport can hand it to a member there
 *   Blocked     it will not work: marked blocked, blocked there, refused by
 *               its cover site, or outside its list's network
 *   Not in use  the rest, for now: being checked, list off, no transport, retired
 *
 * The same counts feed the group chips and tables.
 */
import { countryName } from '@client/lib/countries';
import type {
  SniFamilyDetail,
  SniNameRow,
  SniTransport,
} from '../../../../../../shared/contracts/sni';
import {
  SNI_PREFERENCE_EVERYWHERE as EVERYWHERE,
  type SniPreferenceState,
  type SniPreferenceView,
} from '../../../../../../shared/contracts/sniPreferences';
import type { NodeChecks } from '../../../../../../shared/contracts/servers';
import type { CheckState, PillKind, ProblemSeverity } from '../../../servers/ui/parts';
import { strandedWords } from './listWords';
import type { NamesStep } from './transportWords';
import {
  NOT_USABLE_WORD,
  groupNames,
  notUsableReason,
  pageNames,
  type NotUsable,
  type PageName,
} from './sniPageWords';
import { CHECK_WORDS } from './words';
import {
  SNI_STATUS_WORDS,
  factsOfNameRow,
  sniStatus,
  type SniStatusTone,
} from '../../lib/sniStatus';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** A country's name ("Iran"), or "everywhere" for the fill-in order. */
export const placeName = (cc: string) => (cc === EVERYWHERE ? 'everywhere' : countryName(cc, 'en'));
/** "in Iran", or "everywhere". */
export const inPlace = (cc: string) => (cc === EVERYWHERE ? 'everywhere' : `in ${placeName(cc)}`);

// --- pills ------------------------------------------------------------------------------------

export interface Pill {
  kind: PillKind;
  label: string;
}

/**
 * A name's transports, counted: where members get it, and where the step still
 * missing is a router (a send there is refused until that transport's router is on).
 */
export function portTally(d: SniNameRow['delivery']) {
  const ports = d.ports ?? [];
  const toSend = ports.filter((p) => p.state === 'to_send');
  return {
    ports: ports.length,
    inUse: ports.filter((p) => p.state === 'in_use').length,
    /** Every transport still to send to waits for its router. */
    routerOnly: toSend.length > 0 && toSend.every((p) => p.needsRouter),
  };
}

/** A usable SNI: where it stands on its way to members. */
export function usablePill(r: SniNameRow): Pill {
  const d = r.delivery;
  const t = portTally(d);
  // Members get it on some transports while another still lacks it: say so,
  // never only the missing step.
  const partly: Pill | null =
    t.inUse > 0 && t.inUse < t.ports
      ? { kind: 'ok', label: `In use on ${t.inUse} of ${t.ports} transports` }
      : null;
  switch (d.state) {
    case 'in_use':
      return { kind: 'ok', label: 'In use' };
    case 'waiting_test':
      return partly ?? { kind: 'info', label: 'Testing' };
    case 'to_send':
      return (
        partly ??
        (t.routerOnly
          ? { kind: 'warn', label: 'Needs a router' }
          : { kind: 'info', label: 'Not sent to nodes yet' })
      );
    case 'idle':
      return { kind: 'muted', label: d.onNode ? 'On node' : 'Ready' };
    case 'checking':
      return { kind: 'busy', label: 'Checking' };
    case 'failing':
      return { kind: 'bad', label: 'Failing' };
    case 'off':
      return { kind: 'muted', label: 'Off' };
  }
}

export interface PortLine {
  key: string;
  /** The transport's tag and its backend. */
  tag: string;
  backendSlug: string;
  text: string;
  tone: 'ok' | 'wait' | 'muted';
}

/** One line per transport of the SNI's list: what that transport does with it. */
export function portLines(r: SniNameRow): PortLine[] {
  return (r.delivery.ports ?? []).map((p) => {
    const on = `${p.inUseOn} of ${plural(p.nodes, 'node')}`;
    const say = (tone: PortLine['tone'], text: string): PortLine => ({
      key: p.bindingId,
      tag: p.tag,
      backendSlug: p.backendSlug,
      text,
      tone,
    });
    switch (p.state) {
      case 'in_use':
        return say('ok', `Members get it here (${on}).`);
      case 'waiting_test':
        return say(
          'wait',
          p.inUseOn > 0
            ? `Members get it on ${on}. The rest wait for a test.`
            : 'On the node. Members get it after a test passes.',
        );
      case 'to_send':
        return say(
          'wait',
          p.needsRouter
            ? 'Not on the node. Turn this transport’s router on first.'
            : 'Not on the node yet. The next send adds it.',
        );
      case 'idle':
        return say(
          'muted',
          p.nodes === 0
            ? 'No node here is fronted, so no member gets it.'
            : 'Not handed out here yet. The next send covers it.',
        );
      case 'checking':
        return say('wait', 'Being checked.');
      case 'failing':
        return say(
          'muted',
          p.inUseOn > 0 ? `Failing its check. Still on ${on}.` : 'Failing its check.',
        );
      case 'off':
        return say('muted', 'Off.');
    }
  });
}

/** A preferred SNI: the order's own state first, then the way to members. */
export function preferredPill(state: SniPreferenceState, page: PageName | null): Pill {
  switch (state) {
    case 'waiting_room':
      return { kind: 'warn', label: 'No room' };
    case 'blocked_there':
      return { kind: 'bad', label: 'Blocked here' };
    case 'waiting_test':
      return { kind: 'info', label: 'Testing' };
    case 'to_send':
      return { kind: 'info', label: 'Not sent to nodes yet' };
    case 'no_fronted_node':
      return { kind: 'muted', label: 'Not fronted' };
    case 'unusable':
      return { kind: 'bad', label: 'Unusable' };
    case 'active':
      return page ? usablePill(page.row) : { kind: 'bad', label: 'Unusable' };
  }
}

/** Why it is not handed out, as its one pill. */
export function notUsablePill(reason: NotUsable, cc: string): Pill {
  switch (reason) {
    case 'burned':
      return { kind: 'bad', label: 'Marked blocked' };
    case 'blocked':
      return { kind: 'bad', label: cc === EVERYWHERE ? 'Blocked' : `Blocked in ${cc}` };
    case 'refused':
      return { kind: 'warn', label: 'Refused' };
    case 'off_network':
      return { kind: 'warn', label: 'Off-network' };
    case 'checking':
      return { kind: 'busy', label: 'Checking' };
    case 'retired':
    case 'list_off':
    case 'no_port':
      return { kind: 'muted', label: NOT_USABLE_WORD[reason] };
  }
}

// --- the groups -------------------------------------------------------------------------------

export type SniGroup = 'preferred' | 'usable' | 'blocked' | 'idle';
export const SNI_GROUPS: readonly SniGroup[] = ['preferred', 'usable', 'blocked', 'idle'];
export const GROUP_LABEL: Record<SniGroup, string> = {
  preferred: 'Preferred',
  usable: 'Usable',
  blocked: 'Unavailable',
  idle: 'Not in use',
};

/** Reasons that mean "it will not work", as against "not yet" or "not now". */
const BLOCKED: ReadonlySet<NotUsable> = new Set(['burned', 'blocked', 'refused', 'off_network']);
export const groupOfReason = (r: NotUsable): SniGroup => (BLOCKED.has(r) ? 'blocked' : 'idle');

/** Every country's order: country -> SNI -> its place (1 is first). */
export type Ranks = ReadonlyMap<string, ReadonlyMap<string, number>>;
export function ranksOf(views: readonly (SniPreferenceView | null | undefined)[]): Ranks {
  const out = new Map<string, Map<string, number>>();
  for (const v of views) {
    if (!v) continue;
    out.set(v.country, new Map(v.names.map((n) => [n.name, n.rank])));
  }
  return out;
}

export type CellTone = SniStatusTone;
export interface CountryCell {
  cc: string;
  tone: CellTone;
  /** Its place in that country's order, when preferred there. */
  rank: number | null;
  /** For a screen reader and the tooltip: "Iran: preferred 2nd, works". */
  label: string;
}

/** 1st, 2nd, 3rd, 4th, 11th, 21st. */
export function ordinal(n: number): string {
  const teen = n % 100 >= 11 && n % 100 <= 13;
  return `${n}${teen ? 'th' : (['th', 'st', 'nd', 'rd'][n % 10] ?? 'th')}`;
}

/**
 * One cell per censored country: what is known there (the one rule,
 * ../../lib/sniStatus.ts, the same word a country's SNIs tab shows), and its
 * place in that country's order.
 */
export function countryCells(
  r: SniNameRow,
  curated: readonly string[],
  ranks: Ranks,
): CountryCell[] {
  return curated.map((cc) => {
    const { label: word, tone } = SNI_STATUS_WORDS[sniStatus(factsOfNameRow(r, cc))];
    const rank = ranks.get(cc)?.get(r.name) ?? null;
    return {
      cc,
      tone,
      rank,
      label: `${placeName(cc)}: ${rank ? `preferred ${ordinal(rank)}, ` : ''}${word.toLowerCase()}`,
    };
  });
}

export interface SniRow {
  name: string;
  /** Null: a preferred name no list holds now. */
  page: PageName | null;
  group: SniGroup;
  pill: Pill;
  /** Its place in the picked country's order (Preferred only). */
  rank: number | null;
  cells: CountryCell[];
}

export interface SnisView {
  rows: Record<SniGroup, SniRow[]>;
  counts: Record<SniGroup, number>;
  /** Every SNI the lists hold (preferred names no list holds are not counted). */
  total: number;
}

/**
 * Every SNI seen from one country: the country's order first, then what a
 * transport can hand out there, then what will not work, then the rest.
 */
export function snisView(
  names: readonly PageName[],
  prefs: SniPreferenceView | null | undefined,
  cc: string,
  curated: readonly string[],
  ranks: Ranks,
): SnisView {
  const g = groupNames(names, prefs, cc);
  const empty = (): SniRow => ({
    name: '',
    page: null,
    group: 'usable',
    pill: { kind: 'muted', label: '' },
    rank: null,
    cells: [],
  });
  const cells = (p: PageName | null) => (p ? countryCells(p.row, curated, ranks) : []);
  const rows: Record<SniGroup, SniRow[]> = { preferred: [], usable: [], blocked: [], idle: [] };
  for (const p of g.preferred) {
    const reason = p.page && notUsableReason(p.page, cc);
    rows.preferred.push({
      ...empty(),
      name: p.name,
      page: p.page,
      group: 'preferred',
      pill:
        p.state === 'unusable' && reason
          ? notUsablePill(reason, cc)
          : preferredPill(p.state, p.page),
      rank: p.rank,
      cells: cells(p.page),
    });
  }
  for (const u of g.usable)
    rows.usable.push({
      ...empty(),
      name: u.name,
      page: u.page,
      pill: usablePill(u.page.row),
      cells: cells(u.page),
    });
  for (const n of g.notUsable) {
    const group = groupOfReason(n.reason);
    rows[group].push({
      ...empty(),
      name: n.name,
      page: n.page,
      group,
      pill: notUsablePill(n.reason, cc),
      cells: cells(n.page),
    });
  }
  const counts = {
    preferred: rows.preferred.length,
    usable: rows.usable.length,
    blocked: rows.blocked.length,
    idle: rows.idle.length,
  };
  return { rows, counts, total: names.length };
}

// --- problems ---------------------------------------------------------------------------------

/** What a problem row offers, in its order. */
export type SniFix =
  | 'unprefer'
  | 'recheck'
  | 'retire'
  | 'move'
  | 'apply_checks'
  | 'add_suggestions'
  | 'turn_on'
  | 'details';

export interface SniProblem {
  id: string;
  severity: ProblemSeverity;
  title: string;
  /** The SNI it is about (null: the list itself). */
  subject: string | null;
  fact: string | null;
  /** Why it matters, then what the buttons do: the row's open body. */
  why: string;
  fixes: SniFix[];
  /** The country it is about, when one. */
  country: string | null;
  /** The list holding the SNI. */
  listSlug: string | null;
  /** When it started, when known. */
  since: string | null;
}

const RANK: Record<ProblemSeverity, number> = { critical: 0, warning: 1, info: 2, ok: 3 };

/**
 * What needs an operator, across every country's order (so the list does not
 * change with the country picked): preferred names that cannot be handed out
 * where they are preferred, names their cover site stopped serving, names the
 * checks from inside a country call blocked, and names members report.
 * One row per SNI and reason, worst first.
 */
export function sniProblems(
  names: readonly PageName[],
  orders: readonly (SniPreferenceView | null | undefined)[],
): SniProblem[] {
  const out: SniProblem[] = [];
  const byName = new Map(names.map((n) => [n.row.name, n]));

  for (const v of orders) {
    if (!v) continue;
    for (const p of v.names) {
      const page = byName.get(p.name) ?? null;
      const where = inPlace(v.country);
      if (p.state === 'blocked_there')
        out.push({
          id: `blocked-there:${v.country}:${p.name}`,
          severity: 'warning',
          title: `Preferred ${where}, but blocked there`,
          subject: p.name,
          fact: `Members ${where} never get it.`,
          why: `It is first in line ${where}, yet marked blocked there, so it only takes a place another SNI could use. Take it out of the order ${where}.`,
          fixes: ['unprefer', 'details'],
          country: v.country,
          listSlug: page?.list.slug ?? null,
          since: null,
        });
      else if (p.state === 'unusable')
        out.push({
          id: `unusable:${v.country}:${p.name}`,
          severity: 'warning',
          title: `Preferred ${where}, but no transport can hand it out`,
          subject: p.name,
          fact: page ? `On ${page.list.label}.` : 'No SNI list holds it now.',
          why: `Members ${where} skip it and get the next SNI in the order. Take it out of the order, or open it to see why no transport can use it.`,
          fixes: ['unprefer', 'details'],
          country: v.country,
          listSlug: page?.list.slug ?? null,
          since: null,
        });
    }
  }

  for (const n of names) {
    const r = n.row;
    if (r.status === 'retired' || r.status === 'burned') continue;
    const stranded = strandedWords(r);
    if (stranded)
      out.push({
        id: `stranded:${r.name}`,
        severity: 'warning',
        title: `Marked works in ${r.operatorProvenIn.map(placeName).join(', ')}, but no member gets it`,
        subject: r.name,
        fact: 'Its list’s cover site refuses it.',
        why: stranded,
        fixes: ['move', 'details'],
        country: null,
        listSlug: n.list.slug,
        since: r.checkedAt,
      });
    else if (r.delivery.state === 'failing')
      out.push({
        id: `failing:${r.name}`,
        severity: r.delivery.inUseOn > 0 ? 'critical' : 'warning',
        title: 'Its cover site stopped serving it',
        subject: r.name,
        fact: (r.code && CHECK_WORDS[r.code]) || 'Its last check failed.',
        why: 'It is not given to new members until a check passes again. Check it again now, or retire it so the transport stops listing it.',
        fixes: ['recheck', 'retire', 'details'],
        country: null,
        listSlug: n.list.slug,
        since: r.checkedAt,
      });

    for (const v of r.vantage) {
      if (v.decision === 'suggest' && v.suggestion === 'blocked')
        out.push({
          id: `checks:${v.country}:${r.name}`,
          severity: 'warning',
          title: `Checks from inside ${placeName(v.country)} say it is blocked there`,
          subject: r.name,
          fact: `${plural(v.failVantages, 'check')} from ${plural(v.failNetworks, 'network')} failed.`,
          why: `Members ${inPlace(v.country)} still get it until it is marked blocked there. Mark it blocked to stop handing it out there; it keeps working everywhere else.`,
          fixes: ['apply_checks', 'details'],
          country: v.country,
          listSlug: n.list.slug,
          since: v.lastAt,
        });
      else if (v.decision === 'conflict')
        out.push({
          id: `conflict:${v.country}:${r.name}`,
          severity: 'info',
          title: `Checks from inside ${placeName(v.country)} disagree with your mark`,
          subject: r.name,
          fact: null,
          why: 'Your mark stands until you change it. Open the SNI to compare what the checks found.',
          fixes: ['details'],
          country: v.country,
          listSlug: n.list.slug,
          since: v.lastAt,
        });
    }
    for (const cc of r.suspectIn)
      if (!r.blockedIn.includes(cc))
        out.push({
          id: `reported:${cc}:${r.name}`,
          severity: 'info',
          title: `Members ${inPlace(cc)} report trouble with it`,
          subject: r.name,
          fact: 'Reports are a hint, never a verdict.',
          why: `Open it to check from inside ${placeName(cc)} or to mark it there.`,
          fixes: ['details'],
          country: cc,
          listSlug: n.list.slug,
          since: null,
        });
  }
  return out.sort(
    (a, b) =>
      RANK[a.severity] - RANK[b.severity] ||
      (a.subject ?? '').localeCompare(b.subject ?? '') ||
      a.id.localeCompare(b.id),
  );
}

/** "3 to look at, 1 critical" for a card's right slot; '' when none. */
export function problemsWords(problems: readonly SniProblem[]): string {
  if (problems.length === 0) return '';
  const critical = problems.filter((p) => p.severity === 'critical').length;
  return `${problems.length} to look at${critical ? `, ${critical} critical` : ''}`;
}

// --- one SNI list -----------------------------------------------------------------------------

/**
 * A list's own SNIs in the same groups, judged for the list itself: Preferred
 * means preferred in any country (the cells say where); whether the list is
 * on or used by a transport is the list's own pill, not each SNI's.
 */
export function listView(
  detail: SniFamilyDetail,
  curated: readonly string[],
  ranks: Ranks,
): SnisView {
  const names = pageNames([detail]).map((p) => ({
    ...p,
    list: { ...p.list, enabled: true, ports: Math.max(1, p.list.ports) },
  }));
  const rows: Record<SniGroup, SniRow[]> = { preferred: [], usable: [], blocked: [], idle: [] };
  for (const p of names) {
    const reason = notUsableReason(p, EVERYWHERE);
    const cells = countryCells(p.row, curated, ranks);
    const preferredIn = [...ranks.values()].some((m) => m.has(p.row.name));
    if (reason) {
      const group = groupOfReason(reason);
      rows[group].push({
        name: p.row.name,
        page: p,
        group,
        pill: notUsablePill(reason, EVERYWHERE),
        rank: null,
        cells,
      });
    } else if (preferredIn)
      rows.preferred.push({
        name: p.row.name,
        page: p,
        group: 'preferred',
        pill: usablePill(p.row),
        rank: null,
        cells,
      });
    else
      rows.usable.push({
        name: p.row.name,
        page: p,
        group: 'usable',
        pill: usablePill(p.row),
        rank: null,
        cells,
      });
  }
  return {
    rows,
    counts: {
      preferred: rows.preferred.length,
      usable: rows.usable.length,
      blocked: rows.blocked.length,
      idle: rows.idle.length,
    },
    total: names.length,
  };
}

export interface ListCountry {
  cc: string;
  /** Its SNIs that work there (not blocked there, nor anywhere). */
  works: number;
  /** Its SNIs marked blocked there. */
  blocked: number;
  label: string;
}

export interface ListCard {
  slug: string;
  label: string;
  cover: string;
  pill: Pill;
  /** "Used by 3 transports on 2 nodes". */
  usedBy: string;
  countries: ListCountry[];
  view: SnisView;
}

/** The transports (of every backend read so far) that use a list, and the nodes behind them. */
export function listTransports(slug: string, transports: readonly SniTransport[]) {
  const mine = transports.filter((t) => t.list?.slug === slug);
  const nodes = new Set(mine.flatMap((t) => t.profileNodes.map((n) => n.nodeUuid)));
  return { transports: mine, nodes: nodes.size };
}

/** How many transports use a list, and on how many nodes. */
export function usedCounts(slug: string, transports: readonly SniTransport[]) {
  const t = listTransports(slug, transports);
  return { transports: t.transports.length, nodes: t.nodes };
}

/** "Used by 3 transports on 2 nodes"; the binding count alone until the transports are read. */
export function usedByWords(bindings: number, read: { transports: number; nodes: number } | null) {
  const n = read?.transports ?? bindings;
  if (n === 0) return 'No transport uses it yet';
  const head = `Used by ${plural(n, 'transport')}`;
  return read && read.nodes > 0 ? `${head} on ${plural(read.nodes, 'node')}` : head;
}

/** The list's one pill: off, then blocked SNIs, then not used, else how many work. */
/**
 * A list's pill: off, then not used (no transport holds it, so what it holds
 * reaches no member, blocked SNIs included), then blocked, else how many work.
 */
export function listPill(enabled: boolean, bindings: number, view: SnisView): Pill {
  if (!enabled) return { kind: 'muted', label: 'Off' };
  if (bindings === 0) return { kind: 'muted', label: 'Not used' };
  if (view.counts.blocked > 0) return { kind: 'warn', label: `${view.counts.blocked} unavailable` };
  const works = view.counts.preferred + view.counts.usable;
  return { kind: works > 0 ? 'ok' : 'warn', label: `${works} eligible` };
}

export function listCard(
  detail: SniFamilyDetail,
  curated: readonly string[],
  ranks: Ranks,
  transports: readonly SniTransport[] | null,
): ListCard {
  const f = detail.family;
  const view = listView(detail, curated, ranks);
  const working = [...view.rows.preferred, ...view.rows.usable];
  return {
    slug: f.slug,
    label: f.label,
    cover: `${f.target.address}:${f.target.port}`,
    pill: listPill(f.enabled, detail.bindings.length, view),
    usedBy: usedByWords(detail.bindings.length, transports ? usedCounts(f.slug, transports) : null),
    countries: curated.map((cc) => {
      const works = working.filter((r) => !r.page!.row.blockedIn.includes(cc)).length;
      const blocked = detail.names.filter(
        (n) => n.blockedIn.includes(cc) && n.status !== 'burned' && n.status !== 'retired',
      ).length;
      return {
        cc,
        works,
        blocked,
        label: `${placeName(cc)}: ${works} work${blocked ? `, ${blocked} blocked there` : ''}`,
      };
    }),
    view,
  };
}

/** SNI lists in use first, then the ones no transport uses; each part keeps its order. */
export function usedFirst<T>(lists: readonly T[], bindings: (l: T) => number): T[] {
  return [...lists.filter((l) => bindings(l) > 0), ...lists.filter((l) => bindings(l) === 0)];
}

// --- 24 h bars --------------------------------------------------------------------------------

const WORST: Record<CheckState, number> = { bad: 3, warn: 2, ok: 1, none: 0 };

/** Several 24 h rows as one, worst per half hour, aligned at the newest end. Null: none. */
export function mergeWorst(rows: readonly (readonly CheckState[] | null | undefined)[]) {
  const have = rows.filter((r): r is readonly CheckState[] => !!r && r.length > 0);
  if (have.length === 0) return null;
  const len = Math.max(...have.map((r) => r.length));
  const out: CheckState[] = Array.from({ length: len }, () => 'none');
  for (const r of have)
    for (let i = 0; i < r.length; i++) {
      const at = len - r.length + i;
      if (WORST[r[i]!] > WORST[out[at]!]) out[at] = r[i]!;
    }
  return out.every((s) => s === 'none') ? null : out;
}

/** A fix's button, worded for its problem. The first one is the primary button. */
export function fixLabel(p: Pick<SniProblem, 'country'>, fix: SniFix): string {
  switch (fix) {
    case 'unprefer':
      return p.country && p.country !== EVERYWHERE
        ? `Stop preferring it in ${p.country}`
        : 'Stop preferring it';
    case 'recheck':
      return 'Check it again';
    case 'retire':
      return 'Retire it';
    case 'move':
      return 'Find a list for it';
    case 'apply_checks':
      return p.country ? `Mark it blocked in ${p.country}` : 'Do what the checks say';
    case 'add_suggestions':
      return 'Add suggestions';
    case 'turn_on':
      return 'Turn it on';
    case 'details':
      return 'Open it';
  }
}

// --- a transport using a list -----------------------------------------------------------------

/** A transport's one pill on a list card, from its next step (transportWords.ts namesStep). */
export function transportPill(step: NamesStep, t: SniTransport): Pill {
  switch (step.kind) {
    case 'names_off':
    case 'list_off':
      return { kind: 'muted', label: 'Off' };
    case 'manage':
      return { kind: 'muted', label: 'Set by hand' };
    case 'sending':
      return { kind: 'busy', label: 'Sending' };
    case 'send':
      return { kind: 'info', label: 'Not sent to nodes yet' };
    case 'needs_router':
      return (t.list?.counts.inUse ?? 0) > 0
        ? { kind: 'ok', label: 'In use' }
        : { kind: 'warn', label: 'Needs its router' };
    case 'send_again':
      return { kind: 'warn', label: 'Send failed' };
    case 'send_blocked':
      return { kind: 'warn', label: 'Cannot send' };
    case 'test':
    case 'test_needs_address':
    case 'test_nodes':
      return { kind: 'info', label: 'Testing' };
    case 'checking':
      return (t.list?.counts.inUse ?? 0) > 0
        ? { kind: 'ok', label: 'In use' }
        : { kind: 'busy', label: 'Checking' };
    case 'unprotected':
      return { kind: 'muted', label: 'On the node' };
    case 'add_suggestions':
    case 'done':
      return (t.list?.counts.inUse ?? 0) > 0
        ? { kind: 'ok', label: 'In use' }
        : { kind: 'muted', label: 'Ready' };
  }
}

/** "port 443 · 2 nodes" under a transport's name. */
export function transportFacts(t: SniTransport, backend: string): string {
  return [
    `on ${backend}`,
    t.port ? `port ${t.port}` : null,
    t.profileNodes.length ? plural(t.profileNodes.length, 'node') : null,
  ]
    .filter(Boolean)
    .join(' · ');
}

/**
 * A transport's last 24 hours across the nodes behind it: the app check and
 * every country's checks of that transport (PR 14's node checks), worst per
 * half hour. Null when no node has any.
 */
export function transportBars(
  nodes: readonly { nodeUuid: string; checks: NodeChecks | null }[],
  t: Pick<SniTransport, 'tag' | 'profileNodes'>,
): CheckState[] | null {
  const behind = new Set(t.profileNodes.map((n) => n.nodeUuid));
  const rows: (readonly CheckState[] | null)[] = [];
  for (const n of nodes) {
    if (!behind.has(n.nodeUuid) || !n.checks) continue;
    const x = n.checks.transports.find((c) => c.tag === t.tag);
    if (!x) continue;
    rows.push(x.app, ...x.countries.map((c) => c.bars));
  }
  return mergeWorst(rows);
}

/**
 * One list's Action needed: the list itself (off; SNIs found for it), then
 * the problems of its own SNIs, from the same list as the SNIs view.
 */
export function listProblems(detail: SniFamilyDetail, all: readonly SniProblem[]): SniProblem[] {
  const f = detail.family;
  const own: SniProblem[] = [];
  if (!f.enabled)
    own.push({
      id: `list-off:${f.slug}`,
      severity: 'warning',
      title: 'This list is off',
      subject: null,
      fact: 'No transport is sent its SNIs.',
      why: 'Its SNIs stay where they are, but nothing new reaches a transport while it is off.',
      fixes: ['turn_on'],
      country: null,
      listSlug: f.slug,
      since: null,
    });
  if (detail.suggestions > 0)
    own.push({
      id: `suggestions:${f.slug}`,
      severity: 'info',
      title: `${plural(detail.suggestions, 'SNI')} found for it`,
      subject: null,
      fact: 'Its cover site serves them.',
      why: 'Add the ones you want. Each is checked against the cover site, then goes to the node with the next send.',
      fixes: ['add_suggestions'],
      country: null,
      listSlug: f.slug,
      since: null,
    });
  return [...own, ...all.filter((p) => p.listSlug === f.slug)];
}
