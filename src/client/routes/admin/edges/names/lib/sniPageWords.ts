/**
 * The SNIs page (SnisPage.svelte; pure, unit-tested): every name of every SNI
 * list, seen from one country (or Everywhere), in three groups:
 *
 *   Preferred    the country's order (`sni/preferences`), numbered
 *   Usable       names a port can hand to a member there, not preferred
 *   Not usable   the rest, each with ONE short reason
 *
 * One line per name: the name, one status word, country chips. Everything
 * longer is in the name's sheet (NameSheet.svelte, `sheet*` below).
 */
import type {
  SniFamilyDetail,
  SniNameRow,
  SniVantageRow,
} from '../../../../../../shared/contracts/sni';
import {
  SNI_PREFERENCE_EVERYWHERE as EVERYWHERE,
  type SniPreferenceState as PreferenceState,
  type SniPreferenceView,
} from '../../../../../../shared/contracts/sniPreferences';
import { CHECK_WORDS, ago, vantageLine, type Dot } from './words';
import { SNI_STATUS_WORDS, factsOfNameRow, sniStatus, sniStatusBy } from '../../lib/sniStatus';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// --- the names -------------------------------------------------------------------------------

/** The list a name is on, as much of it as the page needs. */
export interface NameList {
  slug: string;
  label: string;
  enabled: boolean;
  /** How many ports use the list. */
  ports: number;
  /** The cover site, `host:port`. */
  cover: string;
  network: string | null;
  /**
   * A cover-site router list: each SNI is served by its own site, and `cover`
   * is the default site for SNIs off the list (docs/edges.md "A list with a
   * site per name").
   */
  router: boolean;
}

/** One name with its list. */
export interface PageName {
  row: SniNameRow;
  list: NameList;
}

/** Every name of every list (a name is on one list only). */
export function pageNames(details: readonly SniFamilyDetail[]): PageName[] {
  const out: PageName[] = [];
  for (const d of details) {
    const f = d.family;
    const list: NameList = {
      slug: f.slug,
      label: f.label,
      enabled: f.enabled,
      ports: d.bindings.length,
      cover: `${f.target.address}:${f.target.port}`,
      network: f.network?.label ?? null,
      router: f.target.kind === 'sni-router',
    };
    for (const row of d.names) out.push({ row, list });
  }
  return out.sort((a, b) => a.row.name.localeCompare(b.row.name));
}

// --- the country bar --------------------------------------------------------------------------

/** `*` is Everywhere: a member with no country, and the fill-in for a port with no preferred name. */
export const countryTab = (cc: string) => (cc === EVERYWHERE ? 'Everywhere' : cc);

/** The tabs: Everywhere first, then the censored countries in their list's order. */
export function countryTabs(curated: readonly string[]): string[] {
  return [EVERYWHERE, ...curated.filter((c) => /^[A-Z]{2}$/.test(c))];
}

/** "in IR", or "everywhere". */
export const whereWords = (cc: string) => (cc === EVERYWHERE ? 'everywhere' : `in ${cc}`);

// --- why a name is not usable -----------------------------------------------------------------

/** In the order the group's summary breaks ties: what can change first, gone for good last. */
export const NOT_USABLE = [
  'blocked',
  'refused',
  'off_network',
  'checking',
  'list_off',
  'no_port',
  'retired',
  'burned',
] as const;
export type NotUsable = (typeof NOT_USABLE)[number];

/** One short word per reason, for the row. The sheet says the rest. */
export const NOT_USABLE_WORD: Record<NotUsable, string> = {
  burned: 'Marked blocked',
  retired: 'Retired',
  refused: 'Refused',
  checking: 'Checking',
  blocked: 'Blocked',
  off_network: 'Off-network',
  list_off: 'List off',
  no_port: 'No transport',
};

/** The same reason in a sentence, for the sheet. */
export function notUsableSentence(reason: NotUsable, n: PageName, cc: string): string {
  switch (reason) {
    case 'burned':
      return 'Marked blocked. It is never used again, in any list.';
    case 'retired':
      return 'Retired. It is no longer given out.';
    case 'refused':
      if (n.list.router)
        return `Its own site does not serve it, so no transport can hand it out. ${checkWords(n.row)}`.trim();
      return `Its list's cover site does not serve it, so a transport with that cover site cannot hand it out. ${
        (n.row.code && CHECK_WORDS[n.row.code]) || ''
      }`.trim();
    case 'checking':
      return n.list.router
        ? 'Waiting for its first check against its own site.'
        : 'Waiting for its first check against the cover site.';
    case 'blocked':
      return `Blocked ${whereWords(cc)}. Members there never get it.`;
    case 'off_network':
      if (n.row.site)
        return 'Its own site is on another network than every front of its transport, so no front offers it. Allow it off-network to hand it out anyway.';
      return 'It resolves outside its list’s network. Allow it off-network to use it anyway.';
    case 'list_off':
      return `Its list, ${n.list.label}, is off.`;
    case 'no_port':
      return `No transport uses its list, ${n.list.label}, yet.`;
  }
}

/** Why a name can't be handed to a member in `cc`, or null when it can. */
export function notUsableReason(n: PageName, cc: string): NotUsable | null {
  const r = n.row;
  if (r.status === 'burned') return 'burned';
  if (r.status === 'retired') return 'retired';
  if (cc !== EVERYWHERE && r.blockedIn.includes(cc)) return 'blocked';
  if (!r.site && r.offNetwork && !r.useAnyway) return 'off_network';
  if (r.qualification === 'pending') return 'checking';
  if (r.status === 'suspended' || r.qualification === 'failed') return 'refused';
  // A router list's SNI: off-network only once no front of its port offers it,
  // and only after its own site's checks (a real failure is said first).
  if (r.site && !r.useAnyway && r.site.fronts > 0 && r.site.offNetwork === r.site.fronts)
    return 'off_network';
  if (!n.list.enabled) return 'list_off';
  if (n.list.ports === 0) return 'no_port';
  return null;
}

// --- one status word --------------------------------------------------------------------------

export interface Status {
  word: string;
  dot: Dot;
}

/** Where a usable name stands on its way to members, in one word or two. */
export function deliveryStatus(r: SniNameRow): Status {
  const d = r.delivery;
  switch (d.state) {
    case 'in_use':
      return { word: 'In use', dot: 'green' };
    case 'waiting_test':
      return { word: 'Testing', dot: 'amber' };
    case 'to_send':
      return { word: 'Not sent to nodes yet', dot: 'amber' };
    case 'idle':
      return { word: d.onNode ? 'On node' : 'Ready', dot: 'grey' };
    case 'checking':
      return { word: 'Checking', dot: 'grey' };
    case 'failing':
      return { word: 'Failing', dot: 'red' };
    case 'off':
      return { word: 'Off', dot: 'grey' };
  }
}

/** A preferred name's word: the order's own state first, then the way to members. */
export function preferredStatus(state: PreferenceState, n: PageName | null): Status {
  if (state === 'waiting_room') return { word: 'No room', dot: 'amber' };
  if (state === 'blocked_there') return { word: 'Blocked', dot: 'red' };
  // The step still missing, across every port of its list (the server's answer).
  if (state === 'waiting_test') return { word: 'Testing', dot: 'amber' };
  if (state === 'to_send') return { word: 'Not sent to nodes yet', dot: 'amber' };
  if (state === 'no_fronted_node') return { word: 'Not fronted', dot: 'grey' };
  if (state === 'unusable' || !n) return { word: 'Unusable', dot: 'red' };
  return deliveryStatus(n.row);
}

/** The sheet's sentence for a preferred name's state. */
export const PREFERENCE_STATE_WORDS: Record<PreferenceState, string> = {
  active: 'Preferred and offered.',
  waiting_test: 'Preferred and on the node. A test there hands it to members.',
  to_send: 'Preferred. It goes to the node with the next send.',
  no_fronted_node:
    'Preferred and on the node, but no node on its transport is fronted yet, so no member gets it.',
  waiting_room:
    'Preferred, waiting for room. Its transport’s list is full: it goes on once a retiring SNI frees a slot.',
  blocked_there: 'Preferred, but blocked here, so it is never offered here.',
  unusable: 'Preferred, but no transport can hand it out now.',
};

// --- country chips ----------------------------------------------------------------------------

export type ChipTone = 'works' | 'blocked' | 'suspect';
export interface Chip {
  cc: string;
  tone: ChipTone;
  /** For screen readers and the tooltip. */
  label: string;
}

/** ChipTone of a status tone (the sheet's colours); `none` stays none. */
const CHIP_TONE = { ok: 'works', bad: 'blocked', warn: 'suspect', none: null } as const;

/**
 * The countries with something to say about a name, in the country bar's
 * order: the same word as its country cells and a country's SNIs tab
 * (../../lib/sniStatus.ts).
 */
export function countryChips(r: SniNameRow, curated: readonly string[]): Chip[] {
  const out: Chip[] = [];
  for (const cc of curated) {
    const { label, tone } = SNI_STATUS_WORDS[sniStatus(factsOfNameRow(r, cc))];
    const chip = CHIP_TONE[tone];
    if (chip) out.push({ cc, tone: chip, label: `${label} in ${cc}` });
  }
  return out;
}

/**
 * The off-network chip: "Off-network" alone, or "on N fronts" when that count
 * is known. Null for a name on its list's network. Allowed or not, it stays in
 * sight.
 */
export function offNetworkChip(r: SniNameRow, fronts: number | null = null): string | null {
  // A router list's SNI: off-network per front, by its own site's network.
  if (r.site) {
    if (r.site.offNetwork === 0) return null;
    return `${r.useAnyway ? 'Allowed off-network' : 'Off-network'} on ${plural(r.site.offNetwork, 'front')}`;
  }
  if (!r.offNetwork && !r.useAnyway) return null;
  const head = r.useAnyway ? 'Allowed off-network' : 'Off-network';
  return fronts && fronts > 0 ? `${head} on ${plural(fronts, 'front')}` : head;
}

// --- the three groups -------------------------------------------------------------------------

export interface PreferredItem {
  name: string;
  rank: number;
  state: PreferenceState;
  /** Null: no list holds this name now. */
  page: PageName | null;
  status: Status;
}
export interface UsableItem {
  name: string;
  page: PageName;
  status: Status;
}
export interface NotUsableItem {
  name: string;
  page: PageName;
  reason: NotUsable;
}
export interface Groups {
  preferred: PreferredItem[];
  usable: UsableItem[];
  notUsable: NotUsableItem[];
}

/** Usable names: in use first, then those known to work there, then by name. */
function usableOrder(cc: string) {
  const weight = (u: UsableItem) =>
    (u.page.row.delivery.state === 'in_use' ? 0 : 2) +
    (cc !== EVERYWHERE && u.page.row.provenIn.includes(cc) ? 0 : 1);
  return (a: UsableItem, b: UsableItem) => weight(a) - weight(b) || a.name.localeCompare(b.name);
}

/**
 * Split every name for one country. A preferred name is in Preferred whatever
 * its state; the rest are Usable or Not usable (`notUsableReason`), the
 * latter by reason, burned last.
 */
export function groupNames(
  names: readonly PageName[],
  prefs: SniPreferenceView | null | undefined,
  cc: string,
): Groups {
  const byName = new Map(names.map((n) => [n.row.name, n]));
  const preferred: PreferredItem[] = (prefs?.names ?? [])
    .slice()
    .sort((a, b) => a.rank - b.rank)
    .map((p) => {
      const page = byName.get(p.name) ?? null;
      return {
        name: p.name,
        rank: p.rank,
        state: p.state,
        page,
        status: preferredStatus(p.state, page),
      };
    });
  const taken = new Set(preferred.map((p) => p.name));
  const usable: UsableItem[] = [];
  const notUsable: NotUsableItem[] = [];
  for (const n of names) {
    if (taken.has(n.row.name)) continue;
    const reason = notUsableReason(n, cc);
    if (reason) notUsable.push({ name: n.row.name, page: n, reason });
    else usable.push({ name: n.row.name, page: n, status: deliveryStatus(n.row) });
  }
  usable.sort(usableOrder(cc));
  // By reason (what can change first, burned last), then by name.
  const at = (r: NotUsable) => NOT_USABLE.indexOf(r);
  notUsable.sort((a, b) => at(a.reason) - at(b.reason) || a.name.localeCompare(b.name));
  return { preferred, usable, notUsable };
}

/** "Refused 3 · Blocked 1": the Not usable group's summary, most common first. */
export function notUsableSummary(items: readonly NotUsableItem[]): string {
  const counts = new Map<NotUsable, number>();
  for (const i of items) counts.set(i.reason, (counts.get(i.reason) ?? 0) + 1);
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || NOT_USABLE.indexOf(a[0]) - NOT_USABLE.indexOf(b[0]))
    .map(([r, c]) => `${NOT_USABLE_WORD[r]} ${c}`)
    .join(' · ');
}

// --- reordering -------------------------------------------------------------------------------

/** The order with the name at `from` put at `to` (a drop). Out of range: unchanged. */
export function movedTo<T>(list: readonly T[], from: number, to: number): T[] {
  if (from === to || from < 0 || to < 0 || from >= list.length || to >= list.length)
    return list.slice();
  const next = list.slice();
  const [item] = next.splice(from, 1);
  next.splice(to, 0, item!);
  return next;
}

/** The order with `name` added last (once). */
export const withPreferred = (order: readonly string[], name: string) =>
  order.includes(name) ? order.slice() : [...order, name];
/** The order without `name`. */
export const withoutPreferred = (order: readonly string[], name: string) =>
  order.filter((n) => n !== name);

/** What a save of the order did. */
export function preferenceSavedWords(
  cc: string,
  before: readonly string[],
  after: readonly string[],
): string {
  const where = cc === EVERYWHERE ? 'Everywhere' : cc;
  const added = after.filter((n) => !before.includes(n));
  const removed = before.filter((n) => !after.includes(n));
  if (added.length === 1 && removed.length === 0)
    return `Preferred ${whereWords(cc)}: ${added[0]}.`;
  if (removed.length === 1 && added.length === 0)
    return `No longer preferred ${whereWords(cc)}: ${removed[0]}.`;
  return `Order for ${where} saved.`;
}

/** The screen reader line after a move. */
export const movedWords = (name: string, rank: number, of: number) =>
  `${name} is now ${rank} of ${of}.`;

// --- the Ports tab ----------------------------------------------------------------------------

/**
 * What a list's ports show anyone without a member's key: one cover site for
 * every SNI, or each SNI's own site (a list whose target is a router).
 */
export const coverKindWords = (kind: string) =>
  kind === 'sni-router' ? 'Each SNI’s own site' : 'One cover site';

/**
 * Under an SNI: the list that holds it, marked as a list, and for a list whose
 * SNIs each go to their own site, that style in its own words. A list may be
 * named after its style ("Site per SNI"): the prefix keeps the name from
 * reading as a label of the SNI.
 */
export const listLine = (list: Pick<NameList, 'label' | 'router'>) =>
  `List: ${list.label}${list.router ? ' · each SNI’s own site' : ''}`;

// --- the sheet --------------------------------------------------------------------------------

/** What the last check against the cover site found. */
export function checkSentence(r: SniNameRow, now = Date.now()): string {
  // A router list's SNI is checked against its own site, not the list's.
  const site = r.site ? 'its own site' : 'the cover site';
  if (r.qualification === 'pending') return `Waiting for its first check against ${site}.`;
  if (r.qualification === 'ok') {
    const extras = [
      r.tlsVersion === 'TLSv1.3' ? 'TLS 1.3' : null,
      r.alpn === 'h2' ? 'HTTP/2' : null,
    ].filter(Boolean);
    return `${r.site ? 'Its own site' : 'The cover site'} serves it${extras.length ? ` over ${extras.join(' and ')}` : ''}. Checked ${ago(r.checkedAt, now)}.`;
  }
  const why =
    checkWords(r) ||
    (r.site ? 'Its own site does not serve it.' : 'The cover site does not serve it.');
  return `${why} Checked ${ago(r.checkedAt, now)}.`;
}

/** A failed check in words: a router list's SNI is checked against its own site. */
function checkWords(r: SniNameRow): string {
  const w = (r.code && CHECK_WORDS[r.code]) || '';
  return r.site ? w.replace(/^The cover site/, 'Its own site') : w;
}

/**
 * A router list's SNI: where its own site lives against the fronts of its
 * port (front coherence, docs/edges.md "A list with a site per name"). Null on
 * a list with one cover site.
 */
export function siteSentence(r: SniNameRow): string | null {
  const s = r.site;
  if (!s) return null;
  if (!s.networks)
    return 'Where its own site lives is not known yet. Every front offers it until it is.';
  const where = s.networks.length
    ? `Its own site is on ${s.networks.join(', ')}.`
    : 'Its own site is on no network FCP knows.';
  if (s.fronts === 0) return `${where} No front of its transport is in use yet.`;
  if (s.offNetwork === 0) return `${where} Every front of its transport is on its network.`;
  const off =
    s.offNetwork === s.fronts
      ? `Every front of its transport (${s.fronts}) is on another network`
      : `${s.offNetwork} of ${plural(s.fronts, 'front')} of its transport are on another network`;
  return r.useAnyway
    ? `${where} ${off}, and it is allowed there.`
    : `${where} ${off}, so ${s.offNetwork === 1 ? 'that front does' : 'those fronts do'} not offer it.`;
}

/** How far it got on the way to members, in a sentence. */
export function deliverySentence(r: SniNameRow): string {
  const d = r.delivery;
  switch (d.state) {
    case 'in_use':
      return d.nodes > 1
        ? `Members get it on ${d.inUseOn} of ${plural(d.nodes, 'node')}.`
        : 'Members get it.';
    case 'waiting_test':
      return 'On the node, waiting for a test.';
    case 'to_send':
      return 'Checked. It goes to the node with the next send.';
    case 'idle':
      if (!d.onNode) return 'Checked. Not on a node yet.';
      return d.nodes === 0
        ? 'On the node. No node on its transport is fronted yet, so no member gets it.'
        : 'On the node. No member gets it yet.';
    case 'checking':
      return 'Being checked against the cover site.';
    case 'failing':
      return 'Its last check failed. It is not given out.';
    case 'off':
      return 'Not given out.';
  }
}

export interface CountryState {
  cc: string;
  /** Works / Blocked / May work / May be blocked / Reported / Not known. */
  word: string;
  tone: ChipTone | 'none';
  /** Who says so: you, the checks, a country list, or member reports. */
  by: string | null;
  /** The checks' evidence, a line each. */
  evidence: string[];
  /** Its place in that country's order, when preferred there. */
  rank: number | null;
}

/**
 * Per censored country: what is known about the name there (one word, the
 * same the country cells and a country's SNIs tab show), and from where.
 */
export function countryStates(
  r: SniNameRow,
  curated: readonly string[],
  ranks: ReadonlyMap<string, number> = new Map(),
  now = Date.now(),
): CountryState[] {
  return curated.map((cc) => {
    const v: SniVantageRow | undefined = r.vantage.find((x) => x.country === cc);
    const listed = r.onLists.filter((l) => l.cc === cc);
    const evidence = [
      ...(v && v.latest !== 'none' ? [vantageLine(v, now)] : []),
      ...listed.map((l) => `On ${l.label} (${l.regime === 'allowlist' ? 'allowed' : 'blocked'}).`),
    ];
    const facts = factsOfNameRow(r, cc);
    const { label, tone } = SNI_STATUS_WORDS[sniStatus(facts)];
    return {
      cc,
      word: label,
      tone: CHIP_TONE[tone] ?? 'none',
      by: sniStatusBy(facts),
      evidence,
      rank: ranks.get(cc) ?? null,
    };
  });
}

/** The name's history as far as the rows tell it, newest first. */
export function historyLines(r: SniNameRow, now = Date.now()): string[] {
  const out: { at: number; text: string }[] = [];
  if (r.checkedAt)
    out.push({
      at: Date.parse(r.checkedAt),
      text: `Checked against the cover site ${ago(r.checkedAt, now)}.`,
    });
  if (r.useAnyway)
    out.push({
      at: Date.parse(r.useAnyway.at),
      text: `Allowed off-network by ${r.useAnyway.by ?? 'an admin'} ${ago(r.useAnyway.at, now)}${
        r.useAnyway.reason ? `: ${r.useAnyway.reason}` : '.'
      }`,
    });
  for (const v of r.vantage)
    if (v.lastAt)
      out.push({
        at: Date.parse(v.lastAt),
        text: `Checked from inside ${v.country} ${ago(v.lastAt, now)}.`,
      });
  return out.sort((a, b) => b.at - a.at).map((h) => h.text);
}

/** The Retire confirmation, for one name. */
export const retireBody = (drain: string) =>
  `New subscriptions stop presenting it at once. Each node keeps accepting it for ${drain}, so members who hold it stay connected until their app refreshes. Bring it back any time.`;
