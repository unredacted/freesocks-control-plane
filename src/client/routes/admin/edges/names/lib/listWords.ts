/**
 * One SNI list as one list (docs/edges.md "The page"; pure, unit-tested):
 * its names and the names found for it, each with ONE state on the way to
 * members and one sentence, so "ready" never means two things. The states
 * come from the server (`delivery` per name, `usableCandidate` per find):
 *
 *   Suggested -> Being checked -> Waiting to be sent -> Waiting for a test
 *   -> In use. Off the way: Failing, Retired, Burned, Ignored, Not usable, and
 *   On the node (sent, but no node behind its port is fronted, so no member
 *   gets it).
 *
 * Three filters: what needs you, what is in use, everything.
 */
import {
  usableCandidate,
  type SniCandidateRow,
  type SniFamilySummary,
  type SniNameRow,
} from '../../../../../../shared/contracts/sni';
import { suggestionReason } from './transportWords';
import { CHECK_WORDS, vantageWantsLook, type Dot } from './words';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export type ListRowState =
  | 'suggested'
  | 'checking'
  | 'to_send'
  | 'idle'
  /** On the node, and no member gets it: no node behind its port is fronted. */
  | 'on_node'
  | 'waiting_test'
  | 'in_use'
  | 'failing'
  | 'retired'
  | 'burned'
  | 'ignored'
  | 'not_usable';

export interface ListRow {
  key: string;
  name: string;
  state: ListRowState;
  dot: Dot;
  /** The state and why, in one sentence. */
  sentence: string;
  /** A report or a check from inside a country singles it out: worth a look. */
  flagged: boolean;
  /** On how many nodes members are handed it (names only). */
  inUseOn: number;
  /** The list's own name, or a name found for it. */
  row: { kind: 'name'; name: SniNameRow } | { kind: 'found'; found: SniCandidateRow };
}

/** The order of the list: what needs a decision first, then what is on its way, then the rest. */
const ORDER: ListRowState[] = [
  'suggested',
  'waiting_test',
  'to_send',
  'failing',
  'checking',
  'in_use',
  'on_node',
  'idle',
  'not_usable',
  'ignored',
  'retired',
  'burned',
];

export const STATE_LABEL: Record<ListRowState, string> = {
  suggested: 'Suggested',
  checking: 'Being checked',
  to_send: 'Waiting to be sent',
  idle: 'Checked',
  on_node: 'On the node',
  waiting_test: 'Waiting for a test',
  in_use: 'In use',
  failing: 'Failing',
  retired: 'Retired',
  burned: 'Marked blocked',
  ignored: 'Ignored',
  not_usable: 'Not usable',
};

function nameRow(n: SniNameRow, bound: boolean): ListRow {
  const d = n.delivery;
  // Who gets it: on one node, simply members; on several, on how many.
  const members =
    d.nodes > 1
      ? d.inUseOn === d.nodes
        ? `Members get it on all ${d.nodes} nodes.`
        : `Members get it on ${d.inUseOn} of ${d.nodes} nodes.`
      : 'Members get it.';
  const reason = (n.code && CHECK_WORDS[n.code]) || null;
  const base = { key: `name:${n.name}`, name: n.name, inUseOn: d.inUseOn, flagged: false };
  const row = { kind: 'name' as const, name: n };
  const flagged = n.suspectIn.length > 0 || vantageWantsLook(n) || strandedWords(n) !== null;
  if (n.status === 'burned')
    return {
      ...base,
      row,
      state: 'burned',
      dot: 'red',
      sentence: 'Marked blocked. Never used again, in any list.',
    };
  if (n.status === 'retired')
    return {
      ...base,
      row,
      state: 'retired',
      dot: 'grey',
      sentence: 'Retired. No longer given out.',
    };
  const make = (state: ListRowState, dot: Dot, sentence: string): ListRow => ({
    ...base,
    row,
    flagged,
    state,
    dot,
    sentence,
  });
  switch (d.state) {
    case 'failing':
      return make(
        'failing',
        'red',
        n.status === 'suspended'
          ? `Suspended. It kept failing against the cover site.${reason ? ` ${reason}` : ''}`
          : (reason ?? 'Its last check against the cover site failed.'),
      );
    case 'checking':
      return make('checking', 'grey', 'Being checked against the cover site.');
    case 'to_send':
      return make(
        'to_send',
        'amber',
        // Bound, and no port it is used on has a fronted node: a send reaches nobody.
        d.nodes === 0
          ? 'Checked. Waiting to be sent to the node. No node on its transport is fronted, so no member would get it.'
          : 'Checked. Waiting to be sent to the node.',
      );
    case 'idle':
      if (!bound) return make('idle', 'grey', 'Checked. Not used by any transport yet.');
      // Sent already: it never reads "goes with the next send" once it is there.
      if (d.onNode)
        return d.nodes === 0
          ? make(
              'on_node',
              'grey',
              'On the node. No member gets it, because no node on its transport is fronted.',
            )
          : make(
              'on_node',
              'grey',
              'On the node. No member gets it yet: the next send puts it up for a test.',
            );
      return make('idle', 'grey', 'Checked. It goes to the node with the next send.');
    case 'waiting_test':
      return make(
        'waiting_test',
        'amber',
        `On the node, waiting for a test.${d.inUseOn > 0 ? ` ${members}` : ''}`,
      );
    case 'in_use':
      return make('in_use', 'green', members);
    case 'off':
      return make('retired', 'grey', 'Not given out.');
  }
}

function foundRow(c: SniCandidateRow): ListRow | null {
  // A found name the list holds now is its own row already.
  if (c.state === 'added') return null;
  const base = { key: `found:${c.id}`, name: c.name, inUseOn: 0, flagged: false };
  const row = { kind: 'found' as const, found: c };
  if (c.state === 'ignored')
    return {
      ...base,
      row,
      state: 'ignored',
      dot: 'grey',
      sentence: 'Ignored. Not suggested again.',
    };
  if (usableCandidate(c))
    return { ...base, row, state: 'suggested', dot: 'grey', sentence: suggestionReason(c) };
  if (c.state === 'new' && !c.check)
    return {
      ...base,
      row,
      state: 'checking',
      dot: 'grey',
      sentence: 'Found. Being checked against the cover site.',
    };
  const why =
    c.state === 'gone'
      ? 'It moved off the list’s network.'
      : ((c.check?.code && CHECK_WORDS[c.check.code]) ?? 'The cover site does not serve it.');
  return { ...base, row, state: 'not_usable', dot: 'grey', sentence: `Not usable. ${why}` };
}

/** The list's names and its finds as one list, in the order above (names by their order, finds best first). */
export function listRows(
  names: readonly SniNameRow[],
  found: readonly SniCandidateRow[],
  bound: boolean,
): ListRow[] {
  const held = new Set(names.map((n) => n.name));
  const rows = [
    ...names.map((n) => nameRow(n, bound)),
    ...found
      .filter((c) => !held.has(c.name))
      .map(foundRow)
      .filter((r): r is ListRow => r !== null),
  ];
  // Stable: within a state, names keep their order and finds the server's (best first).
  return rows
    .map((r, i) => ({ r, i }))
    .sort((a, b) => ORDER.indexOf(a.r.state) - ORDER.indexOf(b.r.state) || a.i - b.i)
    .map(({ r }) => r);
}

export const LIST_FILTERS = ['needs_you', 'in_use', 'all'] as const;
export type ListFilter = (typeof LIST_FILTERS)[number];
export const LIST_FILTER_LABEL: Record<ListFilter, string> = {
  needs_you: 'Action needed',
  in_use: 'In use',
  all: 'All',
};

export function matchesListFilter(r: ListRow, f: ListFilter): boolean {
  if (f === 'all') return true;
  if (f === 'in_use') return r.inUseOn > 0;
  return (
    r.flagged ||
    r.state === 'suggested' ||
    r.state === 'waiting_test' ||
    r.state === 'to_send' ||
    r.state === 'failing'
  );
}

// --- the SNIs page --------------------------------------------------------------------

/** One line under an SNI list: what members get and what waits, the same counts as its page. */
export function listLine(f: SniFamilySummary): string {
  const d = f.delivery;
  const parts: string[] = [];
  if (d.inUse) parts.push(`${plural(d.inUse, 'SNI')} in use`);
  if (d.waitingTest) parts.push(`${d.waitingTest} waiting for a test`);
  if (d.toSend) parts.push(`${d.toSend} to send`);
  if (d.checking) parts.push(`${d.checking} being checked`);
  if (d.idle) parts.push(`${d.idle} checked`);
  if (d.failing) parts.push(`${d.failing} failing`);
  if (f.suggestions) parts.push(plural(f.suggestions, 'suggestion'));
  if (parts.length === 0)
    parts.push(d.off > 0 ? `No SNI in use (${d.off} retired or blocked)` : 'No SNIs yet');
  parts.push(
    f.bindings === 0 ? 'not used by any transport' : `used by ${plural(f.bindings, 'transport')}`,
  );
  return parts.join(' · ');
}

export function listDot(f: SniFamilySummary): Dot {
  const d = f.delivery;
  if (!f.enabled) return 'grey';
  if (d.failing > 0 || d.waitingTest + d.toSend > 0) return 'amber';
  return d.inUse > 0 ? 'green' : 'grey';
}

/** Under the "SNI lists" switch: what is true now. */
export function namesSwitchLine(on: boolean): string {
  return on
    ? 'On. FCP checks the SNIs of every SNI list and can send them to nodes.'
    : 'Off. Nothing is checked or sent. Members keep the SNIs they have.';
}

/**
 * Under "Test new names with FCP's client check" (`edge.sni.autoConfirm`):
 * what is true now, and what holds it back.
 */
export function autoTestSwitchLine(
  on: boolean,
  service: 'ready' | 'not_configured' | 'unhealthy' | undefined,
): string {
  if (!on)
    return "Off. FCP doesn't test new SNIs, so a send waits on each node until one of its SNIs passes a test there.";
  if (service === 'not_configured')
    return "On, but FCP's client check is not set up here, so nothing is tested. See Settings, Client check.";
  if (service === 'unhealthy')
    return "On, but FCP's client check did not answer its last health check. Nothing is tested until it does.";
  return "On. After a send, FCP's own sing-box, Xray and Mihomo connect with one new SNI through each node's tested address. A pass hands the SNIs to that node's members. Anything else waits for a test.";
}

/** Under a list's "Use this list" switch: what is true now. */
export function listSwitchLine(on: boolean): string {
  return on
    ? 'On. Its SNIs are checked and can be sent to the node.'
    : 'Off. Nothing new is checked or sent. Members keep the SNIs they have.';
}

/** What an action on picked names did (`POST sni/families/{slug}/names/{action}`). */
export function nameActionWords(
  action: 'retire' | 'reactivate' | 'burn' | 'recheck',
  r: {
    count: number;
    relays?: { listeners: number; retired: number; skipped: number; kept: number } | null;
  },
): string {
  const done = {
    retire: 'retired',
    reactivate: 'brought back',
    burn: 'marked blocked',
    recheck: 'checked again soon',
  }[action];
  const parts = [`${plural(r.count, 'SNI')} ${done}.`];
  const relays = r.relays;
  if (relays?.kept)
    parts.push(
      `${plural(relays.kept, 'node')} ${relays.kept === 1 ? 'keeps' : 'keep'} handing out its last SNI.`,
    );
  // A node a send, a replacement or a removal is still changing is left alone:
  // it hands the names out until the action is made again.
  if (relays?.skipped)
    parts.push(
      `${plural(relays.skipped, 'node')} ${relays.skipped === 1 ? 'was' : 'were'} busy and still ${relays.skipped === 1 ? 'hands' : 'hand'} ${r.count === 1 ? 'it' : 'them'} out. ${action === 'burn' ? 'Mark' : 'Retire'} ${r.count === 1 ? 'it' : 'them'} again in a few minutes.`,
    );
  return parts.join(' ');
}

/**
 * Why the checks from inside a country put a name under "Needs you", in one
 * line: they suggest it is blocked somewhere, or disagree with a mark. Null
 * when they do not.
 */
export function checksWantWords(n: SniNameRow): string | null {
  const blocked = n.vantage
    .filter((v) => v.decision === 'suggest' && v.suggestion === 'blocked')
    .map((v) => v.country);
  const conflict = n.vantage.filter((v) => v.decision === 'conflict').map((v) => v.country);
  const parts: string[] = [];
  if (blocked.length) parts.push(`suggest it is blocked in ${blocked.join(', ')}`);
  if (conflict.length) parts.push(`disagree with your mark in ${conflict.join(', ')}`);
  return parts.length
    ? `The checks from inside a country ${parts.join(' and ')}. See Details.`
    : null;
}

// --- a name marked "Works in" that no port can hand out ------------------------------------

/**
 * The "Action needed" line of a name an operator marked "Works in XX" that no
 * port hands out: its list's cover site refuses it, and no node still hands it
 * out as its last name. Null otherwise. The fix
 * offered is "Find a list for it" (another list whose cover site serves it).
 */
export function strandedWords(
  n: Pick<SniNameRow, 'status' | 'qualification' | 'operatorProvenIn' | 'code' | 'delivery'>,
): string | null {
  if (n.operatorProvenIn.length === 0) return null;
  if (n.status === 'retired' || n.status === 'burned') return null;
  if (n.status !== 'suspended' && n.qualification !== 'failed') return null;
  // A port's last name stays handed out even when it fails (a port never
  // goes without one): members still get it, so it is not stranded.
  if (n.delivery.inUseOn > 0) return null;
  const where = n.operatorProvenIn.join(', ');
  return `You marked it works in ${where}, but no member gets it: this list’s cover site refuses it. Find a list whose cover site serves it.`;
}

/** What a move to another list did (`POST families/{slug}/names/move`). */
export function movedWords(r: {
  count: number;
  skipped: number;
  to: string;
  relays: { kept: number } | null;
}): string {
  if (r.count === 0)
    return r.skipped > 0 ? 'Nothing moved: a blocked SNI never moves.' : 'Nothing moved.';
  const parts = [
    `${plural(r.count, 'SNI')} moved. ${r.count === 1 ? 'It is' : 'They are'} checked against the new list’s cover site before ${r.count === 1 ? 'it is' : 'they are'} used there.`,
    `Members who hold ${r.count === 1 ? 'it' : 'one'} here keep connecting until their app refreshes.`,
  ];
  if (r.relays?.kept)
    parts.push(
      `${plural(r.relays.kept, 'node')} ${r.relays.kept === 1 ? 'keeps' : 'keep'} handing out its last SNI here.`,
    );
  if (r.skipped > 0) parts.push(`${plural(r.skipped, 'blocked SNI')} stayed.`);
  return parts.join(' ');
}

/** One line per list tested by "Find a list for it", lists that pass first. */
export function findListLines(r: {
  lists: { slug: string; label: string; holds: boolean; ok: boolean; code: string | null }[];
}): { slug: string; label: string; ok: boolean; holds: boolean; text: string }[] {
  return r.lists.map((l) => ({
    slug: l.slug,
    label: l.label,
    ok: l.ok,
    holds: l.holds,
    text: l.ok
      ? l.holds
        ? 'Its cover site serves it now.'
        : 'Its cover site serves it.'
      : (l.code && CHECK_WORDS[l.code]) || 'Its cover site does not serve it.',
  }));
}

/** The line over the results of "Find a list for it". */
export function findListSummary(r: { lists: { ok: boolean; holds: boolean }[] }): string {
  const other = r.lists.filter((l) => l.ok && !l.holds).length;
  if (r.lists.length === 0) return 'No other SNI list is turned on to test it against.';
  if (other === 0) return 'No other list’s cover site serves it.';
  return other === 1
    ? 'One other list’s cover site serves it. Move it there.'
    : `${other} other lists’ cover sites serve it. Move it to one.`;
}

/** The move dialog's fixed words ("Find a list for it", "Move to another list"). */
export const MOVE_WORDS = {
  title: (n: number) => (n === 1 ? 'Find a list for this SNI' : `Move ${n} SNIs to another list`),
  what: 'Its country marks stay with it. The new list’s cover site must serve it before it is used there.',
  testing: 'Testing it against every list’s cover site…',
  here: 'it is here now',
  moveHere: 'Move here',
  pick: 'Or move it to',
  pickNone: 'a list',
  after:
    'Here it is retiring: members who hold it keep connecting until their app refreshes. A transport keeps its last SNI.',
  move: 'Move',
  find: 'Find a list for it',
  moveMany: 'Move to another list',
} as const;
