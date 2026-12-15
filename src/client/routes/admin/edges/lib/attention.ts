/**
 * Attention items -> what the row says and where its button goes (pure).
 *
 * Every `AttentionAction` literal is classified here:
 *   - navigate: a pure navigation, AttentionList performs it itself.
 *   - call:     a server call; AttentionList hands the item to `onAction`
 *               (after a ConfirmDialog when `confirm` is set), and the host
 *               page runs it with lib/attentionCalls.ts.
 * The `satisfies Record<AttentionAction, …>` makes a new server action fail typecheck.
 * `attentionCallable(item)` says whether a call item carries the ids its call
 * needs; one that does not navigates instead (no confirm promising a call).
 *
 * Exports: attentionTarget(item), ATTENTION_ACTION_PLAN, attentionCallable(item),
 *          attentionSubject(item), attentionWho(item), attentionFactsLine(item),
 *          attentionHeading(item), attentionOpensNodeOnly(item),
 *          attentionActionLabel(item), AttentionPlan, AttentionConfirmCopy.
 */
import { transportName } from '../../../../lib/transportName';
import { z } from 'zod';
import type { AttentionItem as AttentionItemSchema } from '../../../../../shared/contracts/edges';
import type { AttentionAction } from '../../../../../shared/contracts/edgeCodes';
import { edgesPaths } from './routes';
import { serversPaths } from '../../servers/lib/routes';
import { durationLabel } from './time';
import { nameBlockLines, nameBlocksFrom } from './nameBlocks';
import { RealityClientRefusal } from '../../../../../shared/contracts/realityClients';
import { realityAlertWords } from '../../../../lib/realityClientWords';
import {
  ATTENTION_ACTION_LABELS,
  CLIENT_CHECK_COPY,
  CLIENT_CHECK_ENGINE_LABELS,
  codeExplain,
  codeFix,
  codeLabel,
  failedRunLabel,
} from '../../../../lib/edgeCodes';

export type AttentionItem = z.infer<typeof AttentionItemSchema>;

/**
 * Where an `open_settings` item lands: the knob it is about (Settings opens the
 * group that holds it, or its Common line). The server sends `open_settings`
 * for these kinds only (convex/edgeOperator.ts).
 */
const SETTINGS_FIELD_OF: Readonly<Partial<Record<AttentionItem['kind'], string>>> = {
  client_check_unavailable: 'clientCheck.status',
  fleet_brake: 'detect.fleetBreakerPct',
  fleet_rotation_cap: 'detect.fleetRotationsPerDay',
};

export interface AttentionConfirmCopy {
  title: string;
  body: string;
  confirmLabel: string;
  danger: boolean;
}
export type AttentionPlan =
  { type: 'navigate' } | { type: 'call'; confirm: AttentionConfirmCopy | null };

export const ATTENTION_ACTION_PLAN = {
  resolve_quarantine: { type: 'navigate' },
  resolve_operator: { type: 'navigate' },
  look_at_host: { type: 'navigate' },
  open_setup: { type: 'navigate' },
  open_relay: { type: 'navigate' },
  open_edge: { type: 'navigate' },
  open_account: { type: 'navigate' },
  open_settings: { type: 'navigate' },
  publish: {
    type: 'call',
    confirm: {
      title: 'Put this address in use?',
      body: 'Members of this node start receiving this address on their next subscription refresh.',
      confirmLabel: 'Put it in use',
      danger: false,
    },
  },
  provision: {
    type: 'call',
    confirm: {
      title: 'Create a new address?',
      body: "Creates a billable resource at the provider and counts against today's account budget.",
      confirmLabel: 'Create an address',
      danger: false,
    },
  },
  qualify_front: { type: 'call', confirm: null },
  rotate: {
    type: 'call',
    confirm: {
      title: 'Replace this address?',
      body: 'A new address is created and put in use, then the current one retires and is destroyed. Members move over on their next subscription refresh.',
      confirmLabel: 'Replace the address',
      danger: true,
    },
  },
  test_credentials: { type: 'call', confirm: null },
  // The endpoint test is a card (import the test link, connect, tick), never a
  // one-click call: the tick must echo the binding the operator was shown. A
  // host page that offers `onAction` opens the card in place; without one the
  // row navigates to the node page, which opens the same card.
  verify_endpoint: { type: 'call', confirm: null },
  thaw: {
    type: 'call',
    confirm: {
      title: 'Resume new work?',
      body: 'Creating addresses, putting them in use and automatic replacement are allowed again for the whole fleet.',
      confirmLabel: 'Resume new work',
      danger: false,
    },
  },
  rebalance: {
    type: 'call',
    confirm: {
      title: 'Make room for the transport?',
      body: 'One extra address goes back to spare to free a slot for the uncovered transport. Its members move on their next subscription refresh.',
      confirmLabel: 'Make room',
      danger: true,
    },
  },
  // Go-live applies the activation policy: the host page calls `require-edges`
  // and renders the test card for whatever comes back pending. Without
  // `onAction` the row navigates to the node page, which offers the same button.
  require_edges: { type: 'call', confirm: null },
  // An enrolled node: the protect sheet with it preselected, or its page under Servers.
  protect_node: { type: 'navigate' },
  open_node: { type: 'navigate' },
  open_modes: { type: 'navigate' },
  open_probes: { type: 'navigate' },
  // A guided setup run's sheet (Try again, when it failed).
  open_run: { type: 'navigate' },
  // The family's page (its "Find more names" card).
  find_names: { type: 'navigate' },
} as const satisfies Record<AttentionAction, AttentionPlan>;

/**
 * Whether a call item carries what its call needs (the origin, the edge, the
 * account). The server names the edge only when the call can run (a
 * `pool_below_desired` publish names a standby that passes the publish checks;
 * with none it sends `open_relay` or `provision` instead), so a false here is a
 * malformed item: the row navigates to attentionTarget(item) without a confirm.
 * False for the navigate actions.
 */
export function attentionCallable(item: AttentionItem): boolean {
  switch (item.action) {
    case 'publish':
    case 'rotate':
      return !!item.relayId && !!item.edgeId;
    case 'provision':
    case 'rebalance':
    case 'require_edges':
      return !!item.relayId;
    case 'qualify_front':
    case 'verify_endpoint':
      return !!item.edgeId;
    case 'test_credentials':
      return !!item.accountId;
    case 'thaw':
      return true;
    default:
      return false;
  }
}

/**
 * Where the action's button leads. For `navigate` actions this IS the action;
 * for `call` actions it is the page where the operator can do the same thing
 * by hand (used as the fallback when the host page passes no `onAction`).
 */
export function attentionTarget(item: AttentionItem): string {
  const slug = item.relaySlug;
  const relay = (params: Parameters<typeof edgesPaths.relay>[1]) =>
    slug ? edgesPaths.relay(slug, params) : edgesPaths.home();
  switch (item.action) {
    case 'resolve_quarantine':
      // The resolver card is on the origin's Overview tab, not Rotations.
      return relay({ tab: 'overview' });
    case 'resolve_operator':
    case 'open_edge':
    case 'publish':
    case 'qualify_front':
    case 'rotate':
      return relay({ tab: 'edges', edge: item.edgeId });
    // The simple node page renders the test card (`?test=<edgeId>`) and the go-live button.
    case 'verify_endpoint':
      return slug ? edgesPaths.node(slug, { test: item.edgeId }) : edgesPaths.home();
    case 'require_edges':
      return slug ? edgesPaths.node(slug) : edgesPaths.home();
    case 'look_at_host':
      return relay({ tab: 'listeners', listener: item.listenerKey });
    case 'provision':
      return relay({ tab: 'edges' });
    case 'open_relay':
      if (item.kind === 'reality_refuses_clients' && !item.rotationId && slug)
        return edgesPaths.node(slug);
      return relay(item.rotationId ? { tab: 'rotations', rotation: item.rotationId } : undefined);
    // Members dark: the origin's Delivery card says why and what fixes it.
    case 'open_setup':
      return relay(undefined);
    case 'open_account':
    case 'test_credentials':
      return item.accountId ? edgesPaths.provider(item.accountId) : edgesPaths.providers();
    // The switch or limit the item is about (the page itself for an item it does not know).
    case 'open_settings':
      return edgesPaths.settings({ field: SETTINGS_FIELD_OF[item.kind] });
    case 'thaw':
      return edgesPaths.settings({ field: 'maintenance.pause' });
    case 'rebalance':
      return relay({ tab: 'edges' });
    // A node an origin already covers is protected again from its own page
    // (the protect sheet only starts a node no origin covers).
    case 'protect_node':
      if (slug) return edgesPaths.node(slug);
      return edgesPaths.home({
        protect: '1',
        server: factString(item, 'serverSlug'),
        node: factString(item, 'nodeUuid'),
      });
    case 'open_node': {
      const uuid = factString(item, 'nodeUuid');
      const instance = factString(item, 'serverSlug') ?? undefined;
      return uuid
        ? serversPaths.node(uuid, { backend: instance })
        : serversPaths.nodes({ backend: instance });
    }
    case 'open_modes':
      return '/admin/connection-modes';
    case 'open_probes':
      return edgesPaths.reachability();
    case 'open_run': {
      const run = factString(item, 'runId');
      if (run) return edgesPaths.home({ run });
      return slug ? edgesPaths.node(slug) : edgesPaths.home();
    }
    case 'find_names': {
      const family = factString(item, 'family');
      return family ? edgesPaths.family(family) : edgesPaths.findNames();
    }
  }
}

/**
 * The row's button only opens the node's own page as it first shows (its
 * Overview: no tab, address, run or test). On that Overview such a button is
 * a link to where the operator already is, so the row shows none. The origin
 * details address (`edgesPaths.relay(slug)`) is NOT that: it lands on the
 * node's Advanced tab.
 */
export function attentionOpensNodeOnly(item: AttentionItem): boolean {
  const slug = item.relaySlug;
  if (!slug || ATTENTION_ACTION_PLAN[item.action].type !== 'navigate') return false;
  return attentionTarget(item) === edgesPaths.node(slug);
}

/** A string fact of the item, or null. */
function factString(item: AttentionItem, key: string): string | null {
  const v = item.facts[key];
  return typeof v === 'string' && v !== '' ? v : null;
}

/**
 * What the row is about, in words: "Node <slug>", plus its transport when
 * known (named by its tag; a listener with no backend transport by its key).
 */
export function attentionSubject(item: AttentionItem): string {
  const parts: string[] = [];
  if (item.relaySlug) parts.push(`Node ${item.relaySlug}`);
  if (item.listenerTag) parts.push(`transport ${transportName(item.listenerTag)}`);
  else if (item.listenerKey) parts.push(`transport ${item.listenerKey}`);
  return parts.join(', ');
}

/**
 * The node (or account) a row is about, by its name alone: the origin's slug,
 * else the node or account its facts name; '' when none.
 */
export function attentionWho(item: AttentionItem): string {
  return item.relaySlug ?? factString(item, 'node') ?? factString(item, 'name') ?? '';
}

/** A render client family as members know the apps. */
function familyWords(family: string): string {
  const words: Record<string, string> = {
    singbox: 'sing-box apps',
    // Every Clash-type app (lib/edges/clientFamilies.ts), legacy Clash cores included.
    mihomo: 'Clash apps',
    'xray-links': 'Xray link apps',
    happ: 'Happ',
    hiddify: 'Hiddify',
    streisand: 'Streisand',
    v2rayng: 'v2rayNG',
  };
  return words[family] ?? 'other apps';
}

/**
 * The small facts of a row as one line. Only well-known keys are rendered
 * (counts, country codes, ages); anything else in `facts` is ignored so a new
 * server fact never shows up as a raw key. `brief` leaves out the long lists
 * (refusals by reason and source, refused engines, families): the collapsed
 * row shows the brief line, its details the full one.
 */
export function attentionFactsLine(item: AttentionItem, opts: { brief?: boolean } = {}): string {
  const f = item.facts;
  const brief = opts.brief === true;
  const out: string[] = [];
  const num = (k: string): number | null => (typeof f[k] === 'number' ? (f[k] as number) : null);
  const str = (k: string): string | null =>
    typeof f[k] === 'string' && f[k] !== '' ? (f[k] as string) : null;
  // A stuck address: which one, and whether members are given it.
  const host = str('host');
  if (host !== null) out.push(host);
  if (f['served'] === false) out.push('Not given to members');
  // Folded in (attentionFold.ts): the same address is still billed.
  if (f['billed'] === true) out.push('Still billed at the provider');
  const name = str('name');
  const location = str('location');
  if (name !== null) out.push(location ? `Account ${name}, ${location}` : `Account ${name}`);
  // A thin family: which one, and how many of its names qualify.
  const family = str('familyLabel') ?? str('family');
  if (family !== null) out.push(`SNI list ${family}`);
  const qualifying = num('qualifying');
  if (qualifying !== null)
    out.push(
      `${qualifying} ${qualifying === 1 ? 'SNI passes its check' : 'SNIs pass their check'}`,
    );
  const op = str('op');
  if (op !== null) out.push(op === 'create' ? 'Creating the Host' : 'Deleting the Host');
  const published = num('published');
  const desired = num('desired');
  if (published !== null && desired !== null) out.push(`${published} of ${desired} in use`);
  // Addresses per location: the fewest in use of a transport there, of the count.
  const wanted = num('wanted');
  const inUse = num('inUse');
  if (wanted !== null && inUse !== null) out.push(`${inUse} of ${wanted} in use`);
  // A monthly spend cap in addresses: how many it fits and how many are wanted.
  const capFits = num('capFits');
  const capWanted = num('capWanted');
  if (capFits !== null && capWanted !== null)
    out.push(
      `The cap fits ${capFits} ${capFits === 1 ? 'address' : 'addresses'}, ${capWanted} wanted`,
    );
  const standbys = num('standbys');
  if (standbys !== null && standbys > 0)
    out.push(`${standbys} ${standbys === 1 ? 'standby' : 'standbys'} ready`);
  const count = num('count');
  if (count !== null)
    out.push(
      item.kind === 'reality_refuses_clients'
        ? `${count} ${count === 1 ? 'transport' : 'transports'}`
        : `${count} affected`,
    );
  const attempts = num('attempts');
  if (attempts !== null) out.push(`${attempts} ${attempts === 1 ? 'attempt' : 'attempts'}`);
  const minutesLeft = num('minutesLeft');
  if (minutesLeft !== null) out.push(`${minutesLeft} min left`);
  const ageMs = num('ageMs');
  if (ageMs !== null) out.push(`for ${durationLabel(ageMs)}`);
  // A paused automatic replacement: when FCP tries one new name again.
  const nextTryInMs = num('nextTryInMs');
  if (nextTryInMs !== null) out.push(`next try in ${durationLabel(nextTryInMs)}`);
  // Operations safety facts.
  const node = str('node');
  if (node !== null) out.push(`Node ${node}`);
  const failures = num('failures');
  if (failures !== null) out.push(`${failures} failed calls in a row`);
  const edges = num('edges');
  if (edges !== null) out.push(`${edges} ${edges === 1 ? 'address' : 'addresses'}`);
  const minutes = num('minutes');
  if (minutes !== null) out.push(`running ${durationLabel(minutes * 60_000)}`);
  const suspected = num('suspected');
  const evaluated = num('evaluated');
  if (suspected !== null && evaluated !== null)
    out.push(`${suspected} of ${evaluated} nodes look blocked`);
  const used = num('used');
  const cap = num('cap');
  if (used !== null && cap !== null) out.push(`${used} of ${cap} today`);
  const total = num('total');
  if (total !== null) out.push(`${total} refused in the last hour`);
  const byReason = brief ? null : f['byReason'];
  if (byReason && typeof byReason === 'object' && !Array.isArray(byReason)) {
    const top = Object.entries(byReason as Record<string, unknown>)
      .filter((e): e is [string, number] => typeof e[1] === 'number')
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([reason, n]) => `${codeLabel(reason)} ${n}`);
    if (top.length > 0) out.push(top.join(', '));
  }
  // Where the refusals were: the node each body resolved to and the app family that asked.
  const sources = brief ? null : f['topSources'];
  if (Array.isArray(sources)) {
    const parts = sources
      .filter(
        (s): s is { reason: string; node: string | null; family: string; count: number } =>
          !!s &&
          typeof s === 'object' &&
          typeof (s as { reason?: unknown }).reason === 'string' &&
          typeof (s as { count?: unknown }).count === 'number',
      )
      .map(
        (s) =>
          `${codeLabel(s.reason)} ${s.node ? `on ${s.node}` : 'with no node'} (${familyWords(s.family)}) ${s.count}`,
      );
    if (parts.length > 0) out.push(`Most: ${parts.join('; ')}`);
  }
  const refuses = f['refuses'];
  if (Array.isArray(refuses) && refuses.length > 0) {
    const clients = refuses
      .map((x): string | null => (x === 'singbox' ? 'sing-box' : x === 'mihomo' ? 'Mihomo' : null))
      .filter((x): x is string => x !== null)
      .join(' and ');
    if (clients) out.push(clients);
  }
  const families = brief ? null : f['families'];
  if (Array.isArray(families) && families.length > 0)
    out.push(families.filter((x): x is string => typeof x === 'string').join(', '));
  // An address that left a country list: which list, and which of the address's families.
  const list = str('list');
  if (list !== null) {
    const cc = str('country');
    const fam = str('addressFamily');
    out.push(
      `List ${list}${cc ? ` (${cc})` : ''}${fam ? `, ${fam === 'v6' ? 'IPv6' : 'IPv4'}` : ''}`,
    );
  }
  const countries = f['countries'];
  if (Array.isArray(countries) && countries.length > 0) {
    const codes = countries.filter((c): c is string => typeof c === 'string').slice(0, 6);
    if (codes.length > 0) out.push(`in ${codes.join(', ')}`);
  }
  // Folded in (attentionFold.ts): the countries an address check could not reach it from.
  const unreachableIn = f['unreachableIn'];
  if (Array.isArray(unreachableIn) && unreachableIn.length > 0) {
    const codes = unreachableIn.filter((c): c is string => typeof c === 'string').slice(0, 6);
    if (codes.length > 0) out.push(`unreachable from ${codes.join(', ')}`);
  }
  // A front: where only its name is blocked, and where its whole domain is.
  const codesOf = (k: string): string[] =>
    Array.isArray(f[k])
      ? (f[k] as unknown[]).filter((c): c is string => typeof c === 'string').slice(0, 6)
      : [];
  for (const line of nameBlockLines(
    nameBlocksFrom({
      nameBlocked: codesOf('nameBlockedIn'),
      domainBlocked: codesOf('domainBlockedIn'),
    }),
  ))
    out.push(line.text);
  return out.join(' · ');
}

/**
 * A row's title and explanation: its kind's copy, except a failed run, which
 * is named by what it was (a spare that could not be built is no replacement,
 * `failedRunLabel`), and the kinds whose facts give the row words of its own.
 * `own` says the explanation is this item's, not its kind's (a group of rows
 * says the kind's once, so a nested row shows only its own).
 */
export function attentionHeading(item: Pick<AttentionItem, 'kind' | 'facts'>): {
  label: string;
  explain: string;
  own: boolean;
} {
  const run = item.kind === 'rotation_failed' ? failedRunLabel(item.facts) : null;
  if (run) return { ...run, own: true };
  if (item.kind === 'reality_refuses_clients') {
    const reality = realityRowWords(item.facts);
    return {
      label: codeLabel(item.kind),
      explain: reality ?? `${codeExplain(item.kind)} ${codeFix(item.kind)}`,
      own: !!reality,
    };
  }
  const refused = item.kind === 'client_refused' ? clientRefusedWords(item.facts) : null;
  if (refused) return { label: codeLabel(item.kind), explain: refused, own: true };
  const front = item.kind === 'front_host_unused' ? frontUnusedWords(item.facts) : null;
  if (front) return { label: codeLabel(item.kind), explain: front, own: true };
  return { label: codeLabel(item.kind), explain: codeExplain(item.kind), own: false };
}

/**
 * An operator front members no longer get, with how many of the node's keys
 * had not fetched since the node went live when last counted (`staleKeys` of
 * `keys`): those apps still connect through it. Null without a count (the
 * kind's own words then).
 */
function frontUnusedWords(facts: AttentionItem['facts']): string | null {
  const stale = typeof facts.staleKeys === 'number' ? facts.staleKeys : null;
  const keys = typeof facts.keys === 'number' ? facts.keys : null;
  if (stale === null || keys === null) return null;
  const n = (x: number) => x.toLocaleString('en-US');
  const front =
    'A backend Host on a fronted node dials a front FCP did not build, like a hand-made load balancer. Members no longer get it.';
  // A key counts once any app on it fetched: a zero is no proof that no app
  // still uses the front, so the traffic check stays.
  if (stale === 0)
    return `${front} Every key on the node has fetched since go-live, but an app sharing a key may still connect through it. Once its traffic stops, delete it at its provider and its Host in the backend.`;
  return `${front} ${n(stale)} of the node's ${n(keys)} ${keys === 1 ? 'key' : 'keys'} ${stale === 1 ? 'has' : 'have'} not fetched since go-live. Those apps use it until the member updates the subscription. Once its traffic stops, delete it at its provider and its Host in the backend.`;
}

const realityTransport = z.object({ tag: z.string(), refusal: RealityClientRefusal });

/**
 * A REALITY refusal row in words, from the verdicts it carries (`transports`:
 * tag + verdict each): which clients each transport refuses, why and the fix.
 * Null when the facts hold none (the kind's own words then).
 */
function realityRowWords(facts: AttentionItem['facts']): string | null {
  const rows = Array.isArray(facts.transports) ? facts.transports : [];
  const groups = new Map<string, string[]>();
  for (const row of rows) {
    const transport = realityTransport.safeParse(row);
    if (!transport.success || !transport.data.refusal.reasons.length) continue;
    const advice = realityAlertWords(transport.data.refusal);
    const tags = groups.get(advice) ?? [];
    tags.push(transport.data.tag);
    groups.set(advice, tags);
  }
  return groups.size
    ? [...groups].map(([advice, tags]) => `${tags.join(', ')} · ${advice}`).join('\n')
    : null;
}

/**
 * FCP's client check row in words: each client that did not get through an
 * address in use and what it ran into, then the kind's own advice. Null when
 * the facts name none.
 */
function clientRefusedWords(facts: AttentionItem['facts']): string | null {
  const rows = Array.isArray(facts.engines) ? facts.engines : [];
  const words = rows.flatMap((row: unknown) => {
    const r = row as { engine?: unknown; code?: unknown };
    if (typeof r.engine !== 'string' || typeof r.code !== 'string') return [];
    const engine = (CLIENT_CHECK_ENGINE_LABELS as Record<string, string>)[r.engine] ?? r.engine;
    const copy = (CLIENT_CHECK_COPY as Record<string, { label: string }>)[r.code];
    return [`${engine}: ${copy?.label ?? r.code}.`];
  });
  if (words.length === 0) return null;
  return `${words.join(' ')} ${codeFix('client_refused') ?? ''}`.trim();
}

/** The row's button: a failed run opens that run (its drawer), whatever its action says. */
export function attentionActionLabel(
  item: Pick<AttentionItem, 'kind' | 'action' | 'rotationId'>,
): string {
  if (item.kind === 'rotation_failed' && item.rotationId && item.action === 'open_relay')
    return ATTENTION_ACTION_LABELS.open_run;
  return ATTENTION_ACTION_LABELS[item.action];
}
