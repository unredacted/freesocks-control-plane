/**
 * The Servers Overview (`/admin/servers`) as data (pure; unit-tested in
 * overviewModel.test.ts). The page loads what the other tabs already load and
 * this module merges it, so nothing new is asked of the server:
 *
 *   groupRows(rows)           rows of one kind and severity as one line (groupSubjects
 *                             names who it is about).
 *   splitLater(rows)          Action needed apart from "For later": SNI steps that reach
 *                             no member until a node behind their port is fronted. Only
 *                             the first are counted anywhere.
 *   mergeAttention(input)     ONE ranked Action needed list from edge attention
 *                             (member impact first within severity), each backend's own
 *                             rows (holds, setup, key mismatches, edits made on
 *                             the backend, port changes, changes of unknown
 *                             outcome, nodes not enrolled, node moves to
 *                             approve), SNI lists that need
 *                             you, countries where a node has no working address,
 *                             and provider accounts at their cost cap.
 *   unadoptedNodes(nodes, intents), heldMoves(intents), frontedCount(origins),
 *   oldestRead(times)         the per-source figures the page and BackendFeed feed in.
 *
 * The verdict, headline, stats, node rows, country cards and Getting started
 * are fleetModel.ts.
 *
 * Words follow docs/servers.md: plain, short, "fronted", "Action needed",
 * never "names" for SNIs, no dashes.
 */
import type { AttentionItem } from '@shared/contracts/edges';
import {
  attentionHeading,
  attentionSubject,
  attentionWho,
  attentionTarget,
} from '../../edges/lib/attention';
import { splitLead } from '@client/lib/splitLead';
import { edgesPaths } from '../../edges/lib/routes';
import { countryLabel } from '../../edges/countries/words';
import { money } from '../../edges/lib/planWords';
import type { NamesAttention } from '../../edges/names/lib/transportWords';
import { joinSearch } from '../lib/nodeSections';
import { serversPaths } from '../lib/routes';
import {
  ago,
  opTitle,
  opWords,
  portChangeTitle,
  portChangeWords,
  type AttentionRow,
  type OpLike,
  type PortChangeLike,
} from '../lib/words';

// --- Action needed ---------------------------------------------------------------------------------

export type Severity = 'critical' | 'warning' | 'info';
const RANK: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };

/** What a row is about, shown as a small chip before its sentence. */
export interface Chip {
  kind: 'backend' | 'node' | 'sni' | 'country' | 'provider';
  label: string;
}

/**
 * The one button of a row: a link, or one of the two server calls the Overview runs itself.
 * `setup` marks the "Set up" link: a list given `onSetUp` opens the setup sheet instead.
 */
export type RowAction =
  | { kind: 'link'; label: string; href: string; setup?: true }
  | { kind: 'release'; label: string; slug: string; holdId: string }
  | { kind: 'seen'; label: string; slug: string; profileUuid: string };

export type OverviewRow =
  /** An edge attention item: AttentionList draws it and runs its action. */
  | { key: string; source: 'edge'; severity: Severity; item: AttentionItem }
  | {
      key: string;
      /** Evidence for a specific occurrence, independent of display age and grouping. */
      condition?: unknown;
      source: 'servers' | 'snis' | 'country' | 'provider';
      severity: Severity;
      /** The kind of row in two to five words: the group's title (`groupRows`). */
      title: string;
      chip: Chip | null;
      /** One short sentence (the visible line). */
      text: string;
      /** Anything longer, shown only when the row is opened. */
      detail?: string;
      action: RowAction | null;
      /** Its action reaches no member yet: "For later", never counted (`splitLater`). */
      later?: true;
    };

/** A port change as the backend lists it (`PortChangeView`, the fields read here). */
export type PortChangeInput = PortChangeLike & { id: string; updatedAt: string };

/** One backend server, with what its own queries said (ServersHome reads the same ones). */
export interface BackendInput {
  slug: string;
  name: string;
  /** Changes from here are on, the backend can be written to, and it is set up. */
  canWrite: boolean;
  /** `manage.enabled`. */
  manageOn: boolean;
  /** The node role reported that it follows the ownership protocol. */
  setUp: boolean;
  /** `setupWords(setup)`: the setup row, or null when there is nothing to do. */
  setupRow: string | null;
  setupGeneration?: number;
  readFailure?: readonly (string | null | undefined)[];
  holds: readonly { id: string; heldNodeNames: readonly string[]; since: string }[];
  /** `needsYou(tree)`. */
  needs: readonly AttentionRow[];
  /** `namesNeedsYou(transports)`. */
  names: readonly NamesAttention[];
  portChanges: readonly PortChangeInput[];
  ops: readonly (OpLike & { id: string })[];
  /** Nodes that serve members but are not enrolled, while the backend is set up to adopt them. */
  unadopted: readonly string[];
  /**
   * Enrolled nodes the role reported at another address, held until an admin
   * decides on the node page (`heldMoves(intents)`).
   */
  heldMoves?: readonly HeldMove[];
  /** Its last panel read failed (or its tree could not be fetched): node status may be stale. */
  readFailed: boolean;
}

/** A country on the censored-country list (`countries/summary`, the fields read here). */
export interface CountryInput {
  affectedDigest?: string;
  country: string;
  totals: { originsAtRisk: number; addresses: { blocked: number }; names: { blocked: number } };
  meantFor: { locations: number; blocked: number };
}

/** A provider account (`providers`, the fields read here). */
export interface ProviderInput {
  id: string;
  name: string;
  enabled: boolean;
  cost: {
    currency: string | null;
    monthlyCap: number | null;
    spend: {
      totals: readonly { currency: string; monthly: number }[];
      unpriced: number;
      monthly: number;
      atCap: boolean;
    };
  } | null;
}

export interface AttentionInput {
  edge: readonly AttentionItem[];
  backends: readonly BackendInput[];
  countries: readonly CountryInput[];
  providers: readonly ProviderInput[];
  now: number;
}

const DAY = 24 * 3600_000;
/** A cap this close is worth a heads-up before it stops new addresses. */
export const NEAR_CAP = 0.9;

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** The title of each kind of SNI row, by its key's prefix (namesNeedsYou). */
const SNI_TITLES: Record<string, string> = {
  'names-blocked': 'SNIs cannot reach the nodes',
  'names-send': 'SNIs to send',
  'names-test': 'SNIs waiting for a test',
  'names-suggest': 'Suggested SNIs',
  'names-failing': 'SNIs no longer served',
};

const capitalize = (s: string) => (s ? s[0]!.toUpperCase() + s.slice(1) : s);

/**
 * One backend's Action needed rows (the Overview merges every backend's; the
 * Nodes page lists one backend's under its row). `multi`: more than one
 * backend, so each row names its backend.
 */
export function backendRows(b: BackendInput, multi: boolean, now: number): OverviewRow[] {
  const chip: Chip | null = multi ? { kind: 'backend', label: b.name } : null;
  const nodesHref = serversPaths.nodes({ backend: b.slug });
  const open = { kind: 'link', label: 'Open', href: nodesHref } as const;
  const out: OverviewRow[] = [];
  const row = (
    key: string,
    severity: Severity,
    title: string,
    words: string,
    action: RowAction | null,
    condition?: unknown,
    source: 'servers' | 'snis' = 'servers',
    rowChip: Chip | null = chip,
    later = false,
  ) => {
    const { lead, rest } = splitLead(words);
    out.push({
      key: `${b.slug}:${key}`,
      condition,
      source,
      severity,
      title,
      chip: rowChip,
      text: lead,
      ...(rest ? { detail: rest } : {}),
      action,
      ...(later ? { later: true as const } : {}),
    });
  };

  if (b.readFailed)
    row(
      'read-failed',
      'critical',
      'Backend not read',
      'The backend could not be read, so its node status may be out of date.',
      { ...open },
      b.readFailure,
    );
  for (const h of b.holds)
    row(
      `hold:${h.id}`,
      'warning',
      h.heldNodeNames.length === 1 ? 'Node held closed' : 'Nodes held closed',
      `${h.heldNodeNames.join(', ')} ${h.heldNodeNames.length === 1 ? 'is' : 'are'} held closed since a profile change ${ago(now - Date.parse(h.since))}. Check ${h.heldNodeNames.length === 1 ? 'it' : 'them'} yourself, then release the hold.`,
      b.canWrite ? { kind: 'release', label: 'Release', slug: b.slug, holdId: h.id } : { ...open },
      [h.since, [...h.heldNodeNames].sort()],
    );
  for (const m of b.heldMoves ?? [])
    row(
      `moved:${m.name}`,
      'warning',
      'New node address to approve',
      `The node role reports ${m.name} at a new address. The backend still reaches it at the old one, so it may be offline until you approve or reject the move on its page.`,
      m.nodeUuid
        ? {
            kind: 'link',
            label: 'Open node',
            href: serversPaths.node(m.nodeUuid, { backend: b.slug }),
          }
        : { ...open },
      m.at,
    );
  if (b.manageOn && b.setupRow)
    row(
      'setup',
      'warning',
      'Backend not set up',
      b.setupRow,
      {
        ...open,
        label: 'Set up',
        setup: true,
      },
      [b.setupRow, b.setupGeneration],
    );
  else if (b.manageOn && !b.setUp)
    row(
      'not-set-up',
      'warning',
      'Backend not set up',
      'Changes are on but refused until this backend is set up. Set it up first.',
      { ...open, label: 'Set up', setup: true },
    );
  for (const n of b.needs) {
    if (n.key.startsWith('edit:'))
      row(
        n.key,
        'warning',
        'Profile edited on the backend',
        n.text,
        b.canWrite
          ? { kind: 'seen', label: 'Seen it', slug: b.slug, profileUuid: n.key.slice(5) }
          : { ...open },
        n.condition,
      );
    else
      row(
        n.key,
        n.key.startsWith('key:') ? 'critical' : 'warning',
        n.key.startsWith('key:') ? 'Key does not match' : 'Address with no node',
        n.text,
        n.nodeUuid
          ? {
              kind: 'link',
              label: 'Open node',
              href: serversPaths.node(n.nodeUuid, { backend: b.slug }),
            }
          : { ...open },
        n.condition,
      );
  }
  for (const op of b.ops)
    if (op.state === 'outcome_unknown')
      row(
        `op:${op.id}`,
        'critical',
        'Change with unknown result',
        `${opTitle(op)}: ${opWords(op).sentence}`,
        {
          ...open,
          label: 'Settle it',
        },
        [op.kind, op.verb, op.label, op.errorCode],
      );
  for (const c of b.portChanges) {
    const forYou = c.nodes.filter((n) => n.state === 'waiting' && n.confirmedBy === 'operator');
    if (c.state === 'waiting' && forYou.length > 0)
      row(
        `port:${c.id}`,
        'warning',
        'Port to open',
        `${portChangeTitle(c)}: open the port on ${plural(forYou.length, 'node')} no role reports for, then confirm it.`,
        { ...open },
        [c.updatedAt, forYou.map((n) => n.name).sort()],
      );
    else if (
      (c.state === 'recovered' || c.state === 'refused') &&
      now - Date.parse(c.updatedAt) < DAY
    )
      row(
        `port:${c.id}`,
        c.state === 'recovered' ? 'warning' : 'info',
        c.state === 'recovered' ? 'Port change undone' : 'Port change refused',
        `${portChangeTitle(c)}. ${portChangeWords(c).sentence}`,
        { ...open },
        [c.updatedAt, c.state, c.code],
      );
  }
  if (b.unadopted.length > 0)
    row(
      'unadopted',
      'info',
      'Nodes not enrolled',
      `${plural(b.unadopted.length, 'node serves', 'nodes serve')} members without being enrolled. Adopt ${b.unadopted.length === 1 ? 'it' : 'them'} so FCP can look after ${b.unadopted.length === 1 ? 'it' : 'them'}.`,
      { ...open },
      b.unadopted,
    );
  for (const n of b.names) {
    const action: RowAction | null = n.nodeUuid
      ? {
          kind: 'link',
          label: 'Open node',
          href: serversPaths.node(n.nodeUuid, { backend: b.slug }),
        }
      : n.family
        ? { kind: 'link', label: 'Open the SNI list', href: edgesPaths.family(n.family) }
        : null;
    const prefix = `${n.transport}: `;
    row(
      n.key,
      n.key.startsWith('names-failing:') || n.key.startsWith('names-blocked:') ? 'warning' : 'info',
      SNI_TITLES[n.key.slice(0, n.key.indexOf(':'))] ?? 'SNIs',
      n.text.startsWith(prefix) ? capitalize(n.text.slice(prefix.length)) : n.text,
      action,
      n,
      'snis',
      {
        kind: 'sni',
        label: n.text.startsWith(prefix)
          ? multi
            ? `${n.transport} on ${b.name}`
            : n.transport
          : multi
            ? b.name
            : 'SNIs',
      },
      n.later === true,
    );
  }
  return out;
}

function countryRows(countries: readonly CountryInput[]): OverviewRow[] {
  const out: OverviewRow[] = [];
  for (const c of countries) {
    const chip: Chip = { kind: 'country', label: countryLabel(c.country) };
    const action: RowAction = {
      kind: 'link',
      label: 'Open country',
      href: edgesPaths.country(c.country),
    };
    const atRisk = c.totals.originsAtRisk;
    const condition = [c.affectedDigest, atRisk, c.meantFor.blocked, c.totals.addresses.blocked];
    if (atRisk > 0)
      out.push({
        key: `country:${c.country}:at-risk`,
        source: 'country',
        condition,
        severity: 'critical',
        title: 'No working address in a country',
        chip,
        text:
          atRisk === 1
            ? 'One node has no working address there.'
            : `${atRisk} nodes have no working address there.`,
        action,
      });
    else if (c.meantFor.blocked > 0)
      out.push({
        key: `country:${c.country}:location`,
        source: 'country',
        condition,
        severity: 'warning',
        title: 'Location blocked in a country',
        chip,
        text:
          c.meantFor.blocked === 1
            ? 'A location set for it is blocked there.'
            : `${c.meantFor.blocked} locations set for it are blocked there.`,
        action,
      });
  }
  return out;
}

function providerRows(providers: readonly ProviderInput[]): OverviewRow[] {
  const out: OverviewRow[] = [];
  for (const p of providers) {
    const c = p.cost;
    if (!p.enabled || !c || c.monthlyCap === null || c.monthlyCap <= 0 || !c.currency) continue;
    const chip: Chip = { kind: 'provider', label: p.name };
    const action: RowAction = {
      kind: 'link',
      label: 'Open account',
      href: edgesPaths.provider(p.id),
    };
    const of = `about ${money(c.spend.monthly, c.currency)} a month of its ${money(c.monthlyCap, c.currency)} cap`;
    if (c.spend.atCap)
      out.push({
        key: `provider:${p.id}:cap`,
        source: 'provider',
        condition: [c.currency, c.monthlyCap, c.spend.monthly],
        severity: 'warning',
        title: 'Provider at its cost cap',
        chip,
        text: `No new address until the cap is raised.`,
        detail: `It spends ${of}.`,
        action,
      });
    else if (c.spend.monthly >= c.monthlyCap * NEAR_CAP)
      out.push({
        key: `provider:${p.id}:near-cap`,
        source: 'provider',
        condition: [c.currency, c.monthlyCap, c.spend.monthly],
        severity: 'info',
        title: 'Provider near its cost cap',
        chip,
        text: `It spends ${of}.`,
        action,
      });
  }
  return out;
}

/** Delivery loss outranks degradation, investigation and preventive work.
 * Preserve server order for ties. Never promote a note across a severity. */
function impact(row: OverviewRow): number {
  if (row.source === 'country') return row.severity === 'critical' ? 0 : 1;
  if (row.source !== 'edge') return 2;
  switch (row.item.kind) {
    case 'members_dark':
    case 'open_lane_empty':
    case 'audience_only_left':
    case 'freedom_node_withheld':
      return 0;
    case 'client_refused':
    case 'reality_refuses_clients':
    case 'edge_unreachable':
    case 'audience_pool_down':
    case 'block_suspected':
    case 'transport_blocked':
      return 1;
    case 'auto_replace_held':
    case 'fleet_brake':
    case 'maintenance_frozen':
    case 'node_ready_to_protect':
    case 'go_live_pending':
      return 3;
    default:
      return 2;
  }
}

export function mergeAttention(input: AttentionInput): OverviewRow[] {
  const multi = input.backends.length > 1;
  const all: OverviewRow[] = [
    ...input.edge.map((item): OverviewRow => ({
      key: `edge:${item.id}`,
      source: 'edge',
      severity: item.severity,
      item,
    })),
    ...input.backends.flatMap((b) => backendRows(b, multi, input.now)),
    ...countryRows(input.countries),
    ...providerRows(input.providers),
  ];
  return all.sort((a, b) => RANK[a.severity] - RANK[b.severity] || impact(a) - impact(b));
}

/**
 * Action needed apart from "For later": rows whose action reaches no member
 * yet (an SNI step on a port no fronted node serves). Only `now` is counted,
 * in the heading, the status sentence and a backend's badge. A row moves back
 * by itself once a node behind its port is fronted (namesNeedsYou drops the flag).
 */
export function splitLater<R extends OverviewRow>(rows: readonly R[]): { now: R[]; later: R[] } {
  const now: R[] = [];
  const later: R[] = [];
  for (const r of rows) (r.source !== 'edge' && r.later ? later : now).push(r);
  return { now, later };
}

// --- groups ---------------------------------------------------------------------------------------

/** Rows of one kind and severity, drawn as one line that opens to list them (ActionNeeded). */
export interface OverviewGroup {
  key: string;
  title: string;
  severity: Severity;
  rows: OverviewRow[];
}

/** A row's title: an attention item's heading (its kind's label, or its own), else the row's. */
export function rowTitle(row: OverviewRow): string {
  if (row.source !== 'edge') return row.title;
  if (row.item.kind === 'members_dark') return 'Delivery stopped';
  return attentionHeading(row.item).label;
}

/**
 * Rows of the same kind and severity as one group, in the order their first
 * row comes (keep the impact ranking).
 * Three nodes with the same held replacement read as one line, not three.
 */
export function groupRows(rows: readonly OverviewRow[]): OverviewGroup[] {
  const groups = new Map<string, OverviewGroup>();
  for (const row of rows) {
    const title = rowTitle(row);
    const key = `${row.source === 'edge' ? row.item.kind : row.source}:${row.severity}:${title}`;
    const g = groups.get(key);
    if (g) g.rows.push(row);
    else groups.set(key, { key, title, severity: row.severity, rows: [row] });
  }
  return [...groups.values()];
}

/**
 * Who a group is about, in one line: each node (or country, account, backend)
 * once, the first `max` named and the rest counted.
 */
export function groupSubjects(group: Pick<OverviewGroup, 'rows'>, max = 3): string {
  const names: string[] = [];
  for (const row of group.rows) {
    const name =
      row.source === 'edge'
        ? attentionWho(row.item) || attentionSubject(row.item)
        : (row.chip?.label ?? '');
    if (name && !names.includes(name)) names.push(name);
  }
  if (names.length <= max) return names.join(', ');
  return `${names.slice(0, max).join(', ')} and ${names.length - max} more`;
}

/** Count distinct nodes within this issue, not addresses or transports. */
export function groupScope(group: OverviewGroup): string {
  const nodes = new Set<string>();
  for (const row of group.rows) {
    if (row.source !== 'edge') return groupSubjects(group);
    const { relaySlug, facts } = row.item;
    if (relaySlug) nodes.add(relaySlug);
    else if (typeof facts.node === 'string')
      nodes.add(JSON.stringify([facts.serverSlug, facts.nodeUuid ?? facts.node]));
    else return groupSubjects(group);
  }
  return nodes.size > 1 ? plural(nodes.size, 'affected node') : groupSubjects(group);
}

/** The actionable evidence for a hold or lost delivery lives under Ways in.
 * Preserve all server calls, confirmation prompts and scoped run actions. */
export function evidenceLink(item: AttentionItem) {
  if (item.action === 'protect_node' && !item.relaySlug) {
    // Never open an unscoped setup dialog for a particular node.
    if (!item.facts.nodeUuid || !item.facts.serverSlug)
      return { href: null, label: 'Node reference missing. Reload overview before fronting.' };
    return { href: attentionTarget(item), label: 'Front node' };
  }
  if (!item.relaySlug) return null;
  if (item.kind === 'edge_unreachable' && item.action === 'open_edge' && item.edgeId)
    return { href: attentionTarget(item), label: 'View address' };
  const path = edgesPaths.node(item.relaySlug);
  if (item.action === 'open_node' || item.action === 'open_relay' || item.action === 'open_setup') {
    if (item.kind === 'auto_replace_held' || item.kind === 'members_dark')
      return {
        href: joinSearch(path, 'tab=ways'),
        label: item.kind === 'members_dark' ? 'Check delivery' : 'View hold',
      };
    if (item.action === 'open_node' && !item.facts.nodeUuid)
      return item.kind === 'block_suspected'
        ? { href: joinSearch(path, 'tab=checks'), label: 'View checks' }
        : { href: path, label: 'Open node' };
  }
  return null;
}

export function nextCheck(kind: string): string | null {
  switch (kind) {
    case 'members_dark':
      return 'New configurations unavailable. Check addresses and rendering.';
    case 'auto_replace_held':
      return 'Check for a provider block before resuming.';
    case 'edge_unreachable':
      return 'Compare address checks by country.';
    case 'block_suspected':
      return 'Check where connections fail.';
    case 'node_ready_to_protect':
      return 'Choose where to front each node.';
    default:
      return null;
  }
}

// --- per-source helpers (BackendFeed and the page) -------------------------------------------------

/** Nodes switched on that serve members without being enrolled (no intent by uuid or name). */
export interface HeldMove {
  name: string;
  nodeUuid: string | null;
  /** When the report was held: a newer report is a new row. */
  at: string;
}

/** Enrolled nodes with a reported move waiting for an admin (a retiring node's is moot). */
export function heldMoves(
  intents: readonly {
    name: string;
    nodeUuid: string | null;
    state: string;
    pendingEndpoint: { at: string } | null;
  }[],
): HeldMove[] {
  return intents.flatMap((i) =>
    i.pendingEndpoint && i.state !== 'retiring' && i.state !== 'retired'
      ? [{ name: i.name, nodeUuid: i.nodeUuid, at: i.pendingEndpoint.at }]
      : [],
  );
}

export function unadoptedNodes(
  nodes: readonly { nodeUuid: string; name: string; isDisabled: boolean }[],
  intents: readonly { nodeUuid: string | null; name: string }[],
): string[] {
  return nodes
    .filter(
      (n) => !n.isDisabled && !intents.some((i) => i.nodeUuid === n.nodeUuid || i.name === n.name),
    )
    .map((n) => n.nodeUuid)
    .sort();
}

/**
 * Fronted nodes: origins with an address in use, whatever their warnings (a
 * warning is "at risk" or Action needed, never "not fronted"). An origin being
 * removed, switched off or with nothing in use is not counted.
 */
export function frontedCount(
  origins: readonly { status: { kind: string; published: number } }[],
): number {
  return origins.filter(
    (o) =>
      o.status.published > 0 &&
      o.status.kind !== 'removing' &&
      o.status.kind !== 'off' &&
      o.status.kind !== 'unprotected',
  ).length;
}

/**
 * Oldest valid timestamp in one time domain. Zero means no time is known.
 */
export function oldestRead(times: readonly number[]): number {
  const read = times.filter((t) => Number.isFinite(t) && t > 0);
  return read.length > 0 ? Math.min(...read) : 0;
}
