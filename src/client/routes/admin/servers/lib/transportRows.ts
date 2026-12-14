/**
 * A node's Transports section as rows (pure; unit-tested in transportRows.test.ts).
 * The section answers "how do members reach this node?": its transports are
 * grouped by the mode they serve (the node's own first, then the modes it also
 * serves, then any other), and each row says, in this order, whether members
 * get it (a dot and one sentence), how it is reached (fronted, direct, the
 * encrypted twin, or not reached), the actions on it, and a one-line technical
 * summary. The Hosts and the rest sit behind the row's Details
 * (docs/servers.md "A node's Transports").
 *
 * Which mode a transport serves comes from the backend setup (a mode's own
 * tag, or its twin's), else from its mode group's name, which the setup names
 * after the mode.
 */
import type { ModeShape, NodeIntentView, NodeView } from '../../../../../shared/contracts/servers';
import { tagOfName, transportName } from '@client/lib/transportName';
import { extraModeWords, nodeTwinWords, portChangeable, splitAddresses, type Dot } from './words';

export type NodeTransport = NodeView['transports'][number];

/** The setup facts a row needs about one mode (`ModeSetupView`). */
export interface ModeFacts {
  slug: string;
  name: string;
  shape: ModeShape;
  tag: string;
  twin: { tag: string } | null;
}

/** How members reach a transport. */
export type Reach = 'fronted' | 'direct' | 'twin' | 'none';

export const REACH_WORDS: Record<Reach, string> = {
  fronted: 'Fronted',
  direct: 'Direct',
  twin: 'Encrypted twin',
  none: 'Not reached',
};

export interface TransportRow {
  transport: NodeTransport;
  title: string;
  reach: Reach;
  /** A normal transport needs a group even when it already has an address. */
  unassigned: boolean;
  dot: Dot;
  sentence: string;
  /** Link the sentence to the Addresses section (members get the node's fronts). */
  toAddresses: boolean;
  /** "VLESS · WebSocket · path /ws · port 8443 on the node's front server". */
  tech: string;
  /** Operator fronts members no longer get: a short line on the row, the rest in Details. */
  oldFronts: string | null;
  /** Where "Add an address" goes: on the row, in Details (a fronted mode), or nowhere. */
  addAddress: 'row' | 'details' | null;
  changePort: boolean;
  /** A node of a fronted mode that nothing fronts: the row offers fronting it. */
  frontNode: boolean;
  /** The transport presents SNIs (managed in the SNIs section). */
  snis: boolean;
  /** The twin's or an extra mode's actions live on this row. */
  twin: boolean;
  extraMode: NodeIntentView['extraModes'][number] | null;
}

export interface ModeGroup {
  key: string;
  name: string;
  /** "this node's mode", "also served by this node", or null. */
  role: string | null;
  /** Something about the mode members are affected by (it cannot be picked). */
  warning: string | null;
  rows: TransportRow[];
}

export interface RowsInput {
  node: Pick<NodeView, 'transports' | 'frontKeys' | 'profile'>;
  intent: Pick<NodeIntentView, 'mode' | 'modeEnabled' | 'stage' | 'extraModes' | 'twin'> | null;
  /** The backend's modes (`setup.modes`); null while unknown. */
  modes: readonly ModeFacts[] | null;
  /** An Edges origin fronts this node; null while that is not known. */
  fronted: boolean | null;
  canWrite: boolean;
}

/** The mode a transport serves, and whether it is that mode's twin. */
function modeOf(
  t: NodeTransport,
  modes: readonly ModeFacts[] | null,
  intent: RowsInput['intent'],
): { slug: string; name: string; fronting: ModeShape['fronting'] | null } | null {
  for (const m of modes ?? []) {
    if (m.tag === t.tag || m.twin?.tag === t.tag)
      return { slug: m.slug, name: m.name, fronting: m.shape.fronting };
  }
  const groups = t.modeGroups.map((g) => g.name);
  const byGroup = (modes ?? []).find((m) => groups.includes(m.name));
  if (byGroup) return { slug: byGroup.slug, name: byGroup.name, fronting: byGroup.shape.fronting };
  if (intent && (groups.includes(intent.mode.name) || tagOfName(intent.mode.name) === t.tag))
    return { slug: intent.mode.slug, name: intent.mode.name, fronting: intent.mode.shape.fronting };
  // An extra mode the setup does not list (yet): its slug spells its tag and group name.
  const extra = intent?.extraModes.find(
    (x) => tagOfName(x.slug) === t.tag || groups.some((g) => tagOfName(g) === tagOfName(x.slug)),
  );
  if (extra)
    return {
      slug: extra.slug,
      name: groups.find((g) => tagOfName(g) === tagOfName(extra.slug)) ?? extra.slug,
      fronting: 'direct',
    };
  return null;
}

const NETWORK: Record<string, string> = {
  raw: 'TCP',
  tcp: 'TCP',
  ws: 'WebSocket',
  xhttp: 'XHTTP',
  grpc: 'gRPC',
  httpupgrade: 'HTTPUpgrade',
  hysteria: 'QUIC (UDP)',
};

/** Behind the node's own front server (a loopback listen address). */
export function onLoopback(t: Pick<NodeTransport, 'listen' | 'port'>): boolean {
  return t.port !== null && !portChangeable(t);
}

/** "VLESS · TCP · REALITY · port 443", "Hysteria 2 · QUIC (UDP) · port 443". */
export function techLine(
  t: Pick<
    NodeTransport,
    'protocol' | 'network' | 'security' | 'port' | 'listen' | 'path' | 'encrypted'
  >,
): string {
  const hysteria = t.protocol === 'hysteria';
  const loopback = onLoopback(t);
  const protocol = hysteria
    ? 'Hysteria 2'
    : t.protocol === 'vless'
      ? t.encrypted
        ? 'VLESS Encryption'
        : 'VLESS'
      : t.protocol.toUpperCase();
  const network = hysteria ? 'QUIC (UDP)' : (NETWORK[t.network] ?? t.network.toUpperCase());
  // TLS of a transport behind the node's front server ends at that server (or the CDN).
  const security =
    hysteria || t.security === 'none'
      ? loopback || hysteria
        ? null
        : 'no TLS'
      : t.security === 'reality'
        ? 'REALITY'
        : t.security.toUpperCase();
  const port =
    t.port === null
      ? 'several ports'
      : loopback
        ? `port ${t.port} on the node's front server`
        : `port ${t.port}`;
  return [protocol, network, security, t.path ? `path ${t.path}` : null, port]
    .filter(Boolean)
    .join(' · ');
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** The row's short line about operator fronts (the full hint stays in Details). */
export function oldFrontsLine(
  count: number,
  keys: { stale: number; total: number } | null,
): string {
  const fronts = count === 1 ? '1 old front is' : `${count} old fronts are`;
  const it = count === 1 ? 'it' : 'them';
  if (keys && keys.stale > 0) {
    const n = (x: number) => x.toLocaleString('en-US');
    return `${fronts} left out of subscriptions, but ${n(keys.stale)} of ${n(keys.total)} keys have not fetched since go-live, so their apps still use ${it}.`;
  }
  return `${fronts} left out of subscriptions. Delete ${it} when ${count === 1 ? 'its' : 'their'} traffic stops.`;
}

function row(t: NodeTransport, mode: ReturnType<typeof modeOf>, input: RowsInput): TransportRow {
  const { intent, canWrite } = input;
  const own = !!intent && !!mode && mode.slug === intent.mode.slug;
  const extra = (intent && mode && intent.extraModes.find((x) => x.slug === mode.slug)) ?? null;
  const fronting = mode?.fronting ?? null;
  const frontedMode = !!fronting && fronting !== 'direct';
  const staged = !!intent && own && intent.stage !== 'live';
  const split = splitAddresses(t.addresses);
  const handed = split.members.filter((a) => !a.isDisabled);
  // Addresses that are all turned off reach nobody: the transport is not reached.
  const reach: Reach = t.twin
    ? 'twin'
    : split.owned.length > 0
      ? 'fronted'
      : handed.length > 0
        ? 'direct'
        : 'none';

  const unassigned = !t.twin && !extra && t.modeGroups.length === 0;
  let dot: Dot;
  let sentence: string;
  let toAddresses = false;
  if (t.twin && t.encrypted === false) {
    dot = 'amber';
    sentence =
      'This is the mode’s encrypted twin, but its transport no longer encrypts: it was changed on the backend. FCP stops handing it out.';
  } else if (own && intent && !intent.modeEnabled) {
    // Whatever its addresses, nobody gets a transport of a mode members cannot pick.
    dot = 'amber';
    sentence = 'Members cannot pick this mode right now, so nobody gets it.';
  } else if (t.twin && intent?.twin) {
    ({ dot, sentence } = nodeTwinWords(intent.twin));
  } else if (extra) {
    ({ dot, sentence } = extraModeWords(extra));
  } else if (t.modeGroups.length === 0) {
    dot = 'grey';
    sentence = 'In no mode group, so no member gets it.';
  } else if (reach === 'fronted' || reach === 'twin') {
    toAddresses = true;
    dot = staged ? 'amber' : 'green';
    sentence = staged
      ? "Members will get it through this node's fronts once the node is live."
      : "Members get it through this node's fronts.";
  } else if (reach === 'direct') {
    dot = staged ? 'amber' : 'green';
    sentence = staged
      ? `Members will get ${plural(handed.length, 'address', 'addresses')} of this node once it is live.`
      : `Members get ${plural(handed.length, 'address', 'addresses')} of this node.`;
  } else if (split.members.length > 0 && !(frontedMode && input.fronted === false && own)) {
    dot = 'grey';
    sentence = `Its ${plural(split.members.length, 'address is', 'addresses are')} turned off, so no member gets it.`;
  } else if (frontedMode && input.fronted === false && own) {
    dot = 'amber';
    sentence =
      'Members get nothing from this node yet. Its mode is fronted, so it reaches members once it is fronted, not through an address added by hand.';
  } else {
    dot = frontedMode ? 'amber' : 'grey';
    sentence = 'Members get no address for it yet.';
  }

  const writable = canWrite && !!input.node.profile;
  return {
    transport: t,
    title:
      // A twin edited back to plain on the backend is never called encrypted.
      t.twin && mode
        ? `${mode.name}, ${t.encrypted === false ? 'twin, not encrypted' : 'encrypted'}`
        : transportName(
            t.tag,
            t.modeGroups.map((g) => g.name),
          ),
    reach,
    unassigned,
    dot,
    sentence,
    toAddresses,
    tech: techLine(t),
    oldFronts:
      split.fronts.length > 0 ? oldFrontsLine(split.fronts.length, input.node.frontKeys) : null,
    // A mode's twin rides the node's own addresses (FCP keeps its one address).
    // On a fronted mode an address by hand would give members the node itself,
    // and FCP makes an extra mode's address: either way it is not the row's
    // first action.
    addAddress:
      !canWrite || t.twin ? null : frontedMode || reach === 'fronted' || extra ? 'details' : 'row',
    changePort: writable && portChangeable(t),
    frontNode: !unassigned && own && frontedMode && input.fronted === false && reach === 'none',
    snis: t.security === 'reality' || (t.serverNames?.length ?? 0) > 0,
    twin: t.twin && !!intent?.twin,
    extraMode: extra,
  };
}

/** The node's transports grouped by mode, the node's own first. */
export function transportGroups(input: RowsInput): ModeGroup[] {
  const groups = new Map<string, ModeGroup & { order: number }>();
  const { intent } = input;
  for (const t of input.node.transports) {
    const mode = modeOf(t, input.modes, intent);
    const groupName = t.modeGroups[0]?.name ?? null;
    const key = mode ? `mode:${mode.slug}` : groupName ? `group:${groupName}` : 'none';
    let g = groups.get(key);
    if (!g) {
      const own = !!intent && !!mode && mode.slug === intent.mode.slug;
      const extra = !!intent && !!mode && intent.extraModes.some((x) => x.slug === mode.slug);
      g = {
        key,
        name: mode?.name ?? groupName ?? 'In no mode group',
        role: own ? "this node's mode" : extra ? 'also served by this node' : null,
        warning:
          own && intent && !intent.modeEnabled
            ? 'Members cannot pick this mode right now, so this node reaches nobody.'
            : null,
        rows: [],
        order: own ? 0 : extra ? 1 : key === 'none' ? 3 : 2,
      };
      groups.set(key, g);
    }
    g.rows.push(row(t, mode, input));
  }
  for (const g of groups.values())
    g.rows.sort((a, b) => Number(a.reach === 'twin') - Number(b.reach === 'twin'));
  return [...groups.values()].sort((a, b) => a.order - b.order).map(({ order: _order, ...g }) => g);
}

/**
 * The twin and extra modes whose status and Stop button are on a transport
 * row: the Modes section leaves them out, and keeps what turns one on.
 */
export function shownOnRows(groups: readonly ModeGroup[]): { twin: boolean; extraModes: string[] } {
  const rows = groups.flatMap((g) => g.rows);
  return {
    twin: rows.some((r) => r.twin),
    extraModes: rows.flatMap((r) => (r.extraMode ? [r.extraMode.slug] : [])),
  };
}
