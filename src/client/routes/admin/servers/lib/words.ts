/**
 * Plain-words logic for Admin -> Servers (pure; unit-tested): one dot and one
 * sentence per node, a one-line summary per transport, the instance headline and
 * the things an operator should notice. No em-dashes, no API paths, no bare
 * code words: copy only.
 */
import {
  WIPE_ACK_GRACE_MS,
  type AddressView,
  type TransportView,
  type NodeView,
  type ServerTree,
} from '../../../../../shared/contracts/servers';
import { runNeedStep } from '../../edges/lib/runNeedWords';
import { realCountry } from '../ui/flags';
import { tagOfName, transportName } from '../../../../lib/transportName';

export type Dot = 'green' | 'amber' | 'red' | 'grey';

// A short explanation for compact lists. Keep it on the same candidate as
// its severity so it can never describe a different issue after ranking.
export interface NodeHint {
  label: string;
  next?: string;
  common?: 'profile' | 'transport';
}

export interface NodeWords {
  hint?: NodeHint;
  dot: Dot;
  sentence: string;
}

/**
 * A node's dot and one sentence. `restarting`: an offline reading is its restart
 * (`nodeRestarting`); `neverReached`: the backend has never reached it since it was
 * enrolled (`intentNeverReached`), so offline means a port or an address to check.
 */
export function nodeWords(
  n: Pick<NodeView, 'online' | 'isDisabled' | 'profile' | 'transports' | 'usersOnline'> &
    Partial<Pick<NodeView, 'port'>>,
  opts: { restarting?: boolean; neverReached?: boolean } = {},
): NodeWords {
  if (n.isDisabled)
    return { dot: 'grey', hint: { label: 'Disabled' }, sentence: 'Turned off on the backend.' };
  if (!n.online && opts.neverReached && opts.restarting)
    return {
      dot: 'amber',
      hint: { label: 'Setting up' },
      sentence: 'Being set up by the node role. Back in a moment.',
    };
  if (!n.online && opts.neverReached) {
    const port = n.port ? `port ${n.port}` : "the node's port";
    return {
      dot: 'red',
      hint: {
        label: 'Unreachable',
        next: n.port ? `Check address and port ${n.port}` : 'Check address and port',
      },
      sentence: `The backend cannot reach this node yet. Check that ${port} is open to the backend and that its address is right.`,
    };
  }
  if (!n.profile)
    return {
      dot: 'amber',
      hint: {
        label: 'No config profile',
        next: 'Assign one on the backend',
        common: 'profile',
      },
      sentence: 'No config profile, so it serves nothing.',
    };
  if (n.transports.length === 0)
    return {
      dot: 'amber',
      hint: {
        label: 'No transport',
        next: 'Enable one on the backend',
        common: 'transport',
      },
      sentence: 'Has a profile, but no transport is on.',
    };
  if (!n.online && opts.restarting)
    return {
      dot: 'amber',
      hint: { label: 'Restarting', next: 'Applying changes' },
      sentence: 'Restarting while a change is applied. Back in a moment.',
    };
  if (!n.online)
    return {
      dot: 'red',
      hint: { label: 'Unreachable', next: 'Check address and port' },
      sentence: 'The backend cannot reach this node.',
    };
  const people = n.usersOnline === 1 ? '1 person' : `${n.usersOnline} people`;
  return { dot: 'green', sentence: `Online, ${people} connected.` };
}

const SECURITY_WORDS: Record<string, string> = { reality: 'REALITY', tls: 'TLS', none: 'no TLS' };

/** `VLESS over TCP, REALITY, port 443`. */
export function inboundSummary(
  i: Pick<TransportView, 'protocol' | 'network' | 'security' | 'port'> &
    Partial<Pick<TransportView, 'encrypted'>>,
): string {
  const transport = i.network === 'raw' ? 'TCP' : i.network.toUpperCase();
  const security = SECURITY_WORDS[i.security] ?? i.security;
  const port = i.port === null ? 'several ports' : `port ${i.port}`;
  // Encrypted inside the stream, whatever carries it (a CDN's TLS ends at the CDN).
  const inside = i.encrypted ? 'encrypted inside, ' : '';
  return `${i.protocol.toUpperCase()} over ${transport}, ${inside}${security}, ${port}`;
}

/** `3 server names` / `1 server name` / null when the transport presents none. */
export function serverNamesLabel(i: Pick<TransportView, 'serverNames'>): string | null {
  if (!i.serverNames) return null;
  const n = i.serverNames.length;
  if (n === 0) return 'No server names';
  return n === 1 ? '1 server name' : `${n} server names`;
}

export function ago(ms: number): string {
  const min = Math.round(ms / 60_000);
  if (min < 1) return 'just now';
  if (min < 60) return min === 1 ? '1 minute ago' : `${min} minutes ago`;
  const h = Math.round(min / 60);
  if (h < 48) return h === 1 ? '1 hour ago' : `${h} hours ago`;
  const d = Math.round(h / 24);
  return `${d} days ago`;
}

/** A node's place, in words; no country (empty, null or the backend's `XX`, `realCountry`) is null. */
export function countryLabel(code: string | null | undefined): string | null {
  const cc = realCountry(code);
  if (!cc) return null;
  try {
    return new Intl.DisplayNames(['en'], { type: 'region' }).of(cc) ?? cc;
  } catch {
    return cc;
  }
}

/**
 * The instance in one sentence: how many nodes are up, and how many people are
 * on them. `restarting(n)` says an offline node is down because a change is
 * being applied to it right now (a role run, a profile change the nodes pick
 * up): that is a moment, not an outage, and never turns the headline red.
 */
export function fleetSentence<N extends Pick<NodeView, 'online' | 'isDisabled' | 'usersOnline'>>(
  nodes: readonly N[],
  restarting: (n: N) => boolean = () => false,
): {
  dot: Dot;
  text: string;
} {
  if (nodes.length === 0) return { dot: 'grey', text: 'No nodes on this backend yet.' };
  const on = nodes.filter((n) => !n.isDisabled);
  const online = on.filter((n) => n.online);
  const people = online.reduce((a, n) => a + n.usersOnline, 0);
  const who = people === 1 ? '1 person connected' : `${people} people connected`;
  if (online.length === on.length && on.length > 0)
    return {
      dot: 'green',
      text: `${on.length === 1 ? 'The node is' : `All ${on.length} nodes are`} online, ${who}.`,
    };
  const offline = on.filter((n) => !n.online);
  const unreachable = offline.filter((n) => !restarting(n));
  if (unreachable.length === 0) {
    const back = offline.length === 1 ? '1 node is' : `${offline.length} nodes are`;
    return {
      dot: 'amber',
      text:
        online.length === 0
          ? `${back} restarting while a change is applied. Back in a moment.`
          : `${online.length} of ${on.length} nodes online, ${who}. ${back} restarting while a change is applied.`,
    };
  }
  const restartingCount = offline.length - unreachable.length;
  if (restartingCount === 0) {
    if (online.length === 0) return { dot: 'red', text: 'No node is reachable from the backend.' };
    return {
      dot: 'amber',
      text: `${online.length} of ${on.length} nodes online, ${who}. The backend cannot reach the ${offline.length === 1 ? 'other one' : 'others'}.`,
    };
  }
  return {
    dot: 'amber',
    text: `${online.length} of ${on.length} nodes online, ${who}. ${restartingCount} restarting while a change is applied, and the backend cannot reach ${unreachable.length === 1 ? '1 more' : `${unreachable.length} more`}.`,
  };
}

/** The nodes an open change is waiting on right now (the backend restarts them for it). */
export function nodesBeingChanged(
  ops: readonly { open: boolean; state: string; asyncNodeUuids: readonly string[] }[],
): Set<string> {
  return new Set(
    ops.filter((o) => o.open && o.state === 'waiting_for_nodes').flatMap((o) => o.asyncNodeUuids),
  );
}

/** Stages before the backend first saw the node online (`machine_ready` needs it online). */
const BEFORE_ONLINE = new Set(['registered', 'bootstrap_available', 'machine_applied']);

/**
 * The backend has never reached this node since it was enrolled: it was never
 * live (`staged`; a live node taken down is `unavailable`) and never got to
 * `machine_ready`. Offline then is a closed port or a wrong address, never a restart.
 */
export function intentNeverReached(i: { disposition: string; stage: string }): boolean {
  return i.disposition === 'staged' && BEFORE_ONLINE.has(i.stage);
}

/** A role run reports in at its start; three minutes covers the restart it causes. */
const ROLE_RESTART_MS = 3 * 60_000;
/** A role run's whole lease: a change still waiting on the role past it is not a restart. */
const ROLE_RUN_MS = 20 * 60_000;

/**
 * Whether the node an enrolled intent describes is being changed right now, so
 * an offline reading is its restart: the role reported in within the last
 * three minutes (a run starts with a report); or, on a node the backend has
 * reached before, its activation is running, or the machine settings it was
 * given are not applied yet or a reconcile holds it, while the role's run may
 * still be going (20 minutes since it reported; unbounded when it never has).
 * A node never reached (`intentNeverReached`) only counts the fresh report.
 */
export function intentRestarting(
  i: {
    state: string;
    stage: string;
    disposition: string;
    machineRevision: number;
    appliedRevision: number | null;
    roleSeenAt: string | null;
    run: { state: string } | null;
  },
  now: number,
): boolean {
  const seen = i.roleSeenAt === null ? null : now - Date.parse(i.roleSeenAt);
  if (seen !== null && seen < ROLE_RESTART_MS) return true;
  if (intentNeverReached(i)) return false;
  if (i.run?.state === 'running') return true;
  const waiting =
    i.state === 'pending' || (i.appliedRevision !== null && i.appliedRevision < i.machineRevision);
  return waiting && (seen === null || seen < ROLE_RUN_MS);
}

/**
 * An offline node's reading is its restart: an open change waits on it
 * (`nodesBeingChanged`) or its intent says so (`intentRestarting`). A change never
 * makes a node the backend has never reached read as restarting: it waits for nothing.
 */
export function nodeRestarting(
  intent: Parameters<typeof intentRestarting>[0] | null,
  beingChanged: boolean,
  now: number,
): boolean {
  if (intent && intentNeverReached(intent)) return intentRestarting(intent, now);
  return beingChanged || (!!intent && intentRestarting(intent, now));
}

export interface AttentionRow {
  /** Stable key for lists. */
  key: string;
  condition?: unknown;
  text: string;
  /** Where the row leads; absent = the text is the whole point. */
  nodeUuid?: string;
}

/**
 * What needs an operator, in one line each: a stored key that does not match,
 * addresses pointing at nothing, a profile edited elsewhere. Everything else is
 * a quiet note (`quietNotes`), not a call to action.
 */
export function needsYou(
  tree: Pick<ServerTree, 'nodes' | 'unattached' | 'profiles'>,
): AttentionRow[] {
  const out: AttentionRow[] = [];
  for (const n of tree.nodes)
    for (const i of n.transports)
      if (i.realityPublicKeyMismatch)
        out.push({
          key: `key:${n.nodeUuid}:${i.tag}`,
          condition: [i.transportUuid, n.profile?.changedAt, i.realityPublicKey],
          text: `The stored public key for ${i.tag} on ${n.name} does not match its private key. Members given it cannot connect.`,
          nodeUuid: n.nodeUuid,
        });
  for (const p of tree.profiles)
    if (p.foreignEditAt)
      out.push({
        key: `edit:${p.profileUuid}`,
        condition: p.foreignEditAt,
        text: `${p.name} was edited on the backend, so this page may be out of date. Check it, then press Seen it. Until then, any node FCP manages on it closes for maintenance at its next check.`,
      });
  if (tree.unattached.addresses.length > 0)
    out.push({
      key: 'unattached-addresses',
      condition: [...tree.unattached.addresses].sort(),
      text: `${list(tree.unattached.addresses)} ${tree.unattached.addresses.length === 1 ? 'points' : 'point'} at a transport no node serves. People given ${tree.unattached.addresses.length === 1 ? 'it' : 'them'} cannot connect.`,
    });
  return out;
}

/**
 * Leftovers worth knowing, grouped so one unused transport on three nodes is one
 * line, not six. Nothing here is broken.
 */
export function quietNotes(tree: Pick<ServerTree, 'nodes' | 'unattached'>): string[] {
  const out: string[] = [];
  // tag -> the nodes on which it has nobody to serve (no address, or no group).
  const unused = new Map<
    string,
    { nodes: string[]; noAddress: boolean; noGroup: boolean; groups: string[] }
  >();
  for (const n of tree.nodes)
    for (const i of n.transports) {
      const noAddress = !reachesMembers(i.addresses);
      const noGroup = i.modeGroups.length === 0;
      if (!noAddress && !noGroup) continue;
      const at = unused.get(i.tag) ?? { nodes: [], noAddress: false, noGroup: false, groups: [] };
      at.nodes.push(n.name);
      at.groups.push(...i.modeGroups.map((g) => g.name));
      at.noAddress ||= noAddress;
      at.noGroup ||= noGroup;
      unused.set(i.tag, at);
    }
  for (const [tag, u] of unused) {
    const why =
      u.noAddress && u.noGroup
        ? 'no address and no mode group'
        : u.noAddress
          ? 'no address for members'
          : 'in no mode group';
    const where =
      u.nodes.length === tree.nodes.length && tree.nodes.length > 1
        ? 'every node'
        : u.nodes.length === 1
          ? u.nodes[0]!
          : `${u.nodes.length} nodes`;
    // Named by its mode (FREEDOM_REALITY is Freedom-Reality), never its tag.
    out.push(`${transportName(tag, u.groups)} is unused on ${where}: ${why}.`);
  }
  if (tree.unattached.profiles.length > 0)
    out.push(`No node runs ${list(tree.unattached.profiles)}.`);
  return out;
}

/** The notes of one node only, for its page. */
export function nodeNotes(n: Pick<NodeView, 'transports'>): string[] {
  const out: string[] = [];
  for (const i of n.transports) {
    const noAddress = !reachesMembers(i.addresses);
    // Named by its mode, never its tag (the tag shows on Advanced only).
    const name = transportName(
      i.tag,
      i.modeGroups.map((g) => g.name),
    );
    if (noAddress && i.modeGroups.length === 0)
      out.push(`${name} has no address for members and is in no mode group.`);
    else if (noAddress) out.push(`${name} has no address for members.`);
    else if (i.modeGroups.length === 0)
      out.push(`${name} is in no mode group, so no key can use it.`);
  }
  return out;
}

/**
 * A transport's addresses on one node, in order:
 *   members  made by hand, and members get them as they stand
 *   fronts   the operator's own fronts (a load balancer made by hand) that
 *            members no longer get because the node is bound to its edges
 *   owned    the Host FCP keeps for a fronted transport. Not an address a
 *            member gets as it stands, and not edited by hand: members get one
 *            of the node's pool addresses instead (`frontedAddressWords`).
 */
export function splitAddresses<
  A extends Pick<AddressView, 'operatorFront'> & Partial<Pick<AddressView, 'fcpOwned'>>,
>(addresses: readonly A[]): { members: A[]; fronts: A[]; owned: A[] } {
  return {
    members: addresses.filter((a) => !a.operatorFront && !a.fcpOwned),
    fronts: addresses.filter((a) => a.operatorFront),
    owned: addresses.filter((a) => !a.operatorFront && !!a.fcpOwned),
  };
}

/** Whether members get any address on a transport: one made by hand, or the node's own through FCP. */
function reachesMembers(addresses: Parameters<typeof splitAddresses>[0]): boolean {
  const split = splitAddresses(addresses);
  return split.members.length + split.owned.length > 0;
}

/** One piece of a line: plain words, or a link to a section of the page or to the SNI list. */
export interface LinePart {
  text: string;
  to?: 'addresses' | 'snis' | 'list';
}

/**
 * What members get on a transport FCP fronts, said in place of the Host FCP
 * keeps for it (`splitAddresses().owned`): one of the node's addresses (the
 * Addresses section) and, on REALITY, an SNI. `list` says where the SNI comes
 * from: the SNI list that manages the transport, `null` when none does (its
 * SNIs are set by hand), or `'unknown'` while that has not been read or the
 * read failed. Unknown is never said as "set by hand": the line then names the
 * transport's SNIs only, and the SNIs section says what could not be read.
 * Reads under "Addresses members get" and under "... will get once live".
 */
export function frontedAddressWords(o: {
  reality: boolean;
  list: { label: string } | null | 'unknown';
  /** The transport is the mode's encrypted twin: the same addresses, encrypted inside. */
  twin?: boolean;
  /**
   * Whether the twin's transport runs the encryption, as last observed. A twin
   * someone edited back to plain on the backend is never called encrypted.
   */
  encrypted?: boolean;
}): LinePart[] {
  const addresses: LinePart = { text: "this node's addresses", to: 'addresses' };
  if (o.twin)
    return o.encrypted === false
      ? [
          { text: 'One of ' },
          addresses,
          {
            text: '. This is the mode’s encrypted twin, but its transport no longer encrypts: it was changed on the backend. FCP stops handing it out.',
          },
        ]
      : [
          { text: 'One of ' },
          addresses,
          { text: ', encrypted inside the connection. Only through fronts it was checked on.' },
        ];
  if (!o.reality) return [{ text: 'One of ' }, addresses, { text: '.' }];
  const sni: LinePart[] =
    o.list === 'unknown'
      ? [{ text: ', with one of ' }, { text: 'its SNIs', to: 'snis' }]
      : o.list
        ? [{ text: ', with an SNI from the SNI list ' }, { text: o.list.label, to: 'list' }]
        : [{ text: ', with one of ' }, { text: 'the SNIs set on it by hand', to: 'snis' }];
  return [{ text: 'One of ' }, addresses, ...sni, { text: '.' }];
}

/**
 * The line under a node's own fronts on its page (`splitAddresses`). `keys`:
 * how many of the node's keys had not fetched since it went live when last
 * counted (`NodeView.frontKeys`), whose apps still use the fronts.
 */
export function frontsHint(
  count: number,
  keys: { stale: number; total: number } | null = null,
): string {
  const one = count === 1;
  const it = one ? 'this front' : 'these fronts';
  // A key counts once any app on it fetched: a zero is no proof that no app
  // still uses the fronts, so the traffic check stays.
  if (keys && keys.stale === 0)
    return `Members now get this node's new addresses, and every key on it has fetched since go-live. An app sharing a key, or reading the backend's own subscription address, may still use ${it}. When ${one ? 'its' : 'their'} traffic stops, delete ${it} at the provider and ${one ? 'its address' : 'their addresses'} here.`;
  const holding =
    keys && keys.stale > 0
      ? ` ${keysHolding(keys)} not fetched since go-live, so their apps still use ${it} until updated.`
      : '';
  return one
    ? `Members now get this node's new addresses.${holding} When its traffic stops, delete this front at the provider and its address here.`
    : `Members now get this node's new addresses.${holding} When their traffic stops, delete these fronts at the provider and their addresses here.`;
}

/** "1 of its 3 keys has" / "40 of its 2,050 keys have". */
function keysHolding(keys: { stale: number; total: number }): string {
  const n = (x: number) => x.toLocaleString('en-US');
  return `${n(keys.stale)} of its ${n(keys.total)} ${keys.total === 1 ? 'key' : 'keys'} ${keys.stale === 1 ? 'has' : 'have'}`;
}

function list(names: readonly string[]): string {
  if (names.length <= 3) return names.join(', ');
  return `${names.slice(0, 3).join(', ')} and ${names.length - 3} more`;
}

/** One line for a toast when a server call failed, from its error code. */
const ERROR_WORDS: Record<string, string> = {
  'backend.panel_read_failed':
    'The backend could not be read. Check the address and the API token of this server.',
  'servers.unsupported_backend': 'This kind of server has nothing to show here.',
  'rate_limit.exceeded': 'That was a lot at once. Wait a minute and try again.',
  not_found: 'That no longer exists. Refresh and look again.',
  validation: 'Something in the form is not valid. Check the fields and try again.',
  conflict: 'That is already settled. Refresh and look again.',
  // Before anything is sent.
  'servers.manage_disabled': 'Changing backends from here is turned off. Turn it on below first.',
  'servers.not_set_up': 'Set up this backend first. Until then nothing on it is changed from here.',
  'servers.op_running': 'Another change to this is still running. Wait for it to finish.',
  'servers.op_uncertain':
    'An earlier change to this has an unknown outcome. Settle it under Recent changes first.',
  'servers.relay_setup_running':
    "A node's fronting setup is using this right now. Try again when it is done.",
  'servers.tombstoned': 'This was removed on purpose. Tick "bring it back" to create it again.',
  'servers.exists': 'This already exists on the backend.',
  // Addresses and mode groups.
  'servers.host_edge_owned':
    "This address belongs to a fronted node. Change it on that node's page.",
  'servers.relay_remark': "That name ending is kept for FCP's own nodes. Pick another name.",
  'servers.unknown_inbound': 'That transport is not on this backend. Refresh and pick again.',
  'servers.duplicate_object': 'The backend has more than one of these. Remove the extra one there.',
  'servers.squad_in_placement':
    'New keys are issued into this group. Take it out of the connection mode first.',
  'servers.squad_has_members': 'This group still has members. Move them first.',
  'servers.squad_name_taken': 'A group with that name already exists.',
  // Nodes.
  'servers.node_name_taken': 'A node has, or had, that name. Pick another one.',
  'servers.node_relay_origin':
    'This node is fronted, so its address, port and transports change with its fronting. It is not turned off or removed here.',
  'servers.node_rename_separate': 'A node is renamed on its own. Use Rename.',
  'servers.node_rename_running': 'This node is being renamed. Wait for that to finish.',
  'servers.node_rename_not_running': 'That rename is not running any more.',
  'servers.rename_host_refused':
    'The backend refused to rename one of its addresses. Fix what it refused, then press Retry.',
  'servers.node_rename_foreign_hosts':
    'Hosts you named yourself carry this node, from a node set up by hand or from adoption. FCP does not change their remarks, so it cannot rename the node.',
  'servers.node_name_origin':
    "This node's name is used as a DNS label. Use only lower-case letters, digits and dashes.",
  'servers.node_name_too_long':
    'That name makes a Host remark too long for the backend. Pick a shorter name.',
  'servers.node_still_on': 'Turn the node off first, and wait for that to finish.',
  'servers.node_off': 'This node is turned off.',
  'servers.already': 'It is already in that state.',
  // Profile edits.
  'servers.profile_changed':
    'The profile changed on the backend since the preview. Preview again before applying.',
  'servers.nothing_to_change': 'The backend already had exactly this, so nothing was sent.',
  'servers.name_in_use':
    'Members still get one of the SNIs being removed. Retire it on the node first.',
  'servers.inbound_sni_managed':
    "An SNI list manages this transport's SNIs. Change them under Advanced, Server names.",
  'servers.not_reality': 'That transport does not use REALITY.',
  'servers.too_many_names': 'That is more server names than one transport may carry.',
  'servers.not_admitted': 'The change was not sent. Nothing on the backend changed.',
  // Ports and new transports.
  'servers.port_loopback':
    "This transport listens on loopback behind the node's proxy. Its port is not changed here.",
  'servers.port_not_single':
    'This transport listens on more than one port. Only a single port is changed here.',
  'servers.port_edge_bound':
    'A fronted address forwards to this transport at its port. Remove that fronting before moving it.',
  'servers.port_taken': 'A node on this transport already uses that port. Pick another one.',
  'servers.port_change_staged':
    "A port change waits until every node's firewall lets the new port in. Use Change port.",
  'servers.port_change_waiting':
    'A port change of this profile is still waiting. Finish or cancel it first.',
  'servers.port_change_not_waiting': 'That port change is not waiting any more.',
  'servers.firewall_unconfirmed':
    'Not every node has confirmed that its firewall lets the new port in.',
  'servers.firewall_role_confirms':
    'The node role confirms this node once it opens the port. Run the role on it.',
  'servers.tag_taken':
    'A transport with that name already exists on this backend. Pick another name.',
  'servers.template_invalid': 'The transport template does not fit. Check the fields.',
  'servers.router_invalid': "The port's router change does not fit. Reload and try again.",
  'servers.router_refused':
    'The profile cannot carry the router: something on it already uses its names, its port or its routing.',
  'servers.profile_malformed': 'The profile on the backend is not in a shape this can edit safely.',
  'servers.inbound_uuid_changed':
    'The backend replaced a transport while this was applied. Look at the backend before anything else.',
  // Settling.
  'servers.recovery_incomplete': 'Every condition has to hold before this can be released.',
  'servers.panel_refused': 'The backend refused it. Nothing was changed.',
  'servers.outcome_unknown':
    'The backend did not answer clearly. It is not known whether this happened.',
  // Setting up a backend.
  'servers.setup_running': 'The backend is being set up right now. Wait for it to finish.',
  'servers.setup_failed': 'Setting up stopped on an error. Look at the backend, then try again.',
  'servers.adopt_required':
    'This backend already has nodes or addresses. Adopt it (typed) to make FCP its writer.',
  // Changing the setup of a backend FCP writes.
  'servers.setup_profile_kept': 'Its nodes run this profile. Keep the profile name as it is.',
  'servers.setup_mode_kept': 'A set-up mode cannot change. Add a new mode instead.',
  'servers.adopt_group_narrows':
    "A mode's group also gives its members another transport, which setting up would remove. Take that transport out of the group or move those members, then set up again.",
  'servers.setup_mode_drifted':
    "A mode's group was edited on the backend and no longer carries exactly its transport. Check it under Mode groups, then change the setup.",
  'servers.setup_transport_missing':
    "The profile has no transport for the new mode yet. Use Add a transport on a node's page, named after the group in capitals, then add the mode.",
  'servers.origin_zone_in_use':
    'WebSocket nodes that are live or fronted have node hostnames in this zone. Keep it, on this or another account, or retire those nodes first.',
  'servers.origin_account_unusable':
    'Node hostnames need a DNS account that is on. Turn it on under Providers, or pick another account.',
  'servers.origin_zone_required':
    'This account reaches several zones. Pick the one for node hostnames.',
  'servers.origin_zone_unknown':
    'That zone is not one this account reaches. Refresh its zones, then pick it again.',
  'servers.origin_zone_inactive':
    'That zone is not active at its provider yet. Finish setting it up there, or pick another zone.',
  'servers.modes_invalid': 'The modes are not usable. Check their names and shapes.',
  'servers.unsupported_transport': 'This backend type cannot serve a UDP (Hysteria) transport.',
  'servers.extra_mode_present': 'The node already serves that mode.',
  'servers.twin_unsupported': 'Only a WebSocket mode behind a CDN takes an encrypted twin.',
  'servers.twin_present': 'This mode already has an encrypted twin. Take it away first.',
  'servers.twin_absent': 'This mode has no encrypted twin.',
  'servers.twin_transport_unknown':
    'That transport is not on this backend’s profile. Refresh, then try again.',
  'servers.twin_transport_taken': 'That transport already belongs to a mode.',
  'servers.twin_not_websocket':
    'The twin has to be a loopback WebSocket transport like the mode’s own.',
  'servers.twin_not_encrypted':
    'That transport does not encrypt inside the connection. Add one with that option ticked.',
  'servers.twin_encryption_unreadable':
    'FCP cannot read that transport’s encryption on the profile. Refresh, then try again.',
  'servers.twin_encryption_unsupported':
    'FCP cannot check a transport with that kind of encryption (the random appearance, or several keys).',
  'servers.twin_same_route':
    'The twin needs a port and a path of its own. The node’s front server tells the two apart by them.',
  'servers.twin_in_use': 'A node still serves the encrypted twin. Turn it off there first.',
  'servers.route_still_served':
    'A node’s front server still routes that port or path from an earlier role run. Run the node role there first.',
  'servers.twin_already_served':
    'A node or an address already uses that transport. Take it off there first: a twin is checked before members get it.',
  'servers.node_twin_present': 'The node already serves the encrypted twin.',
  'servers.node_twin_absent': 'The node does not serve the encrypted twin.',
  'servers.node_twin_no_front':
    'FCP runs no front for this node’s own transport yet. Put the node behind a front first.',
  'servers.node_twin_not_rendered':
    'This node’s members are not served through its fronts yet. Take the node live behind them first.',
  'servers.twin_listen':
    'The twin has to listen on 127.0.0.1. The node’s front server sends its routes there.',
  'servers.node_twin_remark_long':
    'The node’s name is too long for the twin’s address. Rename the node to something shorter.',
  'servers.node_twin_transport_off':
    'The twin’s transport is not on for this node yet. It is turned on with the node’s next look.',
  'servers.node_twin_front_busy':
    'The node’s fronts are being changed. The twin is looked at again when that is done.',
  'servers.node_twin_drifted':
    'The twin’s key, port or path changed. Every front is checked again before members get it.',
  'servers.node_twin_check_failed':
    'No front carried the twin. Check the node’s front server routes the twin’s path to its port.',
  'servers.node_twin_close_failed':
    'The twin’s address could not be turned off. It is tried again.',
  'servers.node_twin_failed': 'The twin could not be looked at. It is tried again.',
  'servers.extra_mode_unsupported':
    'Only a direct Hysteria 2 transport can be served beside a node’s own mode.',
  'servers.extra_mode_node_not_direct':
    'Only a node members reach at its own address can serve it.',
  'servers.extra_mode_fallback_missing': 'That mode’s backup is not the mode this node serves.',
  'servers.extra_mode_certificate':
    'FCP cannot read that transport’s certificate on the profile. Refresh, then try again.',
  'servers.extra_mode_name_collision':
    'The Hysteria SNI is also one of the node’s REALITY SNIs. Give it its own.',
  'servers.extra_mode_transport_off':
    'The node does not run the transport yet. It turns on at the node’s next check.',
  'servers.extra_mode_drifted':
    'Its certificate, SNI, port or address changed since the check. It is checked again before members get it.',
  'servers.extra_mode_failed': 'Turning it on stopped. It is tried again shortly.',
  'servers.extra_mode_loading':
    'The node was restarted to load the transport. It is checked in a few seconds.',
  'servers.extra_mode_restart_failed':
    'The backend did not take the restart that loads the transport. It is tried again shortly.',
  'servers.extra_mode_client_failed':
    'A real client could not connect through it. Check that the port is open on the node and at the provider. It is tried again shortly.',
  'servers.extra_mode_port_moved':
    'Its transport moved to another port. The node’s firewall must let the new one in first.',
  'servers.extra_mode_close_failed':
    'The backend did not turn its address off. It is tried again shortly.',
  'servers.mode_unknown':
    'No such connection mode exists yet, or this backend is not set up for it. Add it under Connection modes first.',
  'servers.mode_bundle':
    'Automatic is made of other modes and is never set up on a backend. Set up the modes it includes.',
  'servers.family_missing': 'A REALITY mode uses an SNI list that does not exist or is off.',
  'servers.family_empty':
    'That SNI list has no usable SNI yet. Add SNIs and let them pass their check first.',
  'servers.family_target_mismatch':
    'The backend forwards this mode to a different site than its SNI list checks. Pick the matching SNI list, or change the site in the profile.',
  'servers.family_unbound': 'The mode is not bound to its SNI list yet. Set up the backend again.',
  'servers.family_bound_elsewhere':
    "Another SNI list already manages this mode's transport. Unbind it under Advanced, Server names, or pick that SNI list here.",
  // Adopting a node that already serves members.
  'servers.node_exists': 'This node is already enrolled.',
  'servers.node_not_on_mode':
    'The node does not run that mode on this backend. Pick the mode whose transport it serves.',
  // A shared change (a profile edit) that reaches nodes FCP does not manage.
  'servers.unmanaged_nodes_affected':
    'Nodes FCP does not manage run this profile too. Choose to hold them closed or acknowledge that they change in place.',
  'servers.obligation_unresolved':
    'A call to the backend or the DNS provider did not answer clearly. It is looked at again shortly.',
  'servers.observe_lag': 'The backend does not show it yet. It is looked at again shortly.',
  'servers.profile_incompatible':
    'A profile with this name exists but is not the shape nodes need. Rename it on the backend or pick another name.',
  'servers.privacy_drifted': 'The profile logs more than it may. Harden it from the backend page.',
  'servers.placement_skipped':
    'A connection mode this backend feeds does not exist, so its group is not bound.',
  'servers.template_drifted':
    'A subscription template on the backend is not what it should be, and could not be set.',
  // Enrolling a node.
  'servers.contract_version': 'The node role is too old for this backend. Update the role.',
  'servers.panel_not_set_up': 'Set up this backend first.',
  'servers.node_retiring': 'This node is being retired.',
  'servers.no_pending_endpoint': 'No new address is waiting for this node.',
  'servers.endpoint_changed': 'The node reported another address since. Look at it again.',
  'servers.not_retiring': 'This node is not being retired.',
  'servers.retirement_stage': 'The node is not at that point of its retirement.',
  'servers.node_adopted':
    'This node was adopted as it was. The node role does not run its machine.',
  'servers.takeover_mismatch':
    'The node role ran on a machine that does not match this node. Run the command shown on the node page.',
  'servers.node_not_adopted': 'The node role already runs this machine.',
  'servers.takeover_not_pending': 'This node is not waiting for the node role.',
  'servers.adopt_addresses_missing':
    "No address on this node's transport carries its name or address. Tick the addresses members use for it.",
  'servers.adopt_address_unknown':
    'An address you ticked is turned off, not on that transport any more, or another node has it. Refresh and pick again.',
  'servers.adopt_mode_mismatch':
    "This node's members reach it on another transport. Adopt it as that transport's mode. If there is none, add it with Change setup first.",
  'servers.mode_change_needs_admin':
    'A node keeps its mode. Change it from here, then run the role again.',
  'servers.node_exists_unowned':
    'The backend already has this node or address. Adopt it here before the role enrolls it.',
  'servers.origin_label_invalid': 'The name cannot be made into a DNS label.',
  'servers.registration_boundary': 'This token may not act for that node.',
  'servers.token_not_renewable': 'Only a token for this one node renews itself.',
  'servers.token_replaced': 'A newer token replaced this one: use that.',
  'servers.revision_stale': 'The machine settings changed. Run the role again.',
  'servers.revision_unknown': 'That machine revision was never handed out.',
  'servers.reconcile_failed': 'The node could not be reconciled with the backend.',
  'servers.address_remark_collision':
    'Two SNIs of this node would get the same address name. Remove one from the SNI list, then run the role again.',
  'servers.maintenance_required':
    'This change rewrites the running path. Start it as maintenance. The node stays closed until approved again.',
  'servers.maintenance_open': 'A maintenance transition is open on this node.',
  // Machine readiness.
  'servers.config_moved': 'The profile changed under this node. It is checked again.',
  'servers.foreign_profile_edit': 'The profile was edited outside FCP. See it, then try again.',
  'servers.node_offline': 'The node is not connected to the backend.',
  'servers.resolver_not_ready':
    "This backend sends DNS to each node's own resolver, and this node has not reported it ready. Run the role on it again.",
  'servers.origin_hostname_missing':
    'This fronted node has no node hostname yet. Give the backend a zone for them with Change setup, or set a hostname under Settings.',
  'servers.adopt_origin_name_required':
    'A WebSocket node needs the node hostname its CDN fronts dial. Fill it in, then adopt.',
  'servers.origin_name_in_use':
    'Another node of this backend already has this node hostname. Each node needs its own.',
  'servers.origin_name_taken':
    'Another DNS record already uses this node hostname. Free it in the zone, then try again.',
  'servers.origin_not_resolving': 'The node hostname does not resolve to the node yet.',
  'servers.origin_certificate':
    'The node does not present a valid certificate for its node hostname yet.',
  'servers.ingress_path': 'The WebSocket path is not proxied to the transport.',
  'servers.ingress_host_header': 'The node does not answer a foreign Host header.',
  // Activation.
  'servers.machine_not_ready': 'The machine is not ready yet.',
  'servers.direct_unconfirmed': "FCP's app check has not passed yet.",
  'servers.app_check_first': "Wait for FCP's app check. It tests the node with real apps.",
  'servers.app_check_running': "FCP's app check is still running.",
  'servers.app_check_failed': "FCP's app check failed. Fix the node, then check again.",
  'servers.app_check_done': "FCP's app check already answered for what the node serves now.",
  'servers.confirmation_stale':
    'What you tested is not what the node serves now. Build a new test link.',
  'servers.credential_unavailable': 'No test credential could be made on the backend.',
  'servers.inbound_missing': 'The REALITY transport is gone from the profile.',
  'servers.stage': 'The node is not at the point where this can be done.',
  'servers.review_stale': 'The review changed since you read it. Read it again.',
  'servers.host_missing': 'The node has no address to enable.',
  'servers.rehearsal_failed':
    'The subscriptions the backend served did not carry this node as expected. Nothing was released.',
  'servers.rehearsal_missing': 'The rehearsal has not run.',
  'servers.activation_failed': 'Activation stopped on an error.',
  'servers.run_superseded': 'A newer approval replaced this one.',
  'servers.run_not_running': 'This activation is not running.',
  'servers.revision_moved': 'Something changed since the approval. Review and approve again.',
  'servers.delivery_changed':
    'An address members would keep changed since the last check. It is checked again, then goes live.',
  'servers.node_not_approved':
    'The node is waiting for your approval to go live. Approve it in its fronting progress.',
  'servers.standbys_missing': 'Front this node first. Its new addresses come from its fronting.',
  'servers.standbys_unverified':
    "Some addresses of this node have no current test. Test each one in its fronting progress or on the node's page.",
  'servers.credential_unresolved':
    'A test credential of this node has an unknown outcome on the backend. Look at its users.',
  'servers.delete_not_applied': 'A DNS record of the node was not removed. It is tried again.',
  'servers.create_not_observed': 'A DNS record of the node was not created. It is tried again.',
  // Retirement.
  'servers.relay_draining': 'Its fronts are still being taken down.',
  'servers.credentials_pending': 'Its test credentials are still being removed from the backend.',
  'servers.donations_pending': 'Its donated configs are still being withdrawn.',
  'servers.retirement_failed': 'Retiring stopped on an error. It is tried again shortly.',
  // The retirement's own backend write, sent and not yet seen done (nothing else holds it).
  'servers.retire_address_unconfirmed':
    'Waiting for the backend to confirm its addresses are gone.',
  'servers.retire_row_unconfirmed': 'Waiting for the backend to confirm the node is removed.',
  'servers.wipe_not_due':
    'The node role may still report the wipe, so confirm it once this step has waited 30 minutes.',
  'servers.migration_not_built':
    'Moving members to another node is not available yet. Choose to keep them dark.',
};
// --- the bootstrap contract: enrolled nodes and their ladder -----------------------------------
// (stageWords / setupWords / shapeWords; tested in words.test.ts)

/** "REALITY, direct" / "WebSocket, fronted": a mode's shape in words. */
export function shapeWords(s: { transport: string; fronting: string }): string {
  const transport =
    s.transport === 'ws'
      ? 'WebSocket'
      : s.transport === 'xhttp-reality'
        ? 'XHTTP + REALITY'
        : s.transport === 'hysteria'
          ? 'Hysteria 2 (UDP)'
          : 'REALITY';
  const fronting = s.fronting === 'direct' ? 'direct' : 'fronted';
  return `${transport}, ${fronting}`;
}

/** The open guided setup run protecting a fronted node, as `NodeIntentView.protection` carries it. */
export interface ProtectionLike {
  state: string;
  need: string | null;
}

/**
 * One sentence and a dot for where an enrolled node is on its way to members.
 * A fronted node (`mode.shape.fronting` not direct) goes live through its
 * protection in Edges: Start, try each address, approve go-live.
 */
export function stageWords(i: {
  stage: string;
  disposition: string;
  state: string;
  code: string | null;
  maintenance: boolean;
  retirement: { stage: string } | null;
  mode?: { shape: { fronting: string } };
  protection?: ProtectionLike | null;
}): NodeWords {
  if (i.retirement) {
    const s = i.retirement.stage;
    // A role's request leaves the node serving until the admin decides.
    if (s === 'needs_admin')
      return i.disposition === 'retiring'
        ? {
            dot: 'amber',
            hint: { label: 'Retiring', next: 'Confirm retirement' },
            sentence: 'Retiring. Waiting for you to confirm the retirement.',
          }
        : {
            dot: 'amber',
            hint: { label: 'Retirement requested', next: 'Review before retiring' },
            sentence: 'The node role asked to retire it. It serves members until you decide.',
          };
    if (s === 'ready_to_wipe')
      return {
        dot: 'grey',
        hint: { label: 'Awaiting wipe' },
        sentence: 'Retired here. Waiting for the machine to be wiped.',
      };
    if (s === 'retired') return { dot: 'grey', sentence: 'Retired.' };
    return { dot: 'grey', sentence: 'Retiring. Members no longer get it.' };
  }
  if (i.maintenance)
    return {
      dot: 'amber',
      hint: { label: 'Maintenance', next: 'Approve again when finished' },
      sentence: 'Closed for maintenance. Finish it, then approve again.',
    };
  if (i.state === 'blocked')
    return {
      dot: 'red',
      hint: { label: 'Stopped', next: serverErrorWords(i.code) },
      sentence: `Stopped: ${serverErrorWords(i.code)}`,
    };
  const fronted = !!i.mode && i.mode.shape.fronting !== 'direct';
  // Once approved (activating) the run's parked need is stale for a moment: the stage speaks.
  const p = fronted && i.stage !== 'activating' ? (i.protection ?? null) : null;
  if (p?.state === 'needs_you') {
    if (p.need === 'node_not_approved')
      return {
        dot: 'amber',
        hint: { label: 'Approval needed', next: 'Review the tested addresses' },
        sentence:
          i.stage === 'live'
            ? 'Live. Its new addresses are tested and wait for you to approve go-live.'
            : 'Tested. Waiting for you to approve go-live.',
      };
    // What the run waits for, as what to do: never only that something waits.
    return {
      dot: 'amber',
      hint: { label: 'Setup paused', next: runNeedStep(p.need) },
      sentence:
        i.stage === 'live'
          ? `Live. Its fronting is waiting. ${runNeedStep(p.need)}`
          : `Being fronted. ${runNeedStep(p.need)}`,
    };
  }
  if (p && i.stage !== 'live') return { dot: 'amber', sentence: 'Being fronted.' };
  switch (i.stage) {
    case 'registered':
      return {
        dot: 'grey',
        hint: { label: 'Waiting for setup' },
        sentence: 'Enrolled. Waiting for the role to fetch its configuration.',
      };
    case 'bootstrap_available':
      return {
        dot: 'grey',
        hint: { label: 'Applying configuration' },
        sentence: 'Configuration served. Waiting for the role to apply it.',
      };
    case 'machine_applied':
      return {
        dot: 'amber',
        hint: { label: 'Checking machine' },
        sentence: 'The role applied it. Checking the machine.',
      };
    case 'machine_ready':
      return fronted
        ? {
            dot: 'amber',
            hint: { label: 'Ready', next: 'Set up fronting' },
            sentence: 'The machine is ready. Front it to go live.',
          }
        : {
            dot: 'amber',
            hint: { label: 'Testing apps' },
            sentence: 'The machine is ready. FCP is testing it with real apps.',
          };
    case 'candidates_verified':
      return fronted
        ? {
            dot: 'amber',
            hint: { label: 'Approval needed', next: 'Review the tested addresses' },
            sentence: 'Its addresses are tested. Approve go-live in its fronting progress.',
          }
        : {
            dot: 'amber',
            hint: { label: 'Approval needed', next: 'Review before going live' },
            sentence: 'Tested. Review and approve to release it to members.',
          };
    case 'awaiting_approval':
      return fronted
        ? {
            dot: 'amber',
            hint: { label: 'Approval needed', next: 'Review fronting progress' },
            sentence: 'Waiting for you to approve go-live in its fronting progress.',
          }
        : {
            dot: 'amber',
            hint: { label: 'Approval needed', next: 'Review before going live' },
            sentence: 'Waiting for your approval.',
          };
    case 'activating':
      return {
        dot: 'amber',
        hint: { label: 'Going live' },
        sentence: 'Releasing to members. Nobody sees it until this finishes.',
      };
    case 'live':
      return i.disposition === 'live'
        ? { dot: 'green', sentence: 'Live for members.' }
        : {
            dot: 'amber',
            hint: { label: 'Not serving members' },
            sentence: 'Approved, but not served right now.',
          };
    default:
      return { dot: 'grey', sentence: 'Enrolled.' };
  }
}

// --- retiring a node (docs/servers.md "Retirement") --------------------------------------------

/** A retirement as `NodeIntentView.retirement` carries it. */
export interface RetirementLike {
  stage: string;
  code: string | null;
  /** Where `draining` stopped last: origin | credentials | addresses | dns | panel_row. */
  step: string | null;
  requestedBy: 'role' | 'admin';
  /** It waited for an admin's decision, or got one (a plain request never does). */
  decision: boolean;
  /** When the ladder began waiting where it is (ISO). */
  since: string | null;
}

export interface RetireStep {
  key: string;
  label: string;
  state: 'done' | 'current' | 'todo';
  /** Why the current step waits, in words. */
  why: string | null;
}

/** How often the sweep pushes a retirement along (`backend-bootstrap-sweep`). */
const RETIRE_SWEEP = 'FCP looks again every 5 minutes';

/** The retire confirm: members lose the node the moment it is confirmed. */
export function retireConfirmWords(i: { adopted: boolean }): string {
  return (
    'Members lose this node at once. Those whose key is on it get the unavailable answer and are not moved. ' +
    'FCP then takes down its fronts and removes its addresses, node hostname and its row in the backend, retrying every 5 minutes. ' +
    (i.adopted
      ? 'You clean up the machine yourself, then confirm here.'
      : 'Then the node role wipes the machine.') +
    ' This cannot be undone.'
  );
}

/**
 * Whether an admin may confirm the machine is gone now: only at `ready_to_wipe`,
 * at once for an adopted node (no role runs it, so nothing reports a wipe), and
 * for a node the role runs once its own ack is overdue (`WIPE_ACK_GRACE_MS` since
 * the step started; the server refuses earlier with `servers.wipe_not_due`).
 */
export function canConfirmWipe(
  i: {
    adopted: boolean;
    retirement: Pick<RetirementLike, 'stage' | 'since'> | null;
  } | null,
  now: number = Date.now(),
): boolean {
  const r = i?.retirement;
  if (!i || !r || r.stage !== 'ready_to_wipe') return false;
  if (i.adopted) return true;
  const since = r.since ? Date.parse(r.since) : NaN;
  return Number.isFinite(since) && now - since >= WIPE_ACK_GRACE_MS;
}

/**
 * The confirm behind "The machine is gone". An adopted node's machine was never
 * FCP's; a node the role runs never reported its wipe, so the admin vouches for
 * what FCP cannot check, and types the node's name.
 */
export function wipeConfirmWords(i: { adopted: boolean; name: string }): {
  title: string;
  body: string;
  typed: string | undefined;
} {
  return i.adopted
    ? {
        title: `Is ${i.name} gone?`,
        body: 'FCP never ran this machine, so nothing reports the wipe. Confirm you stopped and cleaned it up yourself. The retirement then closes and the node name is free again.',
        typed: undefined,
      }
    : {
        title: `Is ${i.name} gone?`,
        body:
          'The node role never reported wiping this machine, and FCP cannot check it. ' +
          'Confirm only if the machine no longer exists or you wiped it by hand. ' +
          'If it still runs, it keeps its node software until you clean it up. ' +
          'The retirement then closes and the node name is free again.',
        typed: i.name,
      };
}

/**
 * The retirement ladder as steps, with the one it is on and why it waits
 * there. The server records where `draining` stopped (`step`) and why
 * (`code`); a stage after `draining` speaks for itself.
 */
export function retirementSteps(
  i: { adopted: boolean; retirement: RetirementLike; disposition?: string },
  now: number = Date.now(),
): RetireStep[] {
  const r = i.retirement;
  // A role's request is decided first: the node is closed only once it is. A
  // request an earlier release recorded closed it at once (it is `retiring`).
  const asked = r.decision || r.stage === 'needs_admin';
  const closedFirst = r.stage === 'needs_admin' && i.disposition === 'retiring';
  const keys = [
    ...(asked && !closedFirst ? ['decision'] : []),
    'closed',
    ...(closedFirst ? ['decision'] : []),
    'edges',
    'addresses',
    'dns',
    'panel',
    'wipe',
    'retired',
  ];
  const LABEL: Record<string, string> = {
    closed: 'Closed to members',
    decision: 'Your decision',
    edges: 'Fronts taken down, test credentials released',
    addresses: 'Its own addresses deleted from the backend',
    dns: 'Its node hostname withdrawn from DNS',
    panel: 'Removed from the backend, its name marked retired',
    wipe: i.adopted ? 'You confirm the machine is gone' : 'The node role wipes the machine',
    retired: 'Retired',
  };
  const DRAINING_AT: Record<string, string> = {
    origin: 'edges',
    credentials: 'edges',
    addresses: 'addresses',
    dns: 'dns',
    panel_row: 'panel',
  };
  const current =
    r.stage === 'needs_admin'
      ? 'decision'
      : r.stage === 'requested'
        ? 'edges'
        : r.stage === 'draining'
          ? (DRAINING_AT[r.step ?? ''] ?? 'edges')
          : r.stage === 'panel_removed' || r.stage === 'ready_to_wipe'
            ? 'wipe'
            : null;
  const at = current ? keys.indexOf(current) : keys.length;
  const started = r.since ? ` (this step started ${ago(now - Date.parse(r.since))})` : '';
  const why = (): string => {
    if (current === 'decision')
      return closedFirst
        ? 'The node role asked to retire it, and members on it already get the unavailable answer. Decide below.'
        : 'The node role asked to retire it, and it serves members meanwhile. Retire it, or reject the request.';
    if (current === 'wipe')
      return i.adopted
        ? 'FCP never ran this machine. Stop and clean it up yourself, then choose The machine is gone.'
        : canConfirmWipe({ adopted: false, retirement: r }, now)
          ? `The node role has not reported the wipe${started}. If the machine is gone or you wiped it by hand, choose The machine is gone.`
          : `Waiting for the node role to wipe the machine and report back${started}.`;
    const key = r.code ? (r.code.split(':')[0] ?? '') : '';
    const reason = !r.code
      ? 'Under way.'
      : WORDED_CODES.includes(key)
        ? serverErrorWords(r.code)
        : `It stopped on an error (${r.code}).`;
    return `${reason} ${RETIRE_SWEEP}${started}.`;
  };
  return keys.map((key, idx) => ({
    key,
    label: LABEL[key] ?? key,
    state: r.stage === 'retired' || idx < at ? 'done' : idx === at ? 'current' : 'todo',
    why: idx === at && r.stage !== 'retired' ? why() : null,
  }));
}

/** The line beside "Open progress" when the node's newest fronting run stopped. */
export function stoppedRunWords(need: string | null): string {
  return `Its fronting stopped. ${runNeedStep(need)}`;
}

/** The line beside "Open progress" on a fronted node's page, while its protection is open. */
export function protectionWords(p: ProtectionLike, stage?: string): string {
  if (stage === 'activating') return 'Approved. Its fronting carries on in a moment.';
  if (p.state === 'needs_you')
    return p.need === 'node_not_approved'
      ? 'Its new addresses are tested. Approve go-live below, or in its fronting progress.'
      : runNeedStep(p.need);
  return 'Being fronted. It carries on by itself.';
}

/**
 * One standby a fronted node's approval releases, in words:
 * `main: members get 203.0.113.7:443, an address in Main account (Region A).`
 * The location is named for an address only: a CDN name has no region.
 */
export function standbyWords(s: {
  listenerKey: string;
  layer: 'l4' | 'l7';
  endpoint: string | null;
  accountName: string | null;
  locationLabel?: string | null;
}): string {
  const kind = s.layer === 'l7' ? 'a CDN hostname' : 'an address';
  const place = s.layer === 'l4' && s.locationLabel ? ` (${s.locationLabel})` : '';
  const where = s.accountName ? `, ${kind} in ${s.accountName}${place}` : '';
  return `${s.listenerKey}: members get ${s.endpoint ?? 'a new address'}${where}.`;
}

/** The setup row in Needs you, or null when there is nothing to do. */
export function setupWords(s: {
  exists: boolean;
  state: string | null;
  code: string | null;
  running: boolean;
}): string | null {
  if (!s.exists) return 'This backend is not set up yet. Set it up so nodes can enroll.';
  if (s.running) return 'Setting up the backend.';
  if (s.state === 'failed') return `Setting up stopped: ${serverErrorWords(s.code)}`;
  if (s.state === 'pending') return `Setting up paused: ${serverErrorWords(s.code)}`;
  return null;
}

export function serverErrorWords(code: string | null | undefined): string {
  // Codes carry detail after a colon (`servers.profile_incompatible:TAG:field`).
  const key = code ? (code.split(':')[0] ?? '') : '';
  return ERROR_WORDS[key] || 'That did not work. Try again in a moment.';
}
/**
 * A refused adoption, said with the setup's modes: a node whose members reach
 * it on another transport (`servers.adopt_mode_mismatch:<tag>`) is named the
 * mode of that transport, since the mode list does not show transports.
 */
export function adoptRefusalWords(
  code: string | null | undefined,
  modes: readonly { name: string; tag: string }[],
): string {
  const [key, tag] = (code ?? '').split(':');
  if (key !== 'servers.adopt_mode_mismatch' || !tag) return serverErrorWords(code);
  const theirs = modes.find((m) => m.tag === tag);
  return theirs
    ? `This node's members reach it on ${tag}, not on this mode's transport. Adopt it as ${theirs.name}.`
    : `This node's members reach it on ${tag}, not on this mode's transport. Add the mode for ${tag} with Change setup first, then adopt it as that mode.`;
}
/** Every code with its own words (pinned by the tests against the server's vocabulary). */
export const WORDED_CODES: readonly string[] = Object.keys(ERROR_WORDS);

/**
 * The review card's blockers: a few codes read differently there than as a
 * refused write (a toast); the rest share `serverErrorWords`.
 */
const BLOCKER_WORDS: Record<string, string> = {
  'servers.stage': 'The node cannot be approved at this step. Wait for the step to finish.',
  'servers.maintenance_required':
    'Approving closes this node to members for about a minute while it gets its new address. Members who refresh meanwhile get another node or keep their configuration.',
  'servers.standbys_unverified:key_changed':
    "The node’s REALITY key changed since its addresses were tested. Test each again in its fronting progress or on the node's page, then approve.",
  'servers.standbys_unverified:retest':
    "An address or transport of this node changed since its test. Test one again on the node's page, or front it again, then approve.",
};
export function blockerWords(code: string): string {
  return BLOCKER_WORDS[code] ?? BLOCKER_WORDS[code.split(':')[0] ?? ''] ?? serverErrorWords(code);
}

// --- one change to a backend, in words ------------------------------------------------------------

export interface OpLike {
  kind: 'host' | 'squad' | 'node' | 'profile';
  verb: string;
  label: string;
  state: 'working' | 'waiting_for_nodes' | 'done' | 'refused' | 'outcome_unknown' | 'recovered';
  errorCode: string | null;
}

const KIND: Record<OpLike['kind'], string> = {
  host: 'address',
  squad: 'mode group',
  node: 'node',
  profile: 'config profile',
};
const VERB: Record<string, string> = {
  create: 'Add',
  update: 'Change',
  delete: 'Remove',
  reorder: 'Reorder',
  enable: 'Turn on',
  disable: 'Turn off',
  restart: 'Restart',
  patch: 'Edit',
};

/** "Restart node node-one". */
export function opTitle(op: OpLike): string {
  const verb = VERB[op.verb] ?? op.verb;
  if (op.verb === 'reorder') return 'Reorder addresses';
  return `${verb} ${KIND[op.kind]} ${op.label}`;
}

/** What state a change is in, and what (if anything) the operator should do. */
export function opWords(op: OpLike): { dot: Dot; sentence: string } {
  switch (op.state) {
    case 'working':
      return { dot: 'amber', sentence: 'Sent. Waiting to see it on the backend.' };
    case 'waiting_for_nodes':
      return {
        dot: 'amber',
        sentence: 'The backend has it. Waiting for the nodes to pick it up.',
      };
    case 'done':
      return op.errorCode === 'servers.adopted_existing'
        ? { dot: 'green', sentence: 'Done. It was already there, so nothing was created twice.' }
        : { dot: 'green', sentence: 'Done, and seen on the backend.' };
    case 'refused': {
      if (op.errorCode === 'servers.never_sent')
        return { dot: 'grey', sentence: 'Never sent. Nothing was changed.' };
      // Most refusals are FCP's own (the profile moved since the preview, the
      // backend already had it, two matches): say which, never "the backend refused".
      const reason = op.errorCode ? ERROR_WORDS[op.errorCode] : undefined;
      return { dot: 'grey', sentence: reason ?? 'The backend refused it. Nothing was changed.' };
    }
    case 'outcome_unknown':
      return {
        dot: 'red',
        sentence:
          'Unknown whether this happened. This item is locked until the backend shows it or you settle it by hand.',
      };
    case 'recovered':
      return { dot: 'grey', sentence: 'Settled by hand.' };
  }
}

/**
 * The words for `count` changes folded into one line (Recent changes folds
 * them): one change reads as `opWords`; a retried create that never went out
 * reads "Tried 40 times, never sent"; refused changes to several items (`targets`)
 * read "40 changes like this, never sent".
 */
export function opRepeatWords(
  op: OpLike,
  count: number,
  targets = 1,
): { dot: Dot; sentence: string } {
  const w = opWords(op);
  if (count < 2) return w;
  const neverSent = op.state === 'refused' && op.errorCode === 'servers.never_sent';
  if (targets > 1)
    return {
      dot: w.dot,
      sentence: neverSent
        ? `${count} changes like this, never sent. Nothing was changed.`
        : `${count} changes like this. ${w.sentence}`,
    };
  if (neverSent)
    return { dot: w.dot, sentence: `Tried ${count} times, never sent. Nothing was changed.` };
  return { dot: w.dot, sentence: `${count} times in a row. ${w.sentence}` };
}

/**
 * What makes two changes the same for folding: never an open one (it has its
 * own buttons). A refused change changed nothing, so refusals of one kind fold
 * whichever item they were for; any other keeps its item apart.
 */
export function opRepeatKey(op: OpLike & { open: boolean }): string | null {
  if (op.open) return null;
  const label = op.state === 'refused' ? '' : op.label;
  return [op.kind, op.verb, label, op.state, op.errorCode ?? ''].join('\u0000');
}

/** One line of Recent changes: the newest change, the oldest folded in, how many, for how many items. */
export interface OpGroup<T extends OpLike> {
  op: T;
  last: T;
  count: number;
  targets: number;
}

/** Recent changes as lines: neighbours that are the same change fold (newest first, order kept). */
export function opGroups<T extends OpLike & { open: boolean }>(ops: readonly T[]): OpGroup<T>[] {
  const out: (OpGroup<T> & { labels: Set<string> })[] = [];
  let prevKey: string | null = null;
  for (const op of ops) {
    const k = opRepeatKey(op);
    const prev = out.at(-1);
    if (prev && k !== null && k === prevKey) {
      prev.count += 1;
      prev.last = op;
      prev.labels.add(op.label);
    } else out.push({ op, last: op, count: 1, targets: 1, labels: new Set([op.label]) });
    prevKey = k;
  }
  return out.map(({ labels, ...g }) => ({ ...g, targets: labels.size }));
}

/** A line's title: the change, and how many other items it was for. */
export function opGroupTitle(g: OpGroup<OpLike>): string {
  const title = opTitle(g.op);
  return g.targets > 1 ? `${title} and ${g.targets - 1} more` : title;
}

/** How many lines Recent changes shows before "Show all". */
export const RECENT_CHANGES_SHOWN = 10;

/** One server name per line or comma; trimmed, blanks dropped, order kept, no repeats. */
export function parseNames(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,]+/)) {
    const name = raw.trim();
    if (name && !out.includes(name)) out.push(name);
  }
  return out;
}

/** "3 added, 1 removed" for a preview of server names. */
export function namesDelta(before: readonly string[], after: readonly string[]): string {
  const added = after.filter((n) => !before.includes(n)).length;
  const removed = before.filter((n) => !after.includes(n)).length;
  if (added === 0 && removed === 0) return 'Same SNIs, new order';
  const parts: string[] = [];
  if (added) parts.push(`${added} added`);
  if (removed) parts.push(`${removed} removed`);
  return parts.join(', ');
}

// --- port changes and new transports ----------------------------------------------------------------

export interface PortChangeLike {
  transportTag: string;
  fromPort: number | null;
  toPort: number;
  /** Absent = TCP. */
  protocol?: 'tcp' | 'udp';
  state: 'waiting' | 'applying' | 'applied' | 'refused' | 'cancelled' | 'recovered';
  code: string | null;
  nodes: { name: string; confirmedBy: 'role' | 'operator'; state: string }[];
}

/**
 * A port as the operator reads it: `443` for TCP (every transport before QUIC
 * ones), `443 (UDP)` for a UDP port, which a firewall opens separately.
 */
export function portLabel(port: number, protocol?: 'tcp' | 'udp'): string {
  return protocol === 'udp' ? `${port} (UDP)` : `${port}`;
}

/** "Move PRIVACY_REALITY from port 443 to 8443". */
export function portChangeTitle(
  c: Pick<PortChangeLike, 'transportTag' | 'fromPort' | 'toPort' | 'protocol'>,
) {
  return c.fromPort === null
    ? `Move ${c.transportTag} to port ${portLabel(c.toPort, c.protocol)}`
    : `Move ${c.transportTag} from port ${c.fromPort} to ${portLabel(c.toPort, c.protocol)}`;
}

/** Where a port change stands, and what (if anything) the operator should do. */
export function portChangeWords(c: PortChangeLike): { dot: Dot; sentence: string } {
  const waiting = c.nodes.filter((n) => n.state === 'waiting');
  switch (c.state) {
    case 'waiting': {
      if (waiting.length === 0)
        return c.code === 'servers.op_running' || c.code === 'servers.op_uncertain'
          ? {
              dot: 'amber',
              sentence: `Every node lets port ${portLabel(c.toPort, c.protocol)} in. Waiting for another change to this profile to finish.`,
            }
          : {
              dot: 'amber',
              sentence: `Every node lets port ${portLabel(c.toPort, c.protocol)} in. Sending it now.`,
            };
      const n = waiting.length === 1 ? '1 node' : `${waiting.length} nodes`;
      return {
        dot: 'amber',
        sentence: `Nothing is sent until every node lets port ${portLabel(c.toPort, c.protocol)} in. Waiting for ${n}.`,
      };
    }
    case 'applying':
      return {
        dot: 'amber',
        sentence:
          'Sent. The nodes on it are closed until they are verified and approved on the new port.',
      };
    case 'applied':
      return {
        dot: 'green',
        sentence: `Done. The nodes listen on port ${portLabel(c.toPort, c.protocol)}, and come back once verified and approved.`,
      };
    case 'refused':
      return { dot: 'grey', sentence: `Not sent: ${serverErrorWords(c.code)}` };
    case 'cancelled':
      return { dot: 'grey', sentence: 'Cancelled. Nothing was sent.' };
    case 'recovered':
      return {
        dot: 'red',
        sentence: `Settled by hand. Whether the nodes listen on port ${portLabel(c.toPort, c.protocol)} is not known. Check the profile and the nodes.`,
      };
  }
}

/** One node a port change waits for, in words. */
export function firewallNodeWords(
  n: { confirmedBy: 'role' | 'operator'; state: string },
  port: number | string,
): string {
  if (n.state === 'confirmed') return `Lets port ${port} in.`;
  if (n.state === 'cancelled') return 'Not needed any more.';
  return n.confirmedBy === 'role'
    ? `Waiting for the node role to open port ${port} and report it. Run the role on this node.`
    : `No role reports for this node. Open port ${port} in its firewall, then confirm it here.`;
}

const TEMPLATE_WORDS: Record<string, string> = {
  reality: 'VLESS over TCP with REALITY',
  'xhttp-reality': 'VLESS over XHTTP with REALITY',
  hysteria: 'Hysteria 2 over QUIC (UDP), pinned certificate',
  ws: 'VLESS over WebSocket, on loopback behind the node proxy',
};
export const templateWords = (kind: string): string => TEMPLATE_WORDS[kind] ?? kind;

/**
 * Whether a transport's port is changed from here: one plain port, not
 * loopback (a loopback transport sits behind the node's own proxy, whose
 * route to it is a node setting). The server is what decides.
 */
export function portChangeable(i: Pick<TransportView, 'port' | 'listen'>): boolean {
  if (i.port === null) return false;
  const l = (i.listen ?? '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  return !(l === 'localhost' || l === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(l));
}

// --- renaming a node ----------------------------------------------------------------------------

export interface RenameLike {
  from: string;
  to: string;
  state: 'running' | 'done' | 'failed';
  step: 'backend' | 'hosts' | 'subscriptions' | 'done';
  code: string | null;
  refusedHosts?: { remark: string; code: string }[];
}

const RENAME_STEP: Record<RenameLike['step'], string> = {
  backend: 'Renaming it on the backend.',
  hosts: 'Renaming the addresses that carry its name.',
  subscriptions: "Moving members' keys to the new name.",
  done: 'Finishing.',
};

/** Where a rename stands. Members keep connecting throughout; the old name keeps working. */
export function renameWords(r: RenameLike): { dot: Dot; sentence: string } {
  if (r.state === 'done') return { dot: 'green', sentence: `Renamed from ${r.from}.` };
  if (r.state === 'failed')
    return { dot: 'grey', sentence: `Not renamed to ${r.to}: ${serverErrorWords(r.code)}` };
  if (r.code === 'servers.rename_host_refused')
    return {
      dot: 'red',
      sentence: `Renaming to ${r.to} is on hold. The backend refused to rename ${r.refusedHosts?.map((h) => h.remark).join(', ') || 'an address'}. Members keep connecting. Fix it, then retry.`,
    };
  const waiting =
    r.code === 'servers.op_running' || r.code === 'servers.op_uncertain'
      ? ' Waiting for a change on the backend to settle.'
      : '';
  return {
    dot: 'amber',
    sentence: `Being renamed from ${r.from} to ${r.to}. ${RENAME_STEP[r.step]}${waiting} Members keep connecting.`,
  };
}

// --- extra modes ------------------------------------------------------------------------------------

/** A WebSocket mode behind a CDN, as far as its encrypted twin goes (the backend page). */
export interface ModeTwinLike {
  twin: { tag: string; port: number; path: string; detaching: boolean; attached?: boolean } | null;
  twinCandidates: readonly { tag: string }[];
}

/**
 * Where a mode's encrypted twin stands, in one sentence. `nodes`: how many
 * nodes of the mode there are and how many serve the twin; null while that is
 * not known (the node list is loading, or could not be read), which says
 * nothing about nodes rather than "none".
 */
export function modeTwinWords(
  m: ModeTwinLike,
  nodes: { serving: number; total: number } | null,
): { dot: Dot; sentence: string } {
  if (m.twin?.detaching)
    return { dot: 'amber', sentence: 'Its encrypted twin is being taken away.' };
  if (m.twin) {
    const where = `${transportName(m.twin.tag)} (port ${m.twin.port}, path ${m.twin.path})`;
    // Recorded, but the mode's group does not carry it: the change did not land.
    if (m.twin.attached === false)
      return {
        dot: 'red',
        sentence: `Encrypted twin: ${where}. The mode’s group does not carry it yet: the change did not land. Try again, or settle it under Recent changes first.`,
      };
    if (!nodes) return { dot: 'amber', sentence: `Encrypted twin: ${where}.` };
    if (nodes.total === 0)
      return { dot: 'amber', sentence: `Encrypted twin: ${where}. No node of this mode yet.` };
    return nodes.serving === 0
      ? {
          dot: 'amber',
          sentence: `Encrypted twin: ${where}. No node serves it yet. Turn it on from a node’s page.`,
        }
      : {
          dot: nodes.serving === nodes.total ? 'green' : 'amber',
          sentence: `Encrypted twin: ${where}. ${nodes.serving} of ${nodes.total} ${nodes.total === 1 ? 'node serves' : 'nodes serve'} it.`,
        };
  }
  return m.twinCandidates.length > 0
    ? {
        dot: 'grey',
        sentence:
          'No encrypted twin. A CDN in front of this mode can read what members send through it.',
      }
    : {
        dot: 'grey',
        sentence:
          'No encrypted twin, and no encrypted WebSocket transport to make one from. A CDN in front of this mode can read what members send through it.',
      };
}

/**
 * What "Add a transport" opens with for a mode's encrypted twin: the mode's
 * own tag, port and path, one step on, and always something the dialog takes
 * (a path that starts with a slash, a port from 1024 to 65535 that is not the
 * mode's own).
 */
export function twinPreset(m: {
  tag: string;
  transport: { port: number; path: string | null } | null;
}): { tag: string; port: number; path: string } {
  const own = m.transport?.port ?? 8443;
  const port = own >= 65535 ? own - 1 : Math.max(own + 1, 1024);
  const base = (m.transport?.path ?? '/ws').replace(/\/+$/, '');
  return {
    tag: `${m.tag}_E`.slice(0, 40),
    port,
    // The mode's own path with an `e`; the bare root path gets a name of its own.
    path: base === '' ? '/e' : `${base}e`,
  };
}

/** A node's encrypted twin, as the node page shows it. */
export interface NodeTwinLike {
  state: 'activating' | 'serving' | 'removing';
  code: string | null;
  route: { path: string; port: number } | null;
  routeBy: 'role' | 'operator';
  routeServed?: boolean | null;
  fronts: { checked: number; published: number };
}

/** Codes of a twin that is simply still on its way (nothing for the operator to do). */
const TWIN_WAITING = new Set([
  'servers.op_running',
  'servers.observe_lag',
  'servers.node_twin_transport_off',
  'servers.node_twin_front_busy',
  'servers.node_rename_running',
]);

/** Where a node's encrypted twin stands, in one sentence, and what (if anything) the operator does. */
export function nodeTwinWords(t: NodeTwinLike): { dot: Dot; sentence: string } {
  const route = t.route ? `${t.route.path} to 127.0.0.1:${t.route.port}` : null;
  switch (t.state) {
    case 'activating': {
      if (t.code === 'servers.node_twin_check_failed')
        return {
          dot: t.routeBy === 'operator' ? 'amber' : 'red',
          sentence:
            t.routeBy === 'operator'
              ? `No front carries it yet. No role runs this node: add the route ${route ?? 'for the twin'} to its front server. It is checked again every few minutes.`
              : t.routeServed === true
                ? `No front carries it yet, though the node role was handed the route ${route ?? 'for the twin'} on its last run. It is checked again every few minutes.`
                : `No front carries it yet. Run the node role on this node so its front server gets the route ${route ?? 'for the twin'}. It is checked again every few minutes.`,
        };
      if (t.code && !TWIN_WAITING.has(t.code))
        return { dot: 'red', sentence: `Not serving it yet: ${serverErrorWords(t.code)}` };
      return {
        dot: 'amber',
        sentence:
          'Turning on. Its address stays off until a test connection through each front reaches the twin.',
      };
    }
    case 'serving':
      return t.fronts.checked >= t.fronts.published
        ? {
            dot: 'green',
            sentence: `Serving. Members get it through ${frontCount(t.fronts.checked)}. The plain connection stays for apps that cannot use it.`,
          }
        : {
            dot: 'amber',
            sentence: `Serving through ${t.fronts.checked} of ${frontCount(t.fronts.published)}. The others hand out the plain connection until their check passes.`,
          };
    case 'removing':
      return { dot: 'amber', sentence: 'Being removed: its address first, then the transport.' };
  }
}

function frontCount(n: number): string {
  return `${n} ${n === 1 ? 'front' : 'fronts'}`;
}

/** A mode a node serves beside its own, as the node page shows it. */
export interface ExtraModeLike {
  slug: string;
  state: 'waiting_firewall' | 'activating' | 'serving' | 'removing';
  code: string | null;
  firewall: {
    port: number;
    protocol: 'tcp' | 'udp';
    confirmedBy: 'role' | 'operator';
    confirmed: boolean;
  };
  checked: 'client' | 'rehearsal' | null;
}

/** Where an extra mode stands, in one sentence, and what (if anything) the operator does. */
export function extraModeWords(m: ExtraModeLike): { dot: Dot; sentence: string } {
  const port = portLabel(m.firewall.port, m.firewall.protocol);
  switch (m.state) {
    case 'waiting_firewall':
      return {
        dot: 'amber',
        sentence:
          m.firewall.confirmedBy === 'role'
            ? `Waiting for the node role to open port ${port}. Run the role on this node. Nothing changes until then.`
            : `No role runs this node. Open port ${port} in its firewall, then confirm it here. Nothing changes until then.`,
      };
    case 'activating':
      return m.code && m.code !== 'servers.op_running'
        ? { dot: 'red', sentence: `Not serving it yet: ${serverErrorWords(m.code)}` }
        : {
            dot: 'amber',
            sentence:
              'Turning on. Its address gets the certificate pin and is checked in every app format before members get it.',
          };
    case 'serving':
      return {
        dot: 'green',
        sentence:
          m.checked === 'client'
            ? 'Serving. A real client connected and verified the certificate pin.'
            : 'Serving. Every app format carries the certificate pin. No client check is set up, so no real client has tried it.',
      };
    case 'removing':
      return { dot: 'amber', sentence: 'Being removed: its address first, then the transport.' };
  }
}

/**
 * A mode group's line under its name: the transports it carries by name (its
 * own, the one its name makes, goes without saying) and its members.
 * "11 members"; "Also Freedom XHTTP · 3 members"; "No transports".
 */
export function groupLine(
  name: string,
  tags: readonly (string | null | undefined)[],
  members: number | null,
): string {
  const present = tags.filter((t): t is string => !!t);
  const own = tagOfName(name);
  const others = present.filter((t) => t !== own).map((t) => transportName(t));
  const parts: string[] = [];
  if (present.length === 0) parts.push('No transports');
  else if (others.length > 0)
    parts.push(present.includes(own) ? `Also ${others.join(', ')}` : others.join(', '));
  if (members !== null) parts.push(`${members} ${members === 1 ? 'member' : 'members'}`);
  return parts.join(' · ');
}
