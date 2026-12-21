/**
 * Node intents: the bootstrap contract v2 between the node role and FCP
 * (docs/servers.md "Node lifecycle"). The role enrolls a node ONCE (purpose,
 * name, label) and reports observations on every run; FCP owns the machine
 * settings (ingress, origin hostname, node port), the backend row, the direct
 * Host, the origin DNS record and the release to members. Every workflow
 * step is fenced by (generation, attempt) and resumed by the sweep; external
 * side effects are obligations persisted before the call.
 *
 * Stages: registered -> bootstrap_available -> machine_applied ->
 * machine_ready -> candidates_verified -> awaiting_approval -> activating ->
 * live. Nothing reaches a member before the delivery commit
 * (nodeActivation.ts); until then the node's gate is closed.
 */
import { ROUTER_PORT_RANGE } from './lib/backend/sniRouter';
import { ConvexError, v, type Infer } from 'convex/values';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import type { ActionCtx, MutationCtx, QueryCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { runWithCronOutcome } from './cronHeartbeat';
import { writeAuditLog } from './lib/audit';
import { PROVIDERS, type BackendConfig } from './lib/backends/registry';
import {
  classifyChange,
  retainEvidence,
  stageAfterChange,
  type Evidence,
  type Revisions,
  type Stage,
} from './lib/backend/activation';
import { nodeGateOf, type NodeGate } from './lib/backend/deliveryGate';
import { revisedForSettings } from './lib/backend/nodeRevision';
import { CLAIM_LEASE_MS, claimAvailable, desiredHashOf, fenceHolds } from './lib/backend/fencing';
import { ingressRoute, type IngressMapping, type IngressRoute } from './lib/backend/ingress';
import { bootstrapEgressFor } from './egress';
import { LABEL_RE, originHostname, originLabel } from './lib/backend/originDns';
import {
  ADDRESS_SEP,
  addressRemark,
  ownsAddress,
  roleWroteAddress,
} from './lib/backend/hostRemark';
import { type ModeShape } from './lib/backend/profileTemplate';
import { adoptionOf, type AdoptionRecord } from './lib/backend/adoption';
import { resolveServerConfig } from './lib/serverConfig';
import { observeInstance } from './backendObserve';
import { scheduleMirrorRefresh } from './lib/edges/relayGuards';
import { sameAddress } from './lib/edges/hosts';
import { isIpv4Literal, isIpv6Literal, isPublicIpLiteral } from './lib/edges/ip';
import {
  needsEndpointVerification,
  verificationBinding,
  verificationCurrent,
} from './lib/edges/verification';
import { bumpGateVersion, modeOf, setupReady, type Setup, type SetupMode } from './backendSetup';
import { extraTransportOn } from './lib/backend/extraModes';
import {
  desiredRoutes,
  staleRoutes,
  twinRoute,
  twinTransportOn,
  type ServedRoute,
} from './lib/backend/nodeTwin';
import {
  confirmExtraModesFromRole,
  confirmFromRole,
  firewallPortsFor,
} from './lib/backend/portRequirements';
import { currentNodeName, formerNamesByName, runningRenameOf } from './lib/backend/nodeAliases';
import { WIPE_ACK_GRACE_MS } from '../src/shared/contracts/serverTimings';
import {
  modeSlug,
  intentByName,
  originHostnameOf,
  originAddressOf,
  ingressOf,
  enrolledOriginOf,
  nodeAddressesOf,
  heldNodeNames,
  nodeGateFor,
  blockedNamesOf,
} from './lib/backend/nodeReads';

const refuse = (code: string, message: string): never => {
  throw new ConvexError({ code, message });
};

export const ROLE_CONTRACT_VERSION = 2;
const NODE_NAME = /^[A-Za-z0-9 ._-]{3,30}$/;
const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const MACHINE_NAME = /^[A-Za-z0-9._-]{1,253}$/;

/**
 * The machine name a registration carries, if usable. A label for the operator
 * only, so a value that is not a plain host name is dropped rather than
 * refusing the enrollment.
 */
export function usableMachineName(raw: string | undefined): string | undefined {
  const s = raw?.trim();
  return s && MACHINE_NAME.test(s) ? s : undefined;
}
const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$/i;

const observed = v.object({
  management: v.object({ address: v.string(), port: v.number() }),
  publicIps: v.object({ v4: v.optional(v.string()), v6: v.optional(v.string()) }),
  capabilities: v.object({ caddy: v.boolean(), ipv6: v.boolean() }),
});

const fence = { intentId: v.id('panelNodeIntents'), generation: v.number(), attemptId: v.string() };
type Fence = { intentId: Id<'panelNodeIntents'>; generation: number; attemptId: string };

type Intent = Doc<'panelNodeIntents'>;

// Delivery-path reads live in lib/backend/nodeReads.ts (module weight); re-exported here.
export {
  modeSlug,
  originHostnameOf,
  originAddressOf,
  ingressOf,
  enrolledOriginOf,
  nodeAddressesOf,
  heldNodeNames,
  nodeGateFor,
  blockedNamesOf,
} from './lib/backend/nodeReads';

export async function readySetup(ctx: { db: QueryCtx['db'] }, sid: Id<'backendServers'>) {
  const row = await ctx.db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .unique();
  return setupReady(row) ? row : null;
}

/** The setup row's entry for the mode a node serves (the row is ready: every mode has a transport). */
export function modeEntry(setup: Setup, slug: string): SetupMode {
  const m = modeOf(setup, slug);
  if (!m || !m.transport)
    return refuse('servers.mode_unknown', `This backend has no mode "${slug}"`);
  return m;
}

/** The transport a node runs: the mode's, with its uuid and tag. */
export function transportFor(setup: Setup, slug: string) {
  const m = modeEntry(setup, slug);
  return { ...m.transport!, tag: m.tag };
}

/** Whether a node of this mode runs Caddy in front of a loopback WebSocket transport. */
export const isWs = (shape: ModeShape): boolean => shape.transport === 'ws';
/** Whether members reach a node of this mode at its own address. */
export const isDirect = (shape: ModeShape): boolean => shape.fronting === 'direct';

/** The FCP-owned machine settings a fresh enrollment starts with. */
function defaultSettings(setup: Setup, slug: string): Intent['settings'] {
  const m = modeEntry(setup, slug);
  const ws = isWs(m.shape);
  const t = m.transport!;
  return {
    ingress: ws
      ? {
          externalPort: 443,
          hostHeader: 'any',
          internal: [
            {
              inboundTag: m.tag,
              listen: t.listen ?? '127.0.0.1',
              port: t.port,
              path: t.path ?? '/ws',
            },
          ],
        }
      : undefined,
    originHostnameSource: ws ? (setup.originDns ? 'managed' : 'explicit') : 'none',
    publishV6: false,
    nodePort: 2222,
  };
}

// The remark of a direct node's address for one server name (always within the
// backend's 40-character cap): `convex/lib/backend/hostRemark.ts`.
export { ADDRESS_SEP, addressRemark, ownsAddress };
/** The transport a node's addresses sit on, with every server name it serves. */
export interface AddressTransport {
  uuid: string;
  serverNames: readonly string[];
}

/**
 * A node's own addresses: the ones it has recorded (an adopted node's carry
 * whatever remarks the operator gave them) plus an address FCP wrote for this
 * node and has not recorded yet, which is how a lost create is found again: on
 * the node's own transport, under the remark FCP gives one of its server names.
 * Anything else whose remark merely starts with the node's name is the
 * operator's. Without the transport (no setup), only the recorded ones; and an
 * adopted node's are only the ones it was adopted with, since FCP never writes
 * one for it (a Host added later under that form is the operator's).
 */
export const addressesOf = <
  H extends { hostUuid: string; remark: string; configProfileInboundUuid?: string },
>(
  intent: {
    name: string;
    addressUuids?: string[];
    adopted?: AdoptionRecord;
    takenOver?: AdoptionRecord & { takenOverAt: number };
  },
  hosts: readonly H[],
  transport: AddressTransport | null,
): H[] => {
  const own = adoptionOf(intent) ? null : transport;
  const written = new Set(own?.serverNames.map((n) => addressRemark(intent.name, n)));
  return hosts.filter(
    (h) =>
      intent.addressUuids?.includes(h.hostUuid) ||
      (!!own && h.configProfileInboundUuid === own.uuid && written.has(h.remark)),
  );
};

/**
 * For `addressesOf`, outside a reconcile: each node's transport on this
 * backend, with the names the profile serves on it now and the setup's.
 */
export async function addressTransportsOf(
  ctx: { db: QueryCtx['db'] },
  sid: Id<'backendServers'>,
): Promise<(intent: { mode?: string }) => AddressTransport | null> {
  const setup = await ctx.db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .unique();
  const inbounds = (
    await ctx.db
      .query('panelProfiles')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect()
  ).flatMap((p) => p.inbounds);
  return (intent) => {
    const t = setup ? modeOf(setup, modeSlug(intent))?.transport : undefined;
    if (!t) return null;
    const live = inbounds.find((i) => i.inboundUuid === t.uuid)?.reality?.serverNames ?? [];
    return { uuid: t.uuid, serverNames: [...new Set([...live, ...(t.serverNames ?? [])])] };
  };
}

/** The probe outcomes with what an enrolled node's verified ingress already proved. */
export function withVerifiedIngress<
  O extends { originTransport: { acceptsHostHeader: 'any' | 'names' } | null },
>(outcomes: readonly O[], enrolled: { acceptsAnyHost: boolean } | null): O[] {
  if (!enrolled?.acceptsAnyHost) return [...outcomes];
  return outcomes.map((o) =>
    o.originTransport
      ? { ...o, originTransport: { ...o.originTransport, acceptsHostHeader: 'any' } }
      : o,
  );
}

// --- enrollment (the role) -------------------------------------------------------------------------

export const enroll = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    name: v.string(),
    label: v.optional(v.string()),
    machineName: v.optional(v.string()),
    mode: v.string(),
    contractVersion: v.number(),
    observed,
    tokenId: v.optional(v.id('apiTokens')),
  },
  handler: async (ctx, a) => {
    const sid = a.backendServerId;
    // Outside `observed` on purpose: it is not machine configuration, so a new
    // value never moves the desired hash or the generation.
    const machineName = usableMachineName(a.machineName);
    const cfg = await resolveServerConfig(ctx.db);
    if (!cfg.manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    if (a.contractVersion < ROLE_CONTRACT_VERSION)
      refuse(
        'servers.contract_version',
        `This panel expects role contract v${ROLE_CONTRACT_VERSION}`,
      );
    if (!NODE_NAME.test(a.name)) refuse('validation', 'A node name is 3 to 30 plain characters');
    const setup = await readySetup(ctx, sid);
    if (!setup) refuse('servers.panel_not_set_up', 'Set up this backend in Servers first');
    if (!modeOf(setup!, a.mode)?.transport)
      refuse('servers.mode_unknown', `This backend is not set up for a mode "${a.mode}"`);
    const o = a.observed;
    if (o.management.address.trim().length < 2)
      refuse('validation', 'A management address is required');
    if (!Number.isInteger(o.management.port) || o.management.port < 1 || o.management.port > 65535)
      refuse('validation', 'A management port is 1 to 65535');
    if (o.publicIps.v4 !== undefined && !IPV4.test(o.publicIps.v4))
      refuse('validation', 'publicIps.v4 is not an IPv4 address');
    // A node's public addresses are what fronts and checks dial: never a
    // private, loopback or link-local one (a node token must not turn FCP's
    // checks into a probe of the stack's own network).
    if (
      o.publicIps.v4 !== undefined &&
      (!isIpv4Literal(o.publicIps.v4) || !isPublicIpLiteral(o.publicIps.v4))
    )
      refuse('validation', 'publicIps.v4 must be a public address');
    if (
      o.publicIps.v6 !== undefined &&
      (!isIpv6Literal(o.publicIps.v6) || !isPublicIpLiteral(o.publicIps.v6))
    )
      refuse('validation', 'publicIps.v6 must be a public IPv6 address');
    const now = Date.now();
    let intent = await intentByName(ctx, sid, a.name);
    // A role run begins with this report. An attempt still holding the lease
    // read the node before it, and may park it on a check of the machine this
    // run is about to set up: when that check is due, an unchanged report
    // fences the attempt too (a changed one already moves the generation).
    let fenceAttempt = false;
    if (intent) {
      if (intent.state === 'retiring' || intent.state === 'retired')
        refuse('servers.node_retiring', 'This node is being retired. Enroll it under a new name');
      // Adopted as it was: no role runs its machine (docs/servers.md "Adopting a
      // backend"), unless an admin handed it to the role and this is that
      // machine ("Handing an adopted node to the node role").
      if (intent.adopted && intent.takeover?.state !== 'awaiting_role')
        refuse(
          'servers.node_adopted',
          'This node was adopted as it was. The node role does not run its machine',
        );
      if (intent.adopted) {
        const mismatch = takeoverMismatch(intent, a.mode, o, machineName);
        if (mismatch) refuse('servers.takeover_mismatch', mismatch);
      }
      if (modeSlug(intent) !== a.mode)
        refuse(
          'servers.mode_change_needs_admin',
          'A node keeps its mode. An admin changes it from Servers',
        );
      const takeover = intent.adopted ? await takeoverPatch(ctx, intent, setup!, o, now) : null;
      const settings = takeover?.settings ?? intent.settings;
      // A report of the node at another address is HELD for an admin
      // (`decideEndpoint`): the rest of the report is taken, the endpoint
      // stays where FCP has it, so neither the panel address nor the origin
      // record moves on a token's word.
      const moved = !takeover && endpointMoved(intent, o);
      const held = moved
        ? { management: o.management, publicIps: o.publicIps, at: now }
        : undefined;
      const heldIsNew = !!held && !sameEndpoint(intent.pendingEndpoint, held);
      const reportedObserved =
        takeover?.observed ??
        (moved
          ? { ...o, management: intent.observed.management, publicIps: intent.observed.publicIps }
          : o);
      const desiredHash = await desiredHashOf({ observed: reportedObserved, settings });
      const changed = desiredHash !== intent.desiredHash;
      fenceAttempt = !changed && intent.appliedRevision === intent.machineRevision;
      const reported = { ...intent, observed: { ...reportedObserved, at: now } };
      await ctx.db.patch(intent._id, {
        observed: reported.observed,
        contractVersion: a.contractVersion,
        desiredHash,
        generation: changed ? intent.generation + 1 : intent.generation,
        tokenId: a.tokenId,
        ...(a.tokenId ? { tokenIds: withToken(intent.tokenIds, a.tokenId) } : {}),
        // A run that omits it keeps the last one reported.
        ...(machineName ? { machineName } : {}),
        // The takeover moves no endpoint (`takeoverMismatch`): what the role
        // reports for the first time is the machine's own view, never drift.
        ...(takeover
          ? takeover.patch
          : held
            ? { pendingEndpoint: heldIsNew ? held : intent.pendingEndpoint }
            : intent.pendingEndpoint
              ? { pendingEndpoint: undefined }
              : {}),
        updatedAt: now,
      });
      intent = (await ctx.db.get(intent._id))!;
      if (heldIsNew) {
        const server = await ctx.db.get(sid);
        await writeAuditLog(ctx, {
          actorType: 'system',
          action: 'servers.node.endpoint_held',
          targetType: 'panel_node_intent',
          targetId: intent._id,
          payload: { backendSlug: server?.slug ?? '', name: intent.name },
        });
      }
      if (takeover) {
        const server = await ctx.db.get(sid);
        await writeAuditLog(ctx, {
          actorType: 'system',
          action: 'servers.node.taken_over',
          targetType: 'panel_node_intent',
          targetId: intent._id,
          payload: {
            backendSlug: server?.slug ?? '',
            name: intent.name,
            mode: a.mode,
            originPinned: takeover.originPinned,
            firewallHandedOver: takeover.firewallHandedOver,
          },
        });
      }
    } else {
      // An existing backend node or Host of this name that no intent owns is an
      // adoption decision for an admin, never the token's.
      const nodes = await ctx.db
        .query('panelNodes')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect();
      if (nodes.some((n) => n.name === a.name))
        refuse(
          'servers.node_exists_unowned',
          'A node with this name exists on the backend. Adopt it from Servers first',
        );
      const tomb = (
        await ctx.db
          .query('panelOwnership')
          .withIndex('by_server_kind_identity', (q) =>
            q.eq('backendServerId', sid).eq('kind', 'node'),
          )
          .collect()
      ).some((r) => r.state === 'tombstoned' && r.lookup.includes(a.name));
      if (tomb)
        refuse(
          'servers.tombstoned',
          'This node was removed on purpose. An admin restores it from Servers',
        );
      const label = a.label ?? originLabel(a.name);
      if (!label || !LABEL_RE.test(label))
        return refuse(
          'servers.origin_label_invalid',
          'The label must be a DNS label (a-z, 0-9, hyphens)',
        );
      const hosts = await ctx.db
        .query('panelHosts')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect();
      if (hosts.some((h) => ownsAddress(a.name, h.remark)))
        refuse(
          'servers.node_exists_unowned',
          'An address with this node name exists on the backend. Adopt it from Servers first',
        );
      const settings = defaultSettings(setup!, a.mode);
      const desiredHash = await desiredHashOf({ observed: o, settings });
      const id = await ctx.db.insert('panelNodeIntents', {
        backendServerId: sid,
        name: a.name,
        label,
        machineName,
        mode: a.mode,
        contractVersion: a.contractVersion,
        generation: 1,
        desiredHash,
        state: 'pending',
        observed: { ...o, at: now },
        settings,
        machineRevision: 1,
        activation: { stage: 'registered', evidence: [] },
        delivery: {
          disposition: 'staged',
          acceptingAssignments: false,
          exposure: { everLive: false, hosts: [], mirrors: 0, testCredentials: 0, dns: 0 },
        },
        origin: { dns: 'none' },
        tokenId: a.tokenId,
        ...(a.tokenId ? { tokenIds: [a.tokenId] } : {}),
        registeredAt: now,
        updatedAt: now,
      });
      intent = (await ctx.db.get(id))!;
      const server = await ctx.db.get(sid);
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'servers.node.registered',
        targetType: 'panel_node_intent',
        targetId: id,
        payload: { backendSlug: server?.slug ?? '', name: a.name, mode: a.mode },
      });
    }
    if (fenceAttempt) await reconcileOrFence(ctx, intent);
    else await scheduleReconcile(ctx, intent);
    intent = (await ctx.db.get(intent._id))!;
    return { intentId: intent._id, generation: intent.generation };
  },
});

/**
 * Why a role registration is not the machine of an adopted node an admin
 * handed to the role (docs/servers.md "Handing an adopted node to the node
 * role"), or null when it is. Proof that it is the same machine, and that
 * taking it over moves nothing: the machine name the admin gave (the run's
 * `machineName`, required); the same mode; the management address the
 * backend dials it at; its public IPv4 when FCP has one (an adopted node's is
 * read from its addresses, so it may have none: then the reported one is
 * taken, and what edges dial is kept, `takeoverPatch`). The run's command on
 * the node page passes both addresses as FCP has them.
 */
export function takeoverMismatch(
  intent: Pick<Intent, 'mode' | 'observed' | 'takeover'>,
  mode: string,
  o: Infer<typeof observed>,
  machineName: string | undefined,
): string | null {
  // The run the admin asked for: on the inventory host they named (host
  // names compare case-insensitively). A run that sends none is not it.
  const asked = intent.takeover?.machineName;
  if (!asked || machineName?.toLowerCase() !== asked.toLowerCase())
    return `This node was handed to the node role on ${asked ?? 'another machine'}, not ${machineName ?? 'a run that names no machine'}. Run the role against that inventory host`;
  if (modeSlug(intent) !== mode)
    return `This node serves ${modeSlug(intent)}, not ${mode}. Run the role with node_mode=${modeSlug(intent)}`;
  const was = intent.observed;
  // Exactly as FCP has it: the role's next run is compared the same way
  // (`endpointMoved`), and any other spelling would close the node then.
  if (was.management.address !== o.management.address)
    return `The backend reaches this node at ${was.management.address}, not ${o.management.address}. Run the role with node_management_address=${was.management.address}`;
  if (was.publicIps.v4 && (o.publicIps.v4 ?? null) !== was.publicIps.v4)
    return `This node's public IPv4 is ${was.publicIps.v4}, not ${o.publicIps.v4 ?? 'none'}. Run the role with node_public_address=${was.publicIps.v4}`;
  return null;
}

/**
 * The role's enrollment of an adopted node handed to it: `adopted` moves to
 * `takenOver` (what it came with still rules its reconcile, lib/backend/
 * adoption.ts), the takeover is `enrolled`, and the intent, its backend node,
 * its revisions, evidence and approval stay as they are. Nothing it is reached
 * at moves: the management address is the same (checked), the node
 * port is the backend row's own, and when the first public IPv4 the role
 * reports would move what edges dial (`originAddressOf`), the old one is kept
 * as the node's origin address.
 */
async function takeoverPatch(
  ctx: MutationCtx,
  intent: Intent,
  setup: Setup,
  o: Infer<typeof observed>,
  now: number,
): Promise<{
  patch: Partial<Intent>;
  settings: Intent['settings'];
  observed: Infer<typeof observed>;
  originPinned: boolean;
  firewallHandedOver: number;
}> {
  const adopted = intent.adopted!;
  const settings: Intent['settings'] = { ...intent.settings };
  const row = intent.nodeUuid
    ? await ctx.db
        .query('panelNodes')
        .withIndex('by_server_uuid', (q) =>
          q.eq('backendServerId', intent.backendServerId).eq('nodeUuid', intent.nodeUuid!),
        )
        .unique()
    : null;
  if (row?.port && row.port !== settings.nodePort) settings.nodePort = row.port;
  const hostname = originHostnameOf(intent, setup);
  const before = originAddressOf(intent, hostname);
  const after = originAddressOf({ ...intent, settings, observed: { ...o, at: now } }, hostname);
  const originPinned = !sameAddress(before, after);
  if (originPinned) settings.originAddressOverride = before;
  // Whose report confirms the node's firewall moves to the role: its extra
  // modes (one still waiting, and any later port move of one), and every port
  // change still waiting on it. The role's first applied report then confirms
  // them, where an admin had to before.
  let firewallHandedOver = 0;
  const extraModes = intent.extraModes?.map((m) => {
    if (m.firewall.confirmedBy === 'role') return m;
    if (m.state === 'waiting_firewall') firewallHandedOver++;
    return { ...m, firewall: { ...m.firewall, confirmedBy: 'role' as const }, updatedAt: now };
  });
  for (const r of await ctx.db
    .query('panelPortRequirements')
    .withIndex('by_server_node', (q) =>
      q.eq('backendServerId', intent.backendServerId).eq('nodeName', intent.name),
    )
    .collect())
    if (r.state === 'waiting' && r.confirmedBy === 'operator') {
      await ctx.db.patch(r._id, { confirmedBy: 'role', intentId: intent._id, updatedAt: now });
      firewallHandedOver++;
    }
  return {
    settings,
    observed: o,
    originPinned,
    firewallHandedOver,
    patch: {
      settings,
      ...(extraModes ? { extraModes } : {}),
      adopted: undefined,
      takenOver: { ...adopted, takenOverAt: now },
      takeover: { ...intent.takeover!, state: 'enrolled', enrolledAt: now },
    },
  };
}

/** The country a backend row carries when it has none (Remnawave's own default). */
const NO_COUNTRY = 'XX';

/** The most addresses an admin may name for one adopted node. */
const MAX_ADOPT_ADDRESSES = 64;

/**
 * Carry an origin's L4 confirmations over its node's adoption (docs/servers.md
 * "Adopting a backend"). An address Edges built for the node while FCP did not
 * manage it was confirmed with no REALITY authentication component (the node
 * had no intent); enrolling it with `authRevision` adds one, so each record
 * would stop counting and the render gate would withhold the address from
 * members until it was tested again. Adoption changes nothing on the node:
 * its key, its transport and its edges are what they were when each address
 * was tested. So every record that is current now is bound to the auth
 * revision the node is adopted with, keeping who confirmed it, how and when.
 * From then on a key change stales it, as for any enrolled node. A record that
 * is not current now is left as it is (it needed its test before, and still
 * does). Returns how many were carried.
 */
async function carryConfirmations(
  db: MutationCtx['db'],
  relay: Doc<'relays'> | null,
  authRevision: string | undefined,
  now: number,
): Promise<number> {
  if (!relay || !authRevision) return 0;
  let carried = 0;
  for (const edge of await db
    .query('edges')
    .withIndex('by_relay_publication', (q) => q.eq('relayId', relay._id))
    .collect()) {
    const rec = edge.verification;
    if (edge.status === 'destroyed' || !needsEndpointVerification(edge)) continue;
    if (!rec || rec.rung !== 'verified') continue;
    const listener = await db.get(edge.listenerId);
    if (!listener || listener.retired) continue;
    if (!verificationCurrent(edge, { ...listener, authRevision: null })) continue;
    const binding = verificationBinding(edge, { ...listener, authRevision });
    if (!binding) continue;
    await db.patch(edge._id, {
      verification: { ...rec, configHash: binding.configHash, authRevision },
      updatedAt: now,
    });
    carried++;
  }
  return carried;
}

/**
 * Adopt an existing backend node as a LIVE enrolled node (docs/servers.md
 * "Adopting a backend"): it already serves members, so nothing changes for
 * them. The node row must already run the mode's transport; a direct node's
 * addresses on it become its committed set: the ones the admin names
 * (`hostUuids`), else those carrying its name (FCP's `<node> | ` form, or the
 * node role's v1 `<node>-reality` / `<node>-ws[-<hex>]`) or its row's
 * address, never one another node recorded. A direct node with none is
 * refused: nothing would tell members' Hosts from anybody else's. Where
 * members reach it is read from those Hosts, never from the row, which may
 * hold a private management address. A fronted node whose edge FCP does not
 * run yet is `externallyFronted` until Edges protects it. A WebSocket node's
 * `originHostname` is the name its CDN fronts dial (its Caddy's certificate
 * name): edges FCP builds for it later dial the same name. It is taken here
 * because a settings change could never be applied to an adopted machine.
 * A node Edges already protect keeps the address its edges dial and its
 * tested addresses (`carryConfirmations`). Never while a change made on the
 * backend outside FCP is unseen: the first reconcile would close the node.
 * The role is never run for an adopted machine. Its row keeps its port and
 * every transport it serves, and its addresses keep their remarks: a
 * reconcile never narrows it, nor adds or removes an address by FCP's remark
 * scheme.
 */
export const adoptNode = internalMutation({
  args: {
    backendServerId: v.id('backendServers'),
    nodeUuid: v.string(),
    mode: v.string(),
    externallyFronted: v.optional(v.boolean()),
    hostUuids: v.optional(v.array(v.string())),
    originHostname: v.optional(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const sid = a.backendServerId;
    const cfg = await resolveServerConfig(ctx.db);
    if (!cfg.manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    const setup = await readySetup(ctx, sid);
    if (!setup) refuse('servers.panel_not_set_up', 'Set up this backend in Servers first');
    const mode = modeEntry(setup!, a.mode);
    const t = transportFor(setup!, a.mode);
    const node = await ctx.db
      .query('panelNodes')
      .withIndex('by_server_uuid', (q) => q.eq('backendServerId', sid).eq('nodeUuid', a.nodeUuid))
      .unique();
    if (!node) return refuse('not_found', 'That node is not on the backend. Refresh Servers');
    if (await intentByName(ctx, sid, node.name))
      refuse('servers.node_exists', 'This node is already enrolled');
    if (node.configProfileUuid !== setup!.profileUuid || !node.activeInboundUuids.includes(t.uuid))
      refuse(
        'servers.node_not_on_mode',
        `The node does not run the ${mode.name} transport of this backend's profile`,
      );
    if (!NODE_NAME.test(node.name)) refuse('validation', 'The node name is not usable here');
    const direct = isDirect(mode.shape);
    const originHostname = await adoptedOriginName(ctx, sid, setup!, mode.shape, a.originHostname);
    const hosts = await ctx.db
      .query('panelHosts')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect();
    // An address belongs to one node: another's recorded one is never taken.
    const taken = new Set(
      (
        await ctx.db
          .query('panelNodeIntents')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .collect()
      ).flatMap((i) => i.addressUuids ?? []),
    );
    // Only what the backend serves now is live: a turned-off Host was retired
    // by someone, and a re-approval would turn it back on as a candidate.
    const usable = hosts.filter(
      (h) => h.configProfileInboundUuid === t.uuid && !h.isDisabled && !taken.has(h.hostUuid),
    );
    if (a.hostUuids && !direct)
      refuse('validation', 'A node members reach through an edge is adopted without addresses');
    // Never a partial set: an address left out would serve members unmanaged.
    if (a.hostUuids && a.hostUuids.length > MAX_ADOPT_ADDRESSES)
      refuse('validation', `Name at most ${MAX_ADOPT_ADDRESSES} addresses`);
    const named = a.hostUuids ? [...new Set(a.hostUuids)] : null;
    if (named?.some((u) => !usable.some((h) => h.hostUuid === u)))
      refuse(
        'servers.adopt_address_unknown',
        `An address you named is off, not on the ${mode.name} transport, or another node's. Refresh Servers`,
      );
    const addresses = !direct
      ? []
      : named
        ? usable.filter((h) => named.includes(h.hostUuid))
        : usable.filter(
            (h) =>
              ownsAddress(node.name, h.remark) ||
              roleWroteAddress(node.name, h.remark) ||
              (!!node.address && h.address === node.address),
          );
    const profile = await ctx.db
      .query('panelProfiles')
      .withIndex('by_server_uuid', (q) =>
        q.eq('backendServerId', sid).eq('profileUuid', setup!.profileUuid!),
      )
      .unique();
    // A node is adopted as the mode its members reach it on. Addresses under
    // its name, all on another transport it runs, say its members are that
    // transport's: under this mode, a maintenance its checks never pass or a
    // retirement (which removes its row) takes the node from them, and it
    // could never be adopted as their mode.
    if (!named) {
      const own = hosts.filter(
        (h) =>
          !h.isDisabled &&
          !taken.has(h.hostUuid) &&
          !!h.configProfileInboundUuid &&
          node.activeInboundUuids.includes(h.configProfileInboundUuid) &&
          (ownsAddress(node.name, h.remark) || roleWroteAddress(node.name, h.remark)),
      );
      const elsewhere = own.find((h) => h.configProfileInboundUuid !== t.uuid);
      if (elsewhere && !own.some((h) => h.configProfileInboundUuid === t.uuid)) {
        const uuid = elsewhere.configProfileInboundUuid!;
        const tag = profile?.inbounds.find((i) => i.inboundUuid === uuid)?.tag ?? uuid;
        const theirs = setup!.modes.find((m) => m.transport?.uuid === uuid);
        refuse(
          `servers.adopt_mode_mismatch:${tag}`,
          `Its members reach it on ${tag}, not on the ${mode.name} transport. ${
            theirs
              ? `Adopt it as ${theirs.name}`
              : 'Add the mode for that transport to the backend setup, then adopt it as that mode'
          }`,
        );
      }
    }
    if (direct && addresses.length === 0)
      refuse(
        'servers.adopt_addresses_missing',
        'No address turned on on its transport carries this node’s name or address. Name its addresses',
      );
    // A change made on the backend outside FCP is flagged: the adopted node's
    // first reconcile would close it as drift (`servers.foreign_profile_edit`),
    // taking it from its members. Seen first, it starts from what is there.
    if (profile?.foreignEditAt)
      refuse(
        'servers.foreign_profile_edit',
        'The profile was changed on the backend outside FCP. Press Seen it on Servers, then adopt',
      );
    const inbound = profile?.inbounds.find((i) => i.inboundUuid === t.uuid);
    const configRevision = `${profile?.changeToken ?? ''}:${t.uuid}`;
    const authRevision = inbound?.realityAuth?.digest ?? undefined;
    // An origin Edges already built for this node (docs/edges.md "Protecting
    // a node FCP does not manage"): what its edges dial and what its members
    // hold stay as they are.
    const relay = await ctx.db
      .query('relays')
      .withIndex('by_node', (q) => q.eq('backendServerId', sid).eq('nodeName', node.name))
      .unique();
    const now = Date.now();
    const settings = defaultSettings(setup!, a.mode);
    if (isWs(mode.shape)) settings.originHostnameSource = 'explicit';
    if (originHostname) settings.explicitHostname = originHostname;
    // The port it talks to the backend on stays: its row is reconciled as it is.
    if (node.port) settings.nodePort = node.port;
    // Where members reach it is what its Hosts dial; the row's address is
    // only how the backend reaches it (often a private one). A Host that dials
    // a name (or an IPv6 address) is the origin edges dial once Edges protects
    // the node, never the management address.
    let v4 = addresses.map((h) => h.address).find((x) => IPV4.test(x));
    if (!v4 && addresses[0]) settings.originAddressOverride = addresses[0].address;
    // A node Edges protect with no address of its own to read (an L4-fronted
    // one): its origin is the address its edges forward to, often given by the
    // operator while the row holds a private one. Taken as the node's own, so a
    // protection made again later (once this one is removed) plans from that
    // address, never from the management one.
    if (relay && !isWs(mode.shape) && !v4 && !settings.originAddressOverride) {
      if (IPV4.test(relay.originAddress)) v4 = relay.originAddress;
      else if (!sameAddress(relay.originAddress, node.address ?? ''))
        settings.originAddressOverride = relay.originAddress;
    }
    const observed: Intent['observed'] = {
      management: { address: node.address ?? '', port: node.port ?? 2222 },
      publicIps: v4 ? { v4 } : {},
      capabilities: { caddy: isWs(mode.shape), ipv6: false },
      at: now,
    };
    const revs = { machineRevision: 1, configRevision, authRevision, deliveryRevision: '' };
    const id = await ctx.db.insert('panelNodeIntents', {
      backendServerId: sid,
      name: node.name,
      label: originLabel(node.name) || node.name.toLowerCase(),
      mode: a.mode,
      contractVersion: ROLE_CONTRACT_VERSION,
      generation: 1,
      desiredHash: await desiredHashOf({ observed, settings }),
      state: 'ready',
      observed,
      settings,
      machineRevision: 1,
      appliedRevision: 1,
      appliedAt: now,
      configRevision,
      authRevision,
      activation: {
        stage: 'live',
        evidence: [
          { kind: 'machine_applied', machineRevision: 1, at: now, detail: 'adopted' },
          { kind: 'machine_ready', machineRevision: 1, configRevision, at: now, detail: 'adopted' },
        ],
      },
      approved: {
        ...revs,
        reviewHash: 'adopted',
        approvedAt: now,
        byAdminId: a.actorAdminId,
        committed: { hostUuids: addresses.map((h) => h.hostUuid), edgeIds: [] },
      },
      delivery: {
        disposition: 'live',
        acceptingAssignments: true,
        lastLiveAt: now,
        exposure: {
          everLive: true,
          hosts: addresses.map((h) => h.hostUuid),
          mirrors: 0,
          testCredentials: 0,
          dns: 0,
        },
      },
      origin: { dns: 'none' },
      nodeUuid: node.nodeUuid,
      addressUuids: addresses.map((h) => h.hostUuid),
      adopted: {
        at: now,
        externallyFronted: !direct && a.externallyFronted === true,
        activeInboundUuids: node.activeInboundUuids,
      },
      registeredAt: now,
      updatedAt: now,
    });
    // Its tested addresses keep serving its members (`carryConfirmations`).
    const carried = await carryConfirmations(ctx.db, relay, authRevision, now);
    await bumpGateVersion(ctx, sid);
    const server = await ctx.db.get(sid);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'servers.node.adopted',
      targetType: 'panel_node_intent',
      targetId: id,
      payload: {
        backendSlug: server?.slug ?? '',
        name: node.name,
        mode: a.mode,
        addresses: addresses.length,
        originName: !!originHostname,
        carried,
      },
    });
    return { intentId: id, addresses: addresses.length, carried };
  },
});

/**
 * The origin name an adopted node is given, checked. A WebSocket node needs
 * one (`servers.adopt_origin_name_required`): its edges dial it, and an
 * adopted machine's settings never change afterwards, so it could not be
 * added later. It is a DNS name (never an address: a front's TLS name must be
 * a name its certificate covers) and no other node's. Any other node takes
 * none.
 */
async function adoptedOriginName(
  ctx: MutationCtx,
  sid: Id<'backendServers'>,
  setup: Setup,
  shape: ModeShape,
  given: string | undefined,
): Promise<string | undefined> {
  const blank = given === undefined || given.trim() === '';
  if (!isWs(shape)) {
    if (!blank)
      refuse('validation', 'Only a node members reach through a CDN front has an origin name');
    return undefined;
  }
  if (blank)
    refuse(
      'servers.adopt_origin_name_required',
      'A WebSocket node is adopted with its origin name: the name its CDN fronts dial',
    );
  const name = given!.trim().toLowerCase().replace(/\.$/, '');
  if (!HOSTNAME_RE.test(name) || !name.includes('.') || IPV4.test(name))
    refuse('validation', 'The origin name is a DNS name, such as node.example.org');
  await assertOriginNameFree(ctx, sid, setup, name);
  return name;
}

/**
 * One node per origin name on a backend: edges of two nodes would dial one
 * machine, and a DNS change for one would move the other. Checked wherever a
 * node is given a name (adoption, a settings change).
 */
async function assertOriginNameFree(
  ctx: MutationCtx,
  sid: Id<'backendServers'>,
  setup: Pick<Setup, 'originDns'> | null,
  name: string,
  except?: Id<'panelNodeIntents'>,
): Promise<void> {
  for (const other of await ctx.db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .collect())
    if (
      other._id !== except &&
      other.state !== 'retired' &&
      originHostnameOf(other, setup)?.toLowerCase() === name
    )
      refuse('servers.origin_name_in_use', `${other.name} already has this origin name`);
}

/**
 * Reconcile a node now, whatever its state (a moved transport re-addresses its
 * addresses): the same lease rule, so an attempt already running keeps it.
 */
export const reconcileNow = internalMutation({
  args: { intentId: v.id('panelNodeIntents'), retries: v.optional(v.number()) },
  handler: async (ctx, { intentId, retries }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent || intent.state === 'retiring' || intent.state === 'retired') return false;
    return reconcileOrFence(ctx, intent, retries ?? 0);
  },
});

/** How often `reconcileNow` comes back for a lease that stays held (each a lease apart). */
const RECONCILE_NOW_RETRIES = 3;

/**
 * Reconcile now. An attempt holding the lease may have read the node before
 * what changed: a new generation fences what it records, and its handover
 * (`releaseOvertaken`) reconciles the node again with what is there now. A
 * lease whose attempt died is not handed over: tried again once it ran out.
 */
async function reconcileOrFence(ctx: MutationCtx, intent: Intent, retries = 0) {
  if (await scheduleReconcile(ctx, intent)) return true;
  await ctx.db.patch(intent._id, { generation: intent.generation + 1, updatedAt: Date.now() });
  if (retries < RECONCILE_NOW_RETRIES)
    await ctx.scheduler.runAfter(CLAIM_LEASE_MS + 1_000, internal.nodeIntents.reconcileNow, {
      intentId: intent._id,
      retries: retries + 1,
    });
  return false;
}

/**
 * The end of a role run's window (`roleRunUnderWay`): a run that never
 * reported applied is over, and its machine is looked at again. Nothing to do
 * when the run reported (its report brought the check) or another run began.
 * A ready node is not on the sweep, so this is what comes back for it.
 */
export const afterRoleRunWindow = internalMutation({
  args: { intentId: v.id('panelNodeIntents'), observedAt: v.number() },
  handler: async (ctx, { intentId, observedAt }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent || intent.state === 'retiring' || intent.state === 'retired') return false;
    if (intent.observed.at !== observedAt || (intent.appliedAt ?? 0) >= observedAt) return false;
    // An attempt running now reads the clock after the window: it looks itself.
    return scheduleReconcile(ctx, intent);
  },
});

/** Take the lease and schedule the reconcile, unless an attempt already holds it. */
async function scheduleReconcile(ctx: MutationCtx, intent: Intent) {
  const now = Date.now();
  if (!claimAvailable(intent, now)) return false;
  const attemptId = crypto.randomUUID();
  await ctx.db.patch(intent._id, {
    claim: { attemptId, expiresAt: now + CLAIM_LEASE_MS },
    updatedAt: now,
  });
  await ctx.scheduler.runAfter(0, internal.nodeIntents.reconcile, {
    intentId: intent._id,
    generation: intent.generation,
    attemptId,
  });
  return true;
}

// --- machine settings (the admin) -------------------------------------------------------------------

const settingsPatch = v.object({
  ingress: v.optional(
    v.object({
      externalPort: v.number(),
      hostHeader: v.union(v.literal('any'), v.literal('hostname')),
      internal: v.array(
        v.object({
          inboundTag: v.string(),
          listen: v.string(),
          port: v.number(),
          path: v.string(),
          upstream: v.optional(v.literal('h2c')),
        }),
      ),
    }),
  ),
  explicitHostname: v.optional(v.string()),
  originAddressOverride: v.optional(v.union(v.string(), v.null())),
  publishV6: v.optional(v.boolean()),
  nodePort: v.optional(v.number()),
  countryCode: v.optional(v.union(v.string(), v.null())),
});

/**
 * What a change of a node's machine settings writes besides them: a new
 * machine revision (evidence kept only where it still holds, the review
 * dropped), a new desired hash and generation, and no activation run of the
 * old revisions left to commit.
 */

/** The tokens a node reported with, the new one last, at most 20 (`tokenIds`). */
function withToken(
  ids: Id<'apiTokens'>[] | undefined,
  tokenId: Id<'apiTokens'>,
): Id<'apiTokens'>[] {
  return [...(ids ?? []).filter((t) => t !== tokenId), tokenId].slice(-20);
}

/**
 * A held endpoint as the views carry it (the Servers page and the role's own
 * view): what was reported, beside where FCP has the node now. Null when
 * nothing waits. Only this node's own addresses, never a secret.
 */
export function pendingEndpointView(i: Intent) {
  const p = i.pendingEndpoint;
  if (!p) return null;
  return {
    managementAddress: p.management.address,
    managementPort: p.management.port,
    publicV4: p.publicIps.v4 ?? null,
    publicV6: p.publicIps.v6 ?? null,
    current: {
      managementAddress: i.observed.management.address,
      managementPort: i.observed.management.port,
      publicV4: i.observed.publicIps.v4 ?? null,
      publicV6: i.observed.publicIps.v6 ?? null,
    },
    at: new Date(p.at).toISOString(),
  };
}

/** Two held endpoints are the same report (the time aside). */
function sameEndpoint(
  a: Intent['pendingEndpoint'],
  b: NonNullable<Intent['pendingEndpoint']>,
): boolean {
  return (
    !!a &&
    a.management.address === b.management.address &&
    a.management.port === b.management.port &&
    (a.publicIps.v4 ?? null) === (b.publicIps.v4 ?? null) &&
    (a.publicIps.v6 ?? null) === (b.publicIps.v6 ?? null)
  );
}

/**
 * An admin's decision on an address the role reported for an enrolled node
 * (held by `enroll`). Approve: the node moves exactly as a report used to move
 * it (`movedEndpoint`: a new machine revision, a live node closed for
 * maintenance until Finish maintenance), and the reconcile then writes the new
 * panel address and origin record. Reject: the held report is dropped; the
 * role's next run that reports it again holds it again.
 */
export const decideEndpoint = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    approve: v.boolean(),
    /** When the report the admin looked at was held (the view's `pendingEndpoint.at`). */
    expectedAt: v.string(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { intentId, approve, expectedAt, actorAdminId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return refuse('not_found', 'No such node');
    const p = intent.pendingEndpoint;
    if (!p) return refuse('servers.no_pending_endpoint', 'No new address is waiting for this node');
    // The decision is about the report the admin saw: a later report that
    // replaced it is never approved (or dropped) in its place.
    if (new Date(p.at).toISOString() !== expectedAt)
      refuse(
        'servers.endpoint_changed',
        'The node role reported another address since. Look at it again',
      );
    if (intent.state === 'retiring' || intent.state === 'retired')
      refuse('servers.node_retiring', 'This node is being retired');
    const now = Date.now();
    const server = await ctx.db.get(intent.backendServerId);
    const audit = (action: string) =>
      writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: actorAdminId ?? undefined,
        action,
        targetType: 'panel_node_intent',
        targetId: intentId,
        payload: { backendSlug: server?.slug ?? '', name: intent.name },
      });
    if (!approve) {
      await ctx.db.patch(intentId, { pendingEndpoint: undefined, updatedAt: now });
      await audit('servers.node.endpoint_rejected');
      return { approved: false };
    }
    if (!(await resolveServerConfig(ctx.db)).manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    const observedNow = {
      ...intent.observed,
      management: p.management,
      publicIps: p.publicIps,
      at: now,
    };
    const reported: Intent = { ...intent, observed: observedNow, pendingEndpoint: undefined };
    await ctx.db.patch(intentId, {
      observed: observedNow,
      pendingEndpoint: undefined,
      // A new machine revision, desired hash and generation, closing a live node.
      ...(await movedEndpoint(ctx, reported, now)),
      updatedAt: now,
    });
    await audit('servers.node.endpoint_approved');
    await scheduleReconcile(ctx, (await ctx.db.get(intentId))!);
    return { approved: true };
  },
});

/** Where the node is reached moved: its management address, its public v4, or a v6 it publishes. */
function endpointMoved(intent: Intent, o: Infer<typeof observed>): boolean {
  const was = intent.observed;
  return (
    was.management.address !== o.management.address ||
    (was.publicIps.v4 ?? null) !== (o.publicIps.v4 ?? null) ||
    (intent.settings.publishV6 && (was.publicIps.v6 ?? null) !== (o.publicIps.v6 ?? null))
  );
}

/**
 * The role reported the node at another address (docs/servers.md "Node
 * registration"). What was proved at the old one (the machine check, the
 * ingress, a direct tick, the standbys) no longer holds: a new machine
 * revision, applied and checked again. A node members are served from closes
 * HERE, in the report's own transaction, before a reconcile rewrites its
 * origin record or its addresses: whoever holds the node's token never moves
 * where members go. It reopens only through Finish maintenance and a fresh
 * approval. `intent` carries the new observations.
 */
async function movedEndpoint(ctx: MutationCtx, intent: Intent, now: number) {
  const patch = await revisedForSettings(ctx, intent, intent.settings, now);
  const d = intent.delivery.disposition;
  if (d !== 'live' && d !== 'activating') return patch;
  patch.delivery = { ...intent.delivery, disposition: d === 'live' ? 'unavailable' : 'staged' };
  if (d === 'live')
    patch.maintenance = intent.maintenance ?? {
      id: crypto.randomUUID(),
      reason: 'drift',
      since: now,
    };
  await bumpGateVersion(ctx, intent.backendServerId);
  if (d === 'live') await scheduleMirrorRefresh(ctx);
  const server = await ctx.db.get(intent.backendServerId);
  await writeAuditLog(ctx, {
    actorType: 'system',
    action: 'servers.node.drift',
    targetType: 'panel_node_intent',
    targetId: intent._id,
    payload: {
      backendSlug: server?.slug ?? '',
      name: intent.name,
      kind: 'endpoint',
      wasLive: d === 'live',
    },
  });
  return patch;
}

/**
 * Change FCP-owned machine settings. A change that rewrites the running path
 * is applied in place and needs an explicit maintenance transition (the node
 * is closed until re-approved); a change that only adds a path is preparable.
 */
export const patchSettings = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    patch: settingsPatch,
    maintenance: v.optional(v.boolean()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const intent = await ctx.db.get(a.intentId);
    if (!intent) return refuse('not_found', 'No such node');
    if (intent.state === 'retiring' || intent.state === 'retired')
      refuse('servers.node_retiring', 'This node is being retired');
    const p = a.patch;
    const s = intent.settings;
    const next: Intent['settings'] = { ...s };
    let addsPath = false;
    let rewritesPath = false;
    if (p.ingress !== undefined) {
      if (!s.ingress) addsPath = true;
      else {
        const same = (x: typeof p.ingress, y: NonNullable<typeof s.ingress>) =>
          x.externalPort === y.externalPort &&
          x.hostHeader === y.hostHeader &&
          y.internal.every((r) =>
            x.internal.some(
              (q) => q.inboundTag === r.inboundTag && q.port === r.port && q.path === r.path,
            ),
          );
        if (!same(p.ingress, s.ingress)) rewritesPath = true;
        else if (p.ingress.internal.length > s.ingress.internal.length) addsPath = true;
      }
      next.ingress = p.ingress;
    }
    if (p.explicitHostname !== undefined) {
      if (!HOSTNAME_RE.test(p.explicitHostname)) refuse('validation', 'Not a hostname');
      if (s.explicitHostname !== p.explicitHostname) rewritesPath = true;
      next.explicitHostname = p.explicitHostname.toLowerCase();
      next.originHostnameSource = 'explicit';
      await assertOriginNameFree(
        ctx,
        intent.backendServerId,
        await ctx.db
          .query('panelSetups')
          .withIndex('by_server', (q) => q.eq('backendServerId', intent.backendServerId))
          .unique(),
        next.explicitHostname,
        intent._id,
      );
    }
    if (p.originAddressOverride !== undefined) {
      if ((s.originAddressOverride ?? null) !== p.originAddressOverride) rewritesPath = true;
      next.originAddressOverride = p.originAddressOverride ?? undefined;
    }
    if (p.publishV6 !== undefined && p.publishV6 !== s.publishV6) {
      // Publishing v6 adds a record; withdrawing it rewrites what resolves.
      if (p.publishV6) addsPath = true;
      else rewritesPath = true;
      next.publishV6 = p.publishV6;
    }
    if (p.nodePort !== undefined && p.nodePort !== s.nodePort) {
      if (!Number.isInteger(p.nodePort) || p.nodePort < 1 || p.nodePort > 65535)
        refuse('validation', 'A port is 1 to 65535');
      rewritesPath = true;
      next.nodePort = p.nodePort;
    }
    if (p.countryCode !== undefined) {
      if (p.countryCode !== null && !/^[A-Za-z]{2}$/.test(p.countryCode))
        refuse('validation', 'A country is two letters');
      // Cleared is the backend's own "no country", written to its row like any other.
      next.countryCode = p.countryCode?.toUpperCase() ?? NO_COUNTRY;
    }
    const kind = classifyChange({ addsPath, rewritesPath });
    if (kind === 'none' && p.countryCode === undefined) refuse('validation', 'Nothing to change');
    // A new machine revision waits for the role to apply it, and the role never
    // runs for an adopted machine: the node would stay closed for good.
    if (kind !== 'none' && intent.adopted)
      refuse(
        'servers.node_adopted',
        'This node was adopted as it was: the node role never applies machine settings to it',
      );
    const now = Date.now();
    let patch: Partial<Intent> = { settings: next, updatedAt: now };
    if (kind !== 'none') {
      if (kind === 'in_place' && intent.delivery.disposition === 'live' && !a.maintenance)
        refuse(
          'servers.maintenance_required',
          'This change rewrites the running path. Start it as a maintenance transition',
        );
      patch = await revisedForSettings(ctx, intent, next, now);
      if (kind === 'in_place' && intent.delivery.disposition === 'live') {
        patch.delivery = { ...intent.delivery, disposition: 'unavailable' };
        patch.maintenance = {
          id: crypto.randomUUID(),
          reason: 'settings',
          since: now,
          byAdminId: a.actorAdminId,
        };
        await bumpGateVersion(ctx, intent.backendServerId);
        // Mirror objects are static: they follow a closed gate only when rewritten.
        await scheduleMirrorRefresh(ctx);
      }
    }
    await ctx.db.patch(intent._id, patch);
    const server = await ctx.db.get(intent.backendServerId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'servers.node.settings',
      targetType: 'panel_node_intent',
      targetId: intent._id,
      payload: { backendSlug: server?.slug ?? '', name: intent.name, change: kind },
    });
    const next2 = (await ctx.db.get(intent._id))!;
    if (kind !== 'none') await scheduleReconcile(ctx, next2);
    // A country alone moves no revision, but it is the backend row's to carry:
    // reconciled now (an attempt that read the old one is fenced and runs again).
    else await reconcileOrFence(ctx, next2);
    return { change: kind, machineRevision: next2.machineRevision };
  },
});

/**
 * The backend's setup is ready (a run of it finished, or a change of the
 * zone was recorded in place; docs/servers.md "Changing a backend's setup").
 * Nothing here runs while it is not: a node reconciled meanwhile could read
 * nothing, so its attempt let the claim go and left it pending
 * (`releaseOvertaken`).
 *
 * With a zone for origin names, each WebSocket node enrolled while there was
 * none, blocked waiting for a name (`servers.origin_hostname_missing`), takes
 * its managed name `<label>.<zone>` as if the zone had been there when it
 * enrolled. Only those: a node with a hostname of its own keeps it, an adopted
 * one keeps whatever fronts it, a retiring one is left alone, and one that was
 * ever live is never renamed from here. None of them has served a member: the
 * node gets a new machine revision for the role to apply.
 *
 * A move to another zone (or none) renamed the nodes nothing relies on in the
 * setup change itself (`backendSetup.moveUnheldOriginNames`): they are pending
 * here and reconciled with the rest.
 *
 * Then every pending node no attempt holds is reconciled, so neither waits for
 * the sweep.
 */
export const afterSetupReady = internalMutation({
  args: { backendServerId: v.id('backendServers') },
  handler: async (ctx, { backendServerId: sid }) => {
    const setup = await readySetup(ctx, sid);
    if (!setup) return { named: 0, reconciled: 0 };
    const wsModes = new Set(setup.modes.filter((m) => isWs(m.shape)).map((m) => m.slug));
    const server = await ctx.db.get(sid);
    const now = Date.now();
    let named = 0;
    let reconciled = 0;
    for (const intent of await ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server_name', (q) => q.eq('backendServerId', sid))
      .collect()) {
      const s = intent.settings;
      if (
        setup.originDns &&
        wsModes.has(modeSlug(intent)) &&
        s.originHostnameSource === 'explicit' &&
        !s.explicitHostname &&
        !adoptionOf(intent) &&
        intent.state !== 'retiring' &&
        intent.state !== 'retired' &&
        !intent.delivery.exposure.everLive
      ) {
        await ctx.db.patch(intent._id, {
          ...(await revisedForSettings(
            ctx,
            intent,
            { ...s, originHostnameSource: 'managed' },
            now,
          )),
          // No longer blocked for a name: pending until reconciled.
          state: 'pending',
          code: undefined,
        });
        await writeAuditLog(ctx, {
          actorType: 'system',
          action: 'servers.node.settings',
          targetType: 'panel_node_intent',
          targetId: intent._id,
          payload: { backendSlug: server?.slug ?? '', name: intent.name, change: 'origin_name' },
        });
        named++;
      }
      const current = (await ctx.db.get(intent._id))!;
      if (current.state === 'pending' && (await scheduleReconcile(ctx, current))) reconciled++;
    }
    return { named, reconciled };
  },
});

// --- the applied report (the role) ----------------------------------------------------------------

export const applied = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    appliedRevision: v.number(),
    certificateReady: v.optional(v.boolean()),
    nodeStarted: v.boolean(),
    /**
     * The ports the node's firewall lets in after this run, each with the
     * protocol it opened: confirms this node's pending port changes for that
     * (port, protocol) only (backendPortChanges.ts). Absent = no claim.
     */
    firewallPorts: v.optional(
      v.array(
        v.object({ port: v.number(), protocol: v.union(v.literal('tcp'), v.literal('udp')) }),
      ),
    ),
    /** The local WARP proxy as this run left it (convex/egress.ts). Absent = not handled. */
    egressWarp: v.optional(v.object({ ready: v.boolean(), port: v.number() })),
    /** The node-local DNS resolver as this run left it (convex/nodeResolver.ts). Absent = not handled. */
    nodeResolver: v.optional(v.object({ ready: v.boolean(), port: v.number() })),
    /**
     * The cover-site router ports (lib/backend/sniRouter.ts `ROUTER_PORT_RANGE`)
     * nothing listens on after this run (convex/sniRouter.ts). Absent = not handled.
     */
    routerPortsFree: v.optional(v.array(v.number())),
  },
  handler: async (ctx, a) => {
    const intent = await ctx.db.get(a.intentId);
    if (!intent) return refuse('not_found', 'No such node');
    if (intent.state === 'retiring' || intent.state === 'retired')
      refuse('servers.node_retiring', 'This node is being retired');
    // No role runs an adopted machine: a report for it confirms nothing.
    if (intent.adopted)
      refuse(
        'servers.node_adopted',
        'This node was adopted as it was. The node role does not run its machine',
      );
    if (a.appliedRevision < intent.machineRevision)
      refuse(
        'servers.revision_stale',
        `The machine configuration moved to revision ${intent.machineRevision}. Run the role again`,
      );
    if (a.appliedRevision > intent.machineRevision)
      refuse('servers.revision_unknown', 'That machine revision was never served for this node');
    const now = Date.now();
    // The first report of a node handed to the role completes the takeover.
    if (intent.takeover?.state === 'enrolled') {
      await ctx.db.patch(intent._id, {
        takeover: { ...intent.takeover, state: 'done', doneAt: now },
      });
      const server = await ctx.db.get(intent.backendServerId);
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'servers.node.takeover_done',
        targetType: 'panel_node_intent',
        targetId: intent._id,
        payload: { backendSlug: server?.slug ?? '', name: intent.name, nodeStarted: a.nodeStarted },
      });
    }
    // A record of this role run, bound to the revision it applied.
    const egressWarp = a.egressWarp
      ? { ...a.egressWarp, appliedRevision: a.appliedRevision, verifiedAt: now }
      : undefined;
    const nodeResolver = a.nodeResolver
      ? { ...a.nodeResolver, appliedRevision: a.appliedRevision, verifiedAt: now }
      : undefined;
    const routerPorts = a.routerPortsFree
      ? {
          free: a.routerPortsFree.filter(
            (p) => p >= ROUTER_PORT_RANGE.min && p <= ROUTER_PORT_RANGE.max,
          ),
          appliedRevision: a.appliedRevision,
          verifiedAt: now,
        }
      : undefined;
    // The firewall report holds whatever the revision: a run that only opened
    // a port reports the same machine revision again.
    if (a.firewallPorts) {
      await confirmFromRole(ctx, intent, a.firewallPorts);
      await confirmExtraModesFromRole(ctx, intent, a.firewallPorts);
    }
    // Idempotent: the same revision reported again changes nothing but the report.
    if (intent.appliedRevision === a.appliedRevision) {
      await ctx.db.patch(intent._id, {
        appliedReport: { certificateReady: a.certificateReady, nodeStarted: a.nodeStarted },
        appliedAt: now,
        updatedAt: now,
        // Each run affirms WARP and the resolver again: a report without one clears the last.
        egressWarp,
        nodeResolver,
        routerPorts,
      });
      await scheduleReconcile(ctx, (await ctx.db.get(intent._id))!);
      return { stage: intent.activation.stage, repeated: true };
    }
    const evidence: Evidence[] = [
      ...intent.activation.evidence.filter((e) => e.kind !== 'machine_applied'),
      { kind: 'machine_applied', machineRevision: a.appliedRevision, at: now },
    ];
    const stage: Stage =
      intent.activation.stage === 'registered' || intent.activation.stage === 'bootstrap_available'
        ? 'machine_applied'
        : intent.activation.stage;
    await ctx.db.patch(intent._id, {
      appliedRevision: a.appliedRevision,
      appliedAt: now,
      appliedReport: { certificateReady: a.certificateReady, nodeStarted: a.nodeStarted },
      egressWarp,
      nodeResolver,
      routerPorts,
      activation: { ...intent.activation, evidence, stage },
      updatedAt: now,
    });
    await scheduleReconcile(ctx, (await ctx.db.get(intent._id))!);
    return { stage, repeated: false };
  },
});

// --- what the run reads and records ----------------------------------------------------------------

/** Being retired: the node is the retirement's alone, and no attempt reads or records it. */
const retiring = (i: Intent): boolean => i.state === 'retiring' || i.state === 'retired';

export const loadForRun = internalQuery({
  args: fence,
  handler: async (ctx, f) => {
    const intent = await ctx.db.get(f.intentId);
    if (!intent || !fenceHolds(intent, f) || retiring(intent)) return null;
    return loadContext(ctx, intent);
  },
});

async function loadContext(ctx: QueryCtx, intent: Intent) {
  const sid = intent.backendServerId;
  const server = await ctx.db.get(sid);
  if (!server) return null;
  const setup = await readySetup(ctx, sid);
  if (!setup) return null;
  const node = intent.nodeUuid
    ? await ctx.db
        .query('panelNodes')
        .withIndex('by_server_uuid', (q) =>
          q.eq('backendServerId', sid).eq('nodeUuid', intent.nodeUuid!),
        )
        .unique()
    : ((
        await ctx.db
          .query('panelNodes')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .collect()
      ).find((n) => n.name === intent.name) ?? null);
  const profile = await ctx.db
    .query('panelProfiles')
    .withIndex('by_server_uuid', (q) =>
      q.eq('backendServerId', sid).eq('profileUuid', setup.profileUuid!),
    )
    .unique();
  const hosts = await ctx.db
    .query('panelHosts')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .collect();
  const hostname = originHostnameOf(intent, setup);
  const mode = modeEntry(setup, modeSlug(intent));
  const t = transportFor(setup, modeSlug(intent));
  const inbound = profile?.inbounds.find((i) => i.inboundUuid === t.uuid) ?? null;
  // A rename in flight moves the node's name and its addresses' remarks; the
  // run waits for it (the rename reconciles the node when it is done).
  const renaming = (
    await ctx.db
      .query('panelNodeRenames')
      .withIndex('by_state', (q) => q.eq('state', 'running'))
      .collect()
  ).some((r) => r.backendServerId === sid && r.intentId === intent._id);
  return {
    intent,
    renaming,
    server: { _id: server._id, backend: server.backend, config: server.config, slug: server.slug },
    setup,
    mode: { slug: mode.slug, name: mode.name, shape: mode.shape },
    transport: t,
    node,
    profile: profile
      ? { changeToken: profile.changeToken, foreignEditAt: profile.foreignEditAt }
      : null,
    inbound,
    // A direct node's own addresses, one per family name.
    addresses: addressesOf(intent, hosts, {
      uuid: t.uuid,
      serverNames: [
        ...new Set([...(inbound?.reality?.serverNames ?? []), ...(t.serverNames ?? [])]),
      ],
    }),
    hostname,
    originAddress: originAddressOf(intent, hostname),
    ingress: ingressOf(intent, hostname),
    egress: await bootstrapEgressFor(ctx, intent),
  };
}
export type IntentContext = NonNullable<Awaited<ReturnType<typeof loadContext>>>;

const progressPatch = v.object({
  state: v.optional(v.union(v.literal('pending'), v.literal('ready'), v.literal('blocked'))),
  code: v.optional(v.union(v.string(), v.null())),
  nodeUuid: v.optional(v.string()),
  addressUuids: v.optional(v.array(v.string())),
  configRevision: v.optional(v.string()),
  authRevision: v.optional(v.union(v.string(), v.null())),
  deliveryRevision: v.optional(v.string()),
  stage: v.optional(v.string()),
  addEvidence: v.optional(
    v.array(
      v.object({
        kind: v.string(),
        machineRevision: v.number(),
        configRevision: v.optional(v.string()),
        authRevision: v.optional(v.string()),
        deliveryRevision: v.optional(v.string()),
        at: v.number(),
        detail: v.optional(v.string()),
      }),
    ),
  ),
  origin: v.optional(
    v.object({
      hostname: v.optional(v.string()),
      address: v.optional(v.string()),
      dns: v.union(
        v.literal('none'),
        v.literal('pending'),
        v.literal('created'),
        v.literal('resolves'),
        v.literal('conflict'),
      ),
    }),
  ),
  release: v.optional(v.boolean()),
  // How many of an adopted node's `portMoves` (the first ones) are applied.
  portMovesApplied: v.optional(v.number()),
});

type ProgressPatch = Infer<typeof progressPatch>;

/**
 * Record the revisions a run observed. A move under evidence already taken
 * (the profile token, the transport, the REALITY material) or a direct node's
 * endpoint moving under its Host is OBSERVED DRIFT (docs/servers.md "Node
 * lifecycle"): the invalidated evidence goes, running activations are
 * superseded, and a live node closes under a maintenance transition until it
 * is re-verified and re-approved. FCP never claims the approved configuration
 * is still served.
 */
export const observeRevisions = internalMutation({
  args: {
    ...fence,
    configRevision: v.string(),
    authRevision: v.union(v.string(), v.null()),
    hostMoved: v.boolean(),
    // A family name a direct node has no address for yet: a candidate change,
    // never drift. The committed addresses keep serving; the node needs its
    // isolated tick and an approval again before the new one is delivered.
    addressAdded: v.optional(v.boolean()),
    // The profile token moved through FCP's own ledger (a family rollout,
    // a hardening), not somebody else's edit: nothing the node serves broke.
    ownChange: v.boolean(),
  },
  handler: async (
    ctx,
    { configRevision, authRevision, hostMoved, addressAdded, ownChange, ...f },
  ) => {
    const intent = await ctx.db.get(f.intentId);
    if (!intent || !fenceHolds(intent, f) || retiring(intent))
      return { ok: false as const, drift: false };
    const now = Date.now();
    const configMoved =
      intent.configRevision !== undefined && intent.configRevision !== configRevision;
    const authMoved =
      intent.configRevision !== undefined && (intent.authRevision ?? null) !== authRevision;
    const revisionMoved = configMoved || authMoved;
    const patch: Partial<Intent> = {
      configRevision,
      authRevision: authRevision ?? undefined,
      claim: { attemptId: f.attemptId, expiresAt: now + CLAIM_LEASE_MS },
      updatedAt: now,
    };
    // FCP's own write of the profile (never the authentication material, never
    // an endpoint move): the evidence and the approval are re-stamped to the
    // new revision, since what members hold still works; a run in flight is
    // superseded (its snapshot names the old revision) and is approved again.
    // A family name that ARRIVED is the same kind of change: the committed
    // addresses keep serving while the new one is prepared, but it is not
    // verified or approved, so the isolated tick and the approval are taken
    // again and the commit promotes the whole set.
    const candidateOnly =
      (configMoved && !authMoved && ownChange && !hostMoved) ||
      (!revisionMoved && !hostMoved && addressAdded === true);
    if (candidateOnly) {
      const restamp = <E extends { configRevision?: string }>(e: E): E =>
        e.configRevision !== undefined ? { ...e, configRevision } : e;
      const d = intent.delivery.disposition;
      const evidence = (
        addressAdded
          ? intent.activation.evidence.filter((e) => e.kind !== 'direct_confirmed')
          : intent.activation.evidence
      ).map(restamp);
      patch.activation = {
        ...intent.activation,
        evidence,
        stage: addressAdded
          ? stageAfterChange(intent.activation.stage, evidence)
          : intent.activation.stage === 'activating'
            ? 'awaiting_approval'
            : intent.activation.stage,
        reviewHash: undefined,
        currentRunId: undefined,
      };
      if (intent.approved) patch.approved = { ...intent.approved, configRevision };
      if (d === 'activating') patch.delivery = { ...intent.delivery, disposition: 'staged' };
      for (const r of await ctx.db
        .query('panelActivationRuns')
        .withIndex('by_intent', (q) => q.eq('intentId', intent._id))
        .collect())
        if (r.state === 'running' || r.state === 'blocked' || r.state === 'review')
          await ctx.db.patch(r._id, { state: 'superseded', updatedAt: now });
      // The candidate resource set changes (an address is about to be created),
      // and every render carries the gate version it was made under.
      if (addressAdded) await bumpGateVersion(ctx, intent.backendServerId);
      await dropStaleAppCheck(ctx, intent, evidence, patch);
      await ctx.db.patch(f.intentId, patch);
      return { ok: true as const, drift: false };
    }
    const revs: Revisions = {
      machineRevision: intent.machineRevision,
      configRevision,
      authRevision: authRevision ?? undefined,
      deliveryRevision: intent.deliveryRevision ?? '',
    };
    const evidence = retainEvidence(intent.activation.evidence, revs).filter(
      (e) => !((hostMoved || addressAdded) && e.kind === 'direct_confirmed'),
    );
    const d = intent.delivery.disposition;
    const drift =
      evidence.length < intent.activation.evidence.length ||
      ((revisionMoved || hostMoved) &&
        (!!intent.activation.currentRunId || d === 'live' || d === 'activating'));
    if (drift) {
      patch.activation = {
        ...intent.activation,
        evidence,
        stage: stageAfterChange(intent.activation.stage, evidence),
        reviewHash: undefined,
        currentRunId: undefined,
      };
      for (const r of await ctx.db
        .query('panelActivationRuns')
        .withIndex('by_intent', (q) => q.eq('intentId', intent._id))
        .collect())
        if (r.state === 'running' || r.state === 'blocked' || r.state === 'review')
          await ctx.db.patch(r._id, { state: 'superseded', updatedAt: now });
      if (d === 'live') {
        patch.delivery = { ...intent.delivery, disposition: 'unavailable' };
        patch.maintenance = intent.maintenance ?? {
          id: crypto.randomUUID(),
          reason: 'drift',
          since: now,
        };
      } else if (d === 'activating') patch.delivery = { ...intent.delivery, disposition: 'staged' };
      await bumpGateVersion(ctx, intent.backendServerId);
      if (d === 'live') await scheduleMirrorRefresh(ctx);
      await dropStaleAppCheck(ctx, intent, evidence, patch);
      const server = await ctx.db.get(intent.backendServerId);
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'servers.node.drift',
        targetType: 'panel_node_intent',
        targetId: intent._id,
        payload: {
          backendSlug: server?.slug ?? '',
          name: intent.name,
          kind: revisionMoved ? 'revision' : 'endpoint',
          wasLive: d === 'live',
        },
      });
    }
    await ctx.db.patch(f.intentId, patch);
    return { ok: true as const, drift };
  },
});

/**
 * When a change takes `direct_confirmed` away (an address arrived, the Host moved,
 * the revisions moved), the app check that earned it no longer proves the node:
 * forget it and check again. Kept, it would read `passed` while the node waits at
 * machine_ready, and the revision-only test in verifyMachine would never rerun it.
 */
async function dropStaleAppCheck(
  ctx: MutationCtx,
  intent: Intent,
  evidence: Intent['activation']['evidence'],
  patch: Partial<Intent>,
) {
  const had = intent.activation.evidence.some((e) => e.kind === 'direct_confirmed');
  if (!had || evidence.some((e) => e.kind === 'direct_confirmed') || !intent.appCheck) return;
  patch.appCheck = undefined;
  await ctx.scheduler.runAfter(0, internal.nodeAppCheck.run, { intentId: intent._id });
}

/** Record progress of the fenced run; extends the lease, or releases it when the run is done. */
export const progress = internalMutation({
  args: { ...fence, patch: progressPatch },
  handler: async (ctx, { patch, ...f }) => {
    const intent = await ctx.db.get(f.intentId);
    // A retirement fences every attempt that read the node before it; this
    // holds even for one whose lease it did not move (nothing puts the node
    // back to pending or ready).
    if (!intent || !fenceHolds(intent, f) || retiring(intent)) return { ok: false as const };
    const now = Date.now();
    const next: Partial<Intent> = { updatedAt: now };
    if (patch.state !== undefined) next.state = patch.state;
    if (patch.code !== undefined) next.code = patch.code ?? undefined;
    if (patch.nodeUuid !== undefined) next.nodeUuid = patch.nodeUuid;
    if (patch.addressUuids !== undefined) next.addressUuids = patch.addressUuids;
    if (patch.configRevision !== undefined) next.configRevision = patch.configRevision;
    if (patch.authRevision !== undefined) next.authRevision = patch.authRevision ?? undefined;
    if (patch.deliveryRevision !== undefined) next.deliveryRevision = patch.deliveryRevision;
    if (patch.origin !== undefined) next.origin = patch.origin;
    if (patch.portMovesApplied !== undefined) {
      const rest = (r: { portMoves?: { inboundUuid: string; from: number; to: number }[] }) => {
        const left = (r.portMoves ?? []).slice(patch.portMovesApplied);
        return left.length > 0 ? left : undefined;
      };
      if (intent.adopted) next.adopted = { ...intent.adopted, portMoves: rest(intent.adopted) };
      else if (intent.takenOver)
        next.takenOver = { ...intent.takenOver, portMoves: rest(intent.takenOver) };
    }
    let activation = intent.activation;
    if (patch.addEvidence) {
      const kinds = new Set(patch.addEvidence.map((e) => e.kind));
      activation = {
        ...activation,
        evidence: [...activation.evidence.filter((e) => !kinds.has(e.kind)), ...patch.addEvidence],
      };
    }
    if (patch.stage !== undefined) activation = { ...activation, stage: patch.stage as Stage };
    next.activation = activation;
    next.claim = patch.release
      ? undefined
      : { attemptId: f.attemptId, expiresAt: now + CLAIM_LEASE_MS };
    await ctx.db.patch(f.intentId, next);
    // A run that parks on something that settles by itself is tried again
    // shortly while the role is waiting on it, instead of at the next sweep
    // (up to five minutes later, longer than the role polls).
    const code = patch.code ?? null;
    if (
      patch.release &&
      patch.state === 'pending' &&
      code !== null &&
      QUICK_RETRY_CODES.has(code) &&
      now - lastRoleContact(intent) < QUICK_RETRY_WINDOW_MS
    )
      await ctx.scheduler.runAfter(QUICK_RETRY_MS, internal.nodeIntents.resume, {
        intentId: f.intentId,
      });
    return { ok: true as const };
  },
});

/** Pending codes that clear without anyone acting: a write settling, a read catching up, a node coming up. */
const QUICK_RETRY_CODES = new Set([
  'servers.op_running',
  'servers.observe_lag',
  'servers.node_offline',
  'servers.obligation_unresolved',
  'servers.origin_not_resolving',
  'servers.origin_certificate',
]);
const QUICK_RETRY_MS = 30_000;
/** Only while the role is likely polling: within this long of its last enrollment or report. */
const QUICK_RETRY_WINDOW_MS = 20 * 60_000;
const lastRoleContact = (i: Intent): number => Math.max(i.observed.at, i.appliedAt ?? 0);
/**
 * A role run reported its observations and has not reported applied since:
 * it is between its enrollment and its applied report. A run that never
 * reports is over once the quick-retry window has passed.
 */
const roleRunUnderWay = (i: Intent): boolean =>
  i.observed.at > (i.appliedAt ?? 0) && Date.now() - i.observed.at < QUICK_RETRY_WINDOW_MS;

/** What a front node's origin name must resolve to: its public v4, and its v6 when published. */
function originExpected(i: Intent): { v4: string | null; v6: string | null } {
  return {
    v4: i.observed.publicIps.v4 ?? null,
    v6: i.settings.publishV6 ? (i.observed.publicIps.v6 ?? null) : null,
  };
}

// --- the run: reconcile the backend row, the direct Host and the origin name ----------------------

class Fenced extends Error {}

export const reconcile = internalAction({
  args: fence,
  handler: async (ctx, f): Promise<null> => {
    const load = async () => {
      const c = await ctx.runQuery(internal.nodeIntents.loadForRun, f);
      if (!c) throw new Fenced();
      return c;
    };
    const record = (patch: ProgressPatch) =>
      ctx.runMutation(internal.nodeIntents.progress, { ...f, patch });
    const stop = (state: 'pending' | 'blocked' | 'ready', code: string | null) =>
      record({ state, code, release: true });
    try {
      let c = await load();
      const sid = c.server._id;
      const writes = PROVIDERS[c.server.backend].backendWrites;
      if (!writes) return stop('blocked', 'servers.unsupported_backend').then(() => null);
      const setup = c.setup;
      const t = c.transport;
      const shape = c.mode.shape;
      // A run scheduled or resumed after the write-off switch was turned off
      // parks: the origin DNS writes below do not go through the ledger.
      if (!(await ctx.runQuery(internal.serverAdmin.manageEnabled, {}))) {
        await stop('pending', 'servers.manage_disabled');
        return null;
      }
      if (c.renaming) {
        await stop('pending', 'servers.node_rename_running');
        return null;
      }
      // The observation the row is compared against must be fresh.
      if (!(await observeInstance(ctx, c.server))) {
        await stop('pending', 'servers.observe_failed');
        return null;
      }
      c = await load();

      // 1. The node row: create through the ledger, or bring the fields in line.
      //    An adopted node keeps every transport it served when it was adopted
      //    (members of other groups may reach it on them); FCP's own node
      //    serves its mode's alone.
      // (A node handed to the node role keeps this: `adoptionOf`.)
      const adopted = adoptionOf(c.intent);
      // The node's EXTRA modes (nodeExtraModes.ts) add their own transports
      // once their firewall is confirmed, and keep them until their address
      // is gone; one waiting for its firewall adds nothing.
      const extraTransports = (c.intent.extraModes ?? [])
        .filter((m) => extraTransportOn(m.state, m.hostUuid))
        .map((m) => modeOf(setup, m.slug)?.transport?.uuid)
        .filter((u): u is string => !!u);
      // Its mode's ENCRYPTED TWIN (nodeTwins.ts) is on while the node
      // activates or serves it, and until its address is gone. It is never
      // one of the node's own transports: an adopted node's set (read from
      // its row) would otherwise keep it on after it was removed.
      const twinUuid = modeOf(setup, modeSlug(c.intent))?.twin?.uuid;
      const twinOn =
        !!twinUuid &&
        !!c.intent.twin &&
        twinTransportOn(c.intent.twin.state, c.intent.twin.hostUuid);
      const own = (
        adopted ? (adopted.activeInboundUuids ?? c.node?.activeInboundUuids ?? [t.uuid]) : [t.uuid]
      ).filter((u) => u !== twinUuid);
      const want = {
        address: c.intent.observed.management.address,
        port: c.intent.settings.nodePort,
        countryCode: c.intent.settings.countryCode,
        configProfileUuid: setup.profileUuid!,
        activeInboundUuids: [
          ...new Set([...own, ...extraTransports, ...(twinOn && twinUuid ? [twinUuid] : [])]),
        ],
      };
      const sameSet = (x: readonly string[], y: readonly string[]) =>
        x.length === y.length && x.every((u) => y.includes(u));
      if (!c.node) {
        const { opId } = await ctx.runMutation(internal.backendWrites.requestNodeCreate, {
          backendServerId: sid,
          name: c.intent.name,
          ...want,
        });
        const r = await ctx.runAction(internal.backendWrites.run, { opId });
        if (r.open) {
          await stop('pending', 'servers.op_running');
          return null;
        }
        await observeInstance(ctx, c.server);
        // The node list Edges plans from learns the new node now, not at the
        // next healthcheck (a protect run started meanwhile would not find it).
        try {
          await ctx.runAction(internal.backendNodes.refreshNodeInventory, { backendServerId: sid });
        } catch {
          // Best effort: the healthcheck refreshes the inventory too.
        }
        c = await load();
        if (!c.node) {
          await stop('pending', 'servers.observe_lag');
          return null;
        }
      } else {
        const diff: Record<string, unknown> = {};
        if (c.node.address !== want.address) diff.address = want.address;
        if (c.node.port !== want.port) diff.port = want.port;
        if (want.countryCode && c.node.countryCode !== want.countryCode)
          diff.countryCode = want.countryCode;
        if (
          c.node.configProfileUuid !== want.configProfileUuid ||
          !sameSet(c.node.activeInboundUuids, want.activeInboundUuids)
        ) {
          diff.configProfileUuid = want.configProfileUuid;
          diff.activeInboundUuids = want.activeInboundUuids;
        }
        if (Object.keys(diff).length > 0) {
          let opId: Id<'panelOps'>;
          try {
            ({ opId } = await ctx.runMutation(internal.backendWrites.requestNodeUpdate, {
              backendServerId: sid,
              nodeUuid: c.node.nodeUuid,
              ...diff,
              // The twin's transport may come and go on a node behind a front
              // (the ledger checks that nothing else moves).
              ...(twinUuid ? { twinToggle: true as const } : {}),
            }));
          } catch (err) {
            await stop('blocked', codeOf(err));
            return null;
          }
          const r = await ctx.runAction(internal.backendWrites.run, { opId });
          if (r.open) {
            await stop('pending', 'servers.op_running');
            return null;
          }
          await observeInstance(ctx, c.server);
          c = await load();
        }
      }
      await record({ nodeUuid: c.node!.nodeUuid });

      // 2. Revisions the evidence is bound to. A move under evidence already
      //    taken, or a direct node's endpoint moving under one of its
      //    addresses, is observed drift: evidence goes, a live node closes
      //    (observeRevisions). A direct node has one address per name its
      //    transport lists today (the family's rollouts move that list). An
      //    adopted node's addresses are the ones it came with, under the
      //    operator's remarks and endpoints: FCP neither adds one per name nor
      //    removes one it did not write.
      const configRevision = `${c.profile?.changeToken ?? ''}:${t.uuid}`;
      const authRevision = c.inbound?.realityAuth?.digest ?? null;
      const direct = isDirect(shape);
      const liveNames = c.inbound?.reality?.serverNames ?? t.serverNames ?? [];
      const wanted =
        direct && !adopted
          ? liveNames.map((sni) => ({
              remark: addressRemark(c.intent.name, sni),
              address: c.originAddress,
              port: c.inbound?.port ?? t.port,
              sni,
            }))
          : [];
      // A compact remark is a short tag of the server name: two names may land
      // on the same tag. That is never collapsed into one address silently.
      if (new Set(wanted.map((w) => w.remark)).size < wanted.length) {
        await stop('blocked', 'servers.address_remark_collision');
        return null;
      }
      const moved = c.addresses.filter((h) => {
        const w = wanted.find((x) => x.remark === h.remark);
        return w && (h.address !== w.address || h.port !== w.port || (h.sni ?? null) !== w.sni);
      });
      const extra = adopted
        ? []
        : c.addresses.filter((h) => !wanted.some((w) => w.remark === h.remark));
      // An adopted node's recorded addresses that named a transport's old port
      // follow a settled port change (`adopted.portMoves`, in order); one
      // naming any other port is a forwarder's mapping and keeps it.
      const portMoves = adopted?.portMoves ?? [];
      const repointedOf = (addresses: typeof c.addresses) =>
        addresses.flatMap((h) => {
          let port = h.port;
          for (const m of portMoves)
            if (h.configProfileInboundUuid === m.inboundUuid && port === m.from) port = m.to;
          return port !== h.port ? [{ h, port }] : [];
        });
      // A name the family added: the address for it does not exist yet. What
      // members hold keeps working, so this is not drift; it is a CANDIDATE the
      // node has to be verified and approved for before it is delivered.
      const addressAdded = wanted.some((w) => !c.addresses.some((h) => h.remark === w.remark));
      const rev = await ctx.runMutation(internal.nodeIntents.observeRevisions, {
        ...f,
        configRevision,
        authRevision,
        addressAdded,
        hostMoved: moved.length > 0 || extra.length > 0 || repointedOf(c.addresses).length > 0,
        // The observer marks a token move nobody's ledger op expected as a
        // foreign edit; anything else was FCP's own write.
        ownChange: !c.profile?.foreignEditAt,
      });
      if (!rev.ok) throw new Fenced();
      c = await load();

      // 3. A direct node's addresses: created DISABLED, one per name;
      //    activation enables them. A moved endpoint is written to the
      //    existing address and a name that left is removed: the gate closed
      //    above when those were committed, so members never hold a dead
      //    tuple as approved. A name that arrived is a new address (a
      //    candidate until the next commit).
      if (direct) {
        // One write at a time: each request is claimed, sent and looked at
        // before the next is made. Started together, a refusal of one left the
        // rest as unhandled rejections, which on the backend ended the whole
        // run before it could record why (the node sat in `pending` with no
        // code until its lease expired).
        const ops: (() => Promise<{ opId: Id<'panelOps'> }>)[] = [];
        for (const w of wanted) {
          const have = c.addresses.find((h) => h.remark === w.remark);
          if (!have)
            ops.push(() =>
              ctx.runMutation(internal.backendWrites.requestAddressCreate, {
                backendServerId: sid,
                ...w,
                fingerprint: 'chrome',
                securityLayer: 'DEFAULT',
                isDisabled: true,
                inboundUuid: t.uuid,
                actorRun: `node:${c.intent._id}`,
              }),
            );
          else if (moved.some((m) => m.hostUuid === have.hostUuid))
            ops.push(() =>
              ctx.runMutation(internal.backendWrites.requestAddressUpdate, {
                backendServerId: sid,
                hostUuid: have.hostUuid,
                address: w.address,
                port: w.port,
                sni: w.sni,
                actorRun: `node:${c.intent._id}`,
              }),
            );
        }
        for (const h of extra)
          ops.push(() =>
            ctx.runMutation(internal.backendWrites.requestAddressDelete, {
              backendServerId: sid,
              hostUuid: h.hostUuid,
              actorRun: `node:${c.intent._id}`,
            }),
          );
        for (const { h, port } of repointedOf(c.addresses))
          ops.push(() =>
            ctx.runMutation(internal.backendWrites.requestAddressUpdate, {
              backendServerId: sid,
              hostUuid: h.hostUuid,
              port,
              actorRun: `node:${c.intent._id}`,
            }),
          );
        if (ops.length > 0) {
          for (const make of ops) {
            const { opId } = await make();
            const r = await ctx.runAction(internal.backendWrites.run, { opId });
            if (r.open) {
              await stop('pending', 'servers.op_running');
              return null;
            }
          }
          await observeInstance(ctx, c.server);
          c = await load();
        }
        await record({ addressUuids: c.addresses.map((h) => h.hostUuid) });
      }
      // The moves this run read are done once the backend shows them (a later
      // change appends after them). A write that did not land is tried again.
      if (portMoves.length > 0) {
        if (repointedOf(c.addresses).length > 0) {
          await stop('pending', 'servers.observe_lag');
          return null;
        }
        await record({ portMovesApplied: portMoves.length });
      }

      // 4. A WebSocket node's origin name: obligations through the node runtime.
      //    An adopted node fronted by an edge FCP does not run keeps its own name.
      if (isWs(shape) && !adoptionOf(c.intent)?.externallyFronted) {
        if (!c.hostname) {
          // A name it had (its backend's zone was taken away) is withdrawn
          // first, through its own obligation: nothing FCP wrote stays behind.
          const gone = await ctx.runAction(internal.nodeIntentDnsOps.ensureOriginDns, f);
          if (gone.state === 'unresolved') {
            await stop('pending', 'servers.obligation_unresolved');
            return null;
          }
          await stop('blocked', 'servers.origin_hostname_missing');
          return null;
        }
        const dns = await ctx.runAction(internal.nodeIntentDnsOps.ensureOriginDns, f);
        if (dns.state === 'conflict') {
          await stop('blocked', 'servers.origin_name_taken');
          return null;
        }
        if (dns.state === 'unresolved') {
          await stop('pending', 'servers.obligation_unresolved');
          return null;
        }
        // The role waits for `resolves` before it sets the machine up (ACME
        // needs the name) and reports applied only after that: proved here,
        // by DNS alone, never left to the machine check that follows the
        // report. Proof once taken holds while the records stay (above).
        if (dns.state === 'created' || dns.state === 'kept') {
          c = await load();
          if (c.intent.origin.dns !== 'resolves') {
            const r = await ctx.runAction(internal.nodeIntentOps.checkOriginResolves, {
              hostname: c.hostname!,
              expected: originExpected(c.intent),
            });
            if (!r.resolves) {
              await stop('pending', 'servers.origin_not_resolving');
              return null;
            }
            await record({
              origin: { hostname: c.hostname, address: c.originAddress, dns: 'resolves' },
            });
          }
        }
      }

      // 5. Machine readiness, once the role has applied the current revision.
      //    While a role run is under way (it reported its observations since
      //    its last applied report), the role is setting the machine up now and
      //    waits for this run's `ready` before it goes on: the machine is
      //    looked at when that run reports, never held against it before; a
      //    run that never reports, once its window is over.
      c = await load();
      if (c.intent.appliedRevision === c.intent.machineRevision) {
        if (roleRunUnderWay(c.intent)) {
          await ctx.scheduler.runAfter(
            Math.max(0, c.intent.observed.at + QUICK_RETRY_WINDOW_MS - Date.now()),
            internal.nodeIntents.afterRoleRunWindow,
            { intentId: f.intentId, observedAt: c.intent.observed.at },
          );
        } else {
          const ready = await verifyMachine(ctx, f, c);
          if (!ready.ok) {
            await stop('pending', ready.code);
            return null;
          }
        }
      }
      await stop('ready', null);
      return null;
    } catch (err) {
      if (!(err instanceof Fenced)) {
        // A write still in flight on the same item (an earlier attempt's create
        // the backend has not shown yet) settles by itself: park, never block.
        // An outcome nobody knows (`servers.op_uncertain`) needs an operator.
        const code = codeOf(err);
        await stop(code === 'servers.op_running' ? 'pending' : 'blocked', code);
      }
      return null;
    } finally {
      // A newer generation overtook this attempt (a settings change while it
      // ran): its records were fenced off, so its claim is handed over here
      // and the current generation reconciled, never left to expire.
      await ctx.runMutation(internal.nodeIntents.releaseOvertaken, f);
      // The node's extra modes look at what this run left (their transports).
      await ctx
        .runMutation(internal.nodeExtraModes.kick, { intentId: f.intentId })
        .catch(() => undefined);
      // So does its mode's encrypted twin.
      await ctx
        .runMutation(internal.nodeTwins.kick, { intentId: f.intentId })
        .catch(() => undefined);
    }
  },
});

/**
 * Release the claim of an attempt a newer generation overtook, and reconcile
 * the current one. An attempt of the current generation still holding the
 * claim here could read nothing: the backend's setup is not ready (a run of
 * it, a change, is under way). Its claim goes now and the node waits pending,
 * reconciled once the setup is ready (`afterSetupReady`), never left holding a
 * lease that only runs out.
 */
export const releaseOvertaken = internalMutation({
  args: fence,
  handler: async (ctx, f) => {
    const intent = await ctx.db.get(f.intentId);
    if (!intent || intent.claim?.attemptId !== f.attemptId) return { released: false };
    if (intent.generation === f.generation) {
      if (intent.state === 'retiring' || intent.state === 'retired') return { released: false };
      await ctx.db.patch(intent._id, {
        claim: undefined,
        state: 'pending',
        code: 'servers.setup_running',
        updatedAt: Date.now(),
      });
      return { released: true };
    }
    await ctx.db.patch(intent._id, { claim: undefined, updatedAt: Date.now() });
    await scheduleReconcile(ctx, (await ctx.db.get(intent._id))!);
    return { released: true };
  },
});

function codeOf(err: unknown): string {
  return err instanceof ConvexError && typeof (err.data as { code?: unknown })?.code === 'string'
    ? (err.data as { code: string }).code
    : 'servers.reconcile_failed';
}

/**
 * `machine_ready`: the node row is what was asked and the node is online, the
 * profile token has not moved, and (front) the origin name resolves and the
 * external hop answers as declared. Evidence bound to the machine and config
 * revisions; an unchanged rerun keeps it.
 */
async function verifyMachine(
  ctx: ActionCtx,
  f: Fence,
  c: IntentContext,
): Promise<{ ok: true } | { ok: false; code: string }> {
  const record = (patch: ProgressPatch) =>
    ctx.runMutation(internal.nodeIntents.progress, { ...f, patch });
  const configRevision = `${c.profile?.changeToken ?? ''}:${c.transport.uuid}`;
  if (c.intent.configRevision !== configRevision)
    return { ok: false, code: 'servers.config_moved' };
  if (c.profile?.foreignEditAt) return { ok: false, code: 'servers.foreign_profile_edit' };
  if (!c.node || !c.node.online) return { ok: false, code: 'servers.node_offline' };
  // A backend whose profile sends DNS to the node's own resolver: a node that
  // has not reported it ready would answer no DNS (convex/nodeResolver.ts).
  const resolverGate = await ctx.runQuery(internal.nodeResolver.gateForIntent, {
    intentId: c.intent._id,
  });
  if (resolverGate) return { ok: false, code: resolverGate };
  const now = Date.now();
  const evidence: Evidence[] = [];
  if (isWs(c.mode.shape) && !adoptionOf(c.intent)?.externallyFronted) {
    const check = await ctx.runAction(internal.nodeIntentOps.checkFrontIngress, {
      hostname: c.hostname!,
      port: c.ingress!.external.port,
      path: c.ingress!.internal[0]!.path,
      expected: originExpected(c.intent),
    });
    if (!check.resolves) return { ok: false, code: 'servers.origin_not_resolving' };
    await record({ origin: { hostname: c.hostname, address: c.originAddress, dns: 'resolves' } });
    if (!check.tlsValid) return { ok: false, code: 'servers.origin_certificate' };
    if (!check.pathProxied) return { ok: false, code: 'servers.ingress_path' };
    if (!check.foreignHostAnswered) return { ok: false, code: 'servers.ingress_host_header' };
    evidence.push(
      { kind: 'dns_resolves', machineRevision: c.intent.machineRevision, at: now },
      { kind: 'ingress_verified', machineRevision: c.intent.machineRevision, at: now },
    );
  }
  evidence.push({
    kind: 'machine_ready',
    machineRevision: c.intent.machineRevision,
    configRevision,
    at: now,
  });
  const stageNow = c.intent.activation.stage;
  await record({
    addEvidence: evidence,
    stage:
      stageNow === 'registered' ||
      stageNow === 'bootstrap_available' ||
      stageNow === 'machine_applied'
        ? 'machine_ready'
        : stageNow,
  });
  // A direct REALITY node is proven by FCP's own app check (nodeAppCheck.ts),
  // once per machine and config revision: it starts here by itself.
  const check = c.intent.appCheck;
  const checked =
    !!check &&
    check.machineRevision === c.intent.machineRevision &&
    (check.configRevision ?? '') === configRevision;
  if (isDirect(c.mode.shape) && c.mode.shape.transport === 'reality' && !checked)
    await ctx.scheduler.runAfter(0, internal.nodeAppCheck.run, { intentId: c.intent._id });
  return { ok: true };
}

// --- bootstrap (the role) --------------------------------------------------------------------------

export const bootstrapContext = internalQuery({
  args: { intentId: v.id('panelNodeIntents') },
  handler: async (ctx, { intentId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return null;
    return loadContext(ctx, intent);
  },
});

export const markBootstrapServed = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    /** The routes this answer hands the role (`panelNodeIntents.servedRoutes`). */
    routes: v.optional(v.array(v.object({ path: v.string(), port: v.number() }))),
  },
  handler: async (ctx, { intentId, routes }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return null;
    if (intent.activation.stage === 'registered')
      await ctx.db.patch(intentId, {
        activation: { ...intent.activation, stage: 'bootstrap_available' },
        updatedAt: Date.now(),
      });
    if (routes) await ctx.db.patch(intentId, { servedRoutes: routes });
    return null;
  },
});

/**
 * Routes a node role was handed on its last run that FCP no longer hands out
 * (lib/backend/nodeTwin.ts `staleRoutes`): its front server still routes them
 * until the role runs again. Empty for a node no role runs, and before the
 * routes it was handed are known.
 */
export async function staleRoutesOf(
  ctx: { db: QueryCtx['db'] },
  intent: Doc<'panelNodeIntents'>,
): Promise<ServedRoute[]> {
  if (intent.adopted || !intent.servedRoutes) return [];
  const setup = await ctx.db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', intent.backendServerId))
    .unique();
  const twin = setup ? modeOf(setup, modeSlug(intent))?.twin : undefined;
  return staleRoutes(
    intent.servedRoutes,
    desiredRoutes(intent.settings.ingress?.internal ?? [], twin),
  );
}

export interface BootstrapAnswer {
  machineRevision: number;
  secretKey: string;
  node: { port: number; name: string; mode: { slug: string; name: string; shape: ModeShape } };
  ingress: {
    hostname: string;
    externalPort: number;
    routes: IngressRoute[];
  } | null;
  origin: { hostname: string | null; dns: Intent['origin']['dns'] };
  /** Every port the node's firewall must let in (docs/servers.md "Firewall acknowledgement"). */
  firewall: { ports: FirewallPortRow[] };
  /** The local WARP proxy to set up (convex/egress.ts); null: none. */
  egress: { warp: { port: number } } | null;
}

type FirewallPortRow = { port: number; protocol: 'tcp' | 'udp'; reason: 'serving' | 'pending' };

/**
 * What the role needs to configure the machine, plus the backend's node secret
 * read from the backend right now and returned to the caller only: never
 * persisted by FCP, never audited, never logged.
 */
export const bootstrap = internalAction({
  args: { intentId: v.id('panelNodeIntents') },
  handler: async (ctx, { intentId }): Promise<BootstrapAnswer> => {
    const c = (await ctx.runQuery(internal.nodeIntents.bootstrapContext, {
      intentId,
    })) as IntentContext | null;
    if (!c) throw new ConvexError({ code: 'not_found', message: 'No such node' });
    if (c.intent.state === 'retiring' || c.intent.state === 'retired')
      throw new ConvexError({
        code: 'servers.node_retiring',
        message: 'This node is being retired',
      });
    // The node secret is for a machine the role sets up; nobody needs it for
    // an adopted one, so it is never read for it.
    if (c.intent.adopted)
      throw new ConvexError({
        code: 'servers.node_adopted',
        message: 'This node was adopted as it was. The node role does not run its machine',
      });
    const writes = PROVIDERS[c.server.backend].backendWrites;
    if (!writes)
      throw new ConvexError({ code: 'servers.unsupported_backend', message: 'Unsupported' });
    const secretKey = await writes.nodeSecret(c.server.config as BackendConfig);
    const ports: FirewallPortRow[] = await ctx.runQuery(
      internal.backendPortChanges.firewallForIntent,
      { intentId },
    );
    const ingress = c.ingress;
    // The node's front server also routes its mode's ENCRYPTED TWIN
    // (nodeTwins.ts): its path to its loopback port, beside the node's own.
    // Handed out whenever the mode HAS a twin, not only while this node serves
    // it: a node's first role run comes before it has fronts, so a route given
    // only once the twin is switched on would wait for a second run. Until the
    // twin's transport is on for the node the path has nothing behind it (the
    // front answers it as a dead upstream), and nothing reaches members before
    // a session through each front proved the route. It is no machine
    // setting: the node's own route, revision and approval stay as they are.
    const setupTwin = modeOf(c.setup, modeSlug(c.intent))?.twin;
    const twinRoutes = setupTwin && !setupTwin.detaching ? [twinRoute(setupTwin)] : [];
    const routes = ingress
      ? [
          ...ingress.internal.map(ingressRoute),
          ...twinRoutes.filter(
            (r) => !ingress.internal.some((i) => i.path === r.path || i.port === r.port),
          ),
        ]
      : null;
    // What the role is handed, recorded: until its next run the node's front
    // server routes exactly these (staleRoutesOf).
    await ctx.runMutation(internal.nodeIntents.markBootstrapServed, {
      intentId,
      routes: (routes ?? []).map((r) => ({ path: r.path, port: r.port })),
    });
    return {
      machineRevision: c.intent.machineRevision,
      secretKey,
      node: { port: c.intent.settings.nodePort, name: c.intent.name, mode: c.mode },
      ingress:
        ingress && routes
          ? { hostname: ingress.hostname, externalPort: ingress.external.port, routes }
          : null,
      origin: { hostname: c.hostname ?? null, dns: c.intent.origin.dns },
      firewall: { ports },
      egress: c.egress,
    };
  },
});

// --- the delivery gate -------------------------------------------------------------------------------

export const blockedNodeNames = internalQuery({
  args: { backendServerId: v.id('backendServers') },
  handler: (ctx, { backendServerId }) => blockedNamesOf(ctx, backendServerId),
});

// --- retirement request (the role) ---------------------------------------------------------------------

/**
 * A node is to be retired. From the role it is only a request: whenever the
 * node was ever live or anything of it is still out there (Hosts, an origin,
 * DNS, credentials) it waits for an admin (`needs_admin`) and NOTHING changes
 * meanwhile: the node keeps serving its members until the admin retires it
 * (nodeRetirement.decide) or rejects the request (nodeRetirement.reject).
 * Otherwise the ladder starts at once. From an admin it IS the decision (their
 * confirm said so): the gate closes and the ladder starts keep-dark at once
 * (nodeRetirement.startIfPlain).
 */
export const requestRetirement = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    requestedBy: v.union(v.literal('role'), v.literal('admin')),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { intentId, requestedBy, actorAdminId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return refuse('not_found', 'No such node');
    const existing = intent.retirementId ? await ctx.db.get(intent.retirementId) : null;
    if (existing) return { retirementId: existing._id, stage: existing.stage };
    // A rename assumes the node, its origin and its addresses stay put until it is done.
    if (
      await runningRenameOf(ctx.db, intent.backendServerId, {
        nodeUuid: intent.nodeUuid,
        name: intent.name,
      })
    )
      refuse(
        'servers.node_rename_running',
        'This node is being renamed. Retire it once that is done',
      );
    const ex = intent.delivery.exposure;
    const outstanding =
      ex.everLive ||
      ex.hosts.length > 0 ||
      !!ex.relayId ||
      ex.mirrors > 0 ||
      ex.testCredentials > 0 ||
      ex.dns > 0 ||
      (intent.addressUuids?.length ?? 0) > 0;
    const now = Date.now();
    const stage = outstanding && requestedBy === 'role' ? 'needs_admin' : 'requested';
    const id = await ctx.db.insert('panelRetirements', {
      backendServerId: intent.backendServerId,
      intentId,
      stage,
      requestedBy,
      events: [{ at: now, code: stage }],
      createdAt: now,
      updatedAt: now,
    });
    if (stage === 'needs_admin') await ctx.db.patch(intentId, { retirementId: id, updatedAt: now });
    else {
      await closeForRetirement(ctx, intent, id);
      await ctx.scheduler.runAfter(0, internal.nodeRetirement.startIfPlain, { retirementId: id });
    }
    const server = await ctx.db.get(intent.backendServerId);
    await writeAuditLog(ctx, {
      actorType: requestedBy === 'admin' ? 'admin' : 'system',
      actorId: requestedBy === 'admin' ? actorAdminId : undefined,
      action: 'servers.node.retire_requested',
      targetType: 'panel_node_intent',
      targetId: intentId,
      payload: { backendSlug: server?.slug ?? '', name: intent.name, stage },
    });
    return { retirementId: id, stage };
  },
});

/**
 * Members lose the node now: the gate closes (disposition `retiring`) and the
 * node is the retirement's alone. An attempt in flight read the node before,
 * so the generation moves and its lease goes: nothing it records, opens or
 * resumes puts the node back (`progress`, `loadForRun`, the intent's
 * obligations refuse a retiring node).
 */
export async function closeForRetirement(
  ctx: MutationCtx,
  intent: Intent,
  retirementId: Id<'panelRetirements'>,
) {
  await ctx.db.patch(intent._id, {
    retirementId,
    state: 'retiring',
    delivery: { ...intent.delivery, disposition: 'retiring', acceptingAssignments: false },
    generation: intent.generation + 1,
    claim: undefined,
    updatedAt: Date.now(),
  });
  await bumpGateVersion(ctx, intent.backendServerId);
  // The gate closed: mirrored bodies must stop carrying a node members had
  // (as a maintenance close does), not wait for the mirror cron.
  if (intent.delivery.disposition === 'live') await scheduleMirrorRefresh(ctx);
}

/**
 * Finish a maintenance transition: the node is re-verified from the earliest
 * affected stage and approved again before it is served; nothing reopens here.
 */
/**
 * An admin closes one node for maintenance (docs/servers.md "Node lifecycle"):
 * the gate closes (a live node's members get the unavailable answer), every
 * open activation run is superseded, and the node returns to members only
 * through Finish maintenance and a fresh activation. The way to add what a
 * live node's open gate cannot isolate (a direct node's new address, a new
 * fronted listener).
 */
export const startMaintenance = internalMutation({
  args: {
    intentId: v.id('panelNodeIntents'),
    reason: v.optional(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { intentId, reason, actorAdminId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return refuse('not_found', 'No such node');
    return { ok: true as const, stage: await openMaintenance(ctx, intent, reason, actorAdminId) };
  },
});

/**
 * Close one node for maintenance (`startMaintenance`, and a go-live approval
 * that closes the gate itself, nodeActivation.approve `closeGate`). Returns
 * the activation stage the node is at afterwards.
 */
export async function openMaintenance(
  ctx: MutationCtx,
  intent: Doc<'panelNodeIntents'>,
  reason: string | undefined,
  actorAdminId: Id<'adminUsers'> | undefined,
): Promise<string> {
  if (intent.state === 'retiring' || intent.state === 'retired')
    refuse('servers.node_retiring', 'This node is being retired');
  if (intent.maintenance) return intent.activation.stage;
  const now = Date.now();
  for (const r of await ctx.db
    .query('panelActivationRuns')
    .withIndex('by_intent', (q) => q.eq('intentId', intent._id))
    .collect())
    if (r.state === 'running' || r.state === 'blocked' || r.state === 'review')
      await ctx.db.patch(r._id, { state: 'superseded', updatedAt: now });
  const stage =
    intent.activation.stage === 'activating' || intent.activation.stage === 'live'
      ? 'awaiting_approval'
      : intent.activation.stage;
  await ctx.db.patch(intent._id, {
    delivery: {
      ...intent.delivery,
      disposition: intent.delivery.disposition === 'live' ? 'unavailable' : 'staged',
    },
    maintenance: {
      id: crypto.randomUUID(),
      reason: (reason ?? 'operator').slice(0, 60),
      since: now,
      byAdminId: actorAdminId,
    },
    activation: { ...intent.activation, stage, reviewHash: undefined, currentRunId: undefined },
    updatedAt: now,
  });
  await bumpGateVersion(ctx, intent.backendServerId);
  // A live node's mirrors still hold its working body: rewritten under the closed gate.
  if (intent.delivery.disposition === 'live') await scheduleMirrorRefresh(ctx);
  const server = await ctx.db.get(intent.backendServerId);
  await writeAuditLog(ctx, {
    actorType: 'admin',
    actorId: actorAdminId ?? undefined,
    action: 'servers.node.maintenance_started',
    targetType: 'panel_node_intent',
    targetId: intent._id,
    payload: { backendSlug: server?.slug ?? '', name: intent.name },
  });
  return stage;
}

export const finishMaintenance = internalMutation({
  args: { intentId: v.id('panelNodeIntents'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { intentId, actorAdminId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return refuse('not_found', 'No such node');
    await endMaintenance(ctx, intent, actorAdminId);
    return { ok: true as const, stage: intent.activation.stage };
  },
});

/**
 * Finish a node's maintenance transition (`finishMaintenance`, and a go-live
 * approval that closes the gate itself): the node is approved again before it
 * is served; nothing reopens here.
 */
export async function endMaintenance(
  ctx: MutationCtx,
  intent: Doc<'panelNodeIntents'>,
  actorAdminId: Id<'adminUsers'> | undefined,
): Promise<void> {
  if (!intent.maintenance) return;
  await ctx.db.patch(intent._id, {
    maintenance: undefined,
    delivery: { ...intent.delivery, disposition: 'staged' },
    approved: undefined,
    updatedAt: Date.now(),
  });
  await bumpGateVersion(ctx, intent.backendServerId);
  const server = await ctx.db.get(intent.backendServerId);
  await writeAuditLog(ctx, {
    actorType: 'admin',
    actorId: actorAdminId ?? undefined,
    action: 'servers.node.maintenance_finished',
    targetType: 'panel_node_intent',
    targetId: intent._id,
    payload: { backendSlug: server?.slug ?? '', name: intent.name },
  });
  await scheduleReconcile(ctx, (await ctx.db.get(intent._id))!);
}

// --- a shared change: the maintenance transition over its blast radius ------------------------------

/**
 * A change to a profile reaches every node running the touched transports at
 * once (docs/servers.md "Node lifecycle", maintenance): before the write is
 * admitted, every affected MANAGED node closes under one transition (it
 * returns to live only through its own re-verification and commit), and
 * every affected UNMANAGED node needs a treatment from the caller: held
 * closed by name until an admin releases the hold, or acknowledged as
 * changing in place. "No intent means open" never bypasses this.
 */
export async function closeForSharedChange(
  ctx: MutationCtx,
  a: {
    backendServerId: Id<'backendServers'>;
    transportUuids: readonly string[];
    reason: string;
    unmanaged?: 'hold' | 'acknowledge';
    actorAdminId?: Id<'adminUsers'>;
  },
): Promise<{ transitionId: string; closed: string[]; held: string[]; acknowledged: string[] }> {
  const sid = a.backendServerId;
  const wanted = new Set(a.transportUuids);
  const nodes = (
    await ctx.db
      .query('panelNodes')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect()
  ).filter((n) => !n.isDisabled && n.activeInboundUuids.some((u) => wanted.has(u)));
  const intents = await ctx.db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .collect();
  // Joined on the backend uuid first: a node in the middle of a rename has one
  // name on the backend and the other here for the length of a look.
  const intentOf = (n: { nodeUuid: string; name: string }) =>
    intents.find((i) => i.nodeUuid === n.nodeUuid) ?? intents.find((i) => i.name === n.name);
  const byName = new Map(
    nodes.flatMap((n) => {
      const i = intentOf(n);
      return i ? [[n.name, i] as const] : [];
    }),
  );
  const unmanaged = nodes.filter((n) => !byName.has(n.name)).map((n) => n.name);
  if (unmanaged.length > 0 && !a.unmanaged)
    refuse(
      'servers.unmanaged_nodes_affected',
      `Nodes FCP does not manage run this too: ${unmanaged.join(', ')}. Hold them closed or acknowledge`,
    );
  const now = Date.now();
  const transitionId = crypto.randomUUID();
  const closed: string[] = [];
  const closedIds: Id<'panelNodeIntents'>[] = [];
  for (const n of nodes) {
    const intent = byName.get(n.name);
    if (!intent || intent.state === 'retiring' || intent.state === 'retired') continue;
    for (const r of await ctx.db
      .query('panelActivationRuns')
      .withIndex('by_intent', (q) => q.eq('intentId', intent._id))
      .collect())
      if (r.state === 'running' || r.state === 'blocked' || r.state === 'review')
        await ctx.db.patch(r._id, { state: 'superseded', updatedAt: now });
    await ctx.db.patch(intent._id, {
      delivery: {
        ...intent.delivery,
        disposition: intent.delivery.disposition === 'live' ? 'unavailable' : 'staged',
      },
      maintenance: intent.maintenance ?? {
        id: transitionId,
        reason: a.reason,
        since: now,
        byAdminId: a.actorAdminId,
      },
      activation: {
        ...intent.activation,
        stage:
          intent.activation.stage === 'activating' || intent.activation.stage === 'live'
            ? 'awaiting_approval'
            : intent.activation.stage,
        reviewHash: undefined,
        currentRunId: undefined,
      },
      updatedAt: now,
    });
    closed.push(intent.name);
    closedIds.push(intent._id);
  }
  const held = a.unmanaged === 'hold' ? unmanaged : [];
  const acknowledged = a.unmanaged === 'acknowledge' ? unmanaged : [];
  if (closed.length > 0 || unmanaged.length > 0)
    await ctx.db.insert('panelMaintenanceHolds', {
      backendServerId: sid,
      transitionId,
      reason: a.reason,
      heldNodeNames: held,
      closedIntentIds: closedIds,
      released: held.length === 0,
      since: now,
      byAdminId: a.actorAdminId,
      updatedAt: now,
    });
  if (closed.length > 0 || held.length > 0) {
    await bumpGateVersion(ctx, sid);
    // Mirror objects are static: they follow the closed gates only when rewritten.
    await scheduleMirrorRefresh(ctx);
  }
  const server = await ctx.db.get(sid);
  await writeAuditLog(ctx, {
    actorType: a.actorAdminId ? 'admin' : 'system',
    actorId: a.actorAdminId,
    action: 'servers.profile.transition',
    targetType: 'backend_server',
    targetId: sid,
    payload: {
      backendSlug: server?.slug ?? '',
      closed: closed.length,
      held: held.length,
      acknowledged: acknowledged.length,
    },
  });
  return { transitionId, closed, held, acknowledged };
}

/** An admin releases the hold on unmanaged nodes a shared change closed. */
export const releaseHold = internalMutation({
  args: { holdId: v.id('panelMaintenanceHolds'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { holdId, actorAdminId }) => {
    const hold = await ctx.db.get(holdId);
    if (!hold) return refuse('not_found', 'No such hold');
    if (hold.released) return { ok: true as const, released: false };
    const now = Date.now();
    await ctx.db.patch(holdId, { released: true, updatedAt: now });
    await bumpGateVersion(ctx, hold.backendServerId);
    const server = await ctx.db.get(hold.backendServerId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'servers.profile.transition_released',
      targetType: 'backend_server',
      targetId: hold.backendServerId,
      payload: { backendSlug: server?.slug ?? '', held: hold.heldNodeNames.length },
    });
    return { ok: true as const, released: true };
  },
});

/** The open holds of a backend, for the Servers page. */
export const holdsView = internalQuery({
  args: { backendServerId: v.id('backendServers') },
  handler: async (ctx, { backendServerId }) =>
    (
      await ctx.db
        .query('panelMaintenanceHolds')
        .withIndex('by_server_released', (q) =>
          q.eq('backendServerId', backendServerId).eq('released', false),
        )
        .collect()
    ).map((h) => ({
      id: h._id as string,
      reason: h.reason,
      heldNodeNames: h.heldNodeNames,
      closed: h.closedIntentIds.length,
      since: new Date(h.since).toISOString(),
    })),
});

/**
 * The machine is cleaned up: `ready_to_wipe` -> `retired` (events `wiped`, `retired`). The role
 * reports it for a node FCP bootstrapped. An admin may confirm it instead (`byAdminId`):
 * for an ADOPTED node at once, since the role is never run there (event `wiped_by_admin`);
 * for any other node only once the role has had `WIPE_ACK_GRACE_MS` to ack, for a machine
 * that is gone or was wiped by hand, which FCP cannot check (event `wiped_unchecked`,
 * audited `unchecked: true`). Without either, the retirement would sit at `ready_to_wipe`.
 */
/**
 * A retired node's own credentials end with it: the token its role reported
 * with and the tokens its installer codes were traded for, each revoked only
 * when it acts for this node and nothing else (`admin:edges:register` alone,
 * a boundary of this backend and this node name). The fleet token or a token
 * shared with other nodes is never touched here. Returns how many were revoked.
 */
async function revokeNodeTokens(ctx: MutationCtx, intent: Intent, now: number): Promise<number> {
  const ids = new Set<Id<'apiTokens'>>(intent.tokenIds ?? []);
  if (intent.tokenId) ids.add(intent.tokenId);
  for (const c of await ctx.db
    .query('nodeEnrollCodes')
    .withIndex('by_server_name', (q) =>
      q.eq('backendServerId', intent.backendServerId).eq('nodeName', intent.name),
    )
    .collect())
    if (c.tokenId) ids.add(c.tokenId);
  let revoked = 0;
  for (const id of ids) {
    const t = await ctx.db.get(id);
    if (!t || t.revokedAt) continue;
    const b = t.edgeRegistration;
    const onlyThisNode =
      t.scopes.length === 1 &&
      t.scopes[0] === 'admin:edges:register' &&
      b?.backendServerIds.length === 1 &&
      b.backendServerIds[0] === intent.backendServerId &&
      b.nodeNames?.length === 1 &&
      b.nodeNames[0] === intent.name;
    if (!onlyThisNode) continue;
    await ctx.db.patch(id, { revokedAt: now, updatedAt: now });
    revoked++;
  }
  return revoked;
}

export const markWiped = internalMutation({
  args: { intentId: v.id('panelNodeIntents'), byAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { intentId, byAdminId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent) return refuse('not_found', 'No such node');
    const r = intent.retirementId ? await ctx.db.get(intent.retirementId) : null;
    if (!r) refuse('servers.not_retiring', 'This node is not being retired');
    if (r!.stage === 'retired') return { stage: r!.stage };
    if (r!.stage !== 'ready_to_wipe')
      refuse('servers.retirement_stage', `The node is not ready to wipe yet (${r!.stage})`);
    const byAdmin = byAdminId !== undefined;
    const now = Date.now();
    // An admin vouching for a machine the role runs: only once the role's own ack is overdue.
    const unchecked = byAdmin && !intent.adopted;
    if (unchecked) {
      const readyAt =
        [...r!.events].reverse().find((e) => e.code === 'ready_to_wipe')?.at ?? r!.updatedAt;
      if (now - readyAt < WIPE_ACK_GRACE_MS)
        refuse(
          'servers.wipe_not_due',
          'The node role may still report the wipe; confirm it once the step has waited 30 minutes',
        );
    }
    await ctx.db.patch(r!._id, {
      stage: 'retired',
      events: [
        ...r!.events,
        { at: now, code: unchecked ? 'wiped_unchecked' : byAdmin ? 'wiped_by_admin' : 'wiped' },
        { at: now, code: 'retired' },
      ],
      updatedAt: now,
    });
    await ctx.db.patch(intentId, { state: 'retired', updatedAt: now });
    const tokensRevoked = await revokeNodeTokens(ctx, intent, now);
    const server = await ctx.db.get(intent.backendServerId);
    await writeAuditLog(ctx, {
      actorType: byAdmin ? 'admin' : 'system',
      actorId: byAdminId,
      action: 'servers.node.retired',
      targetType: 'panel_node_intent',
      targetId: intentId,
      payload: {
        backendSlug: server?.slug ?? '',
        name: intent.name,
        ...(byAdmin ? { confirmedBy: 'admin' } : {}),
        ...(unchecked ? { unchecked: true } : {}),
        tokensRevoked,
      },
    });
    return { stage: 'retired' as const };
  },
});

// --- views ---------------------------------------------------------------------------------------

export const byName = internalQuery({
  args: { backendServerId: v.id('backendServers'), name: v.string() },
  handler: (ctx, { backendServerId, name }) => intentByName(ctx, backendServerId, name),
});

/** The zone a backend's origin names go into now, with the account that writes them. */
export const originZoneOf = internalQuery({
  args: { backendServerId: v.id('backendServers') },
  handler: async (ctx, { backendServerId }) =>
    (
      await ctx.db
        .query('panelSetups')
        .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
        .unique()
    )?.originDns ?? null,
});

/**
 * The role-facing view: what the role may know (never a secret, never another node).
 * `originHostname` is the name the bootstrap answer hands out (originHostnameOf):
 * `intent.origin.hostname` is only set once FCP's own origin DNS record
 * resolves, so a node whose name is set in its settings (an adopted front node,
 * an explicit name) would otherwise read as having no front at all, and the
 * role's takeover guard would plan to take its front server down.
 */
export function roleView(
  intent: Intent,
  retirement: Doc<'panelRetirements'> | null,
  mode: { slug: string; name: string; shape: ModeShape },
  firewall: FirewallPortRow[] = [],
  originHostname?: string,
) {
  return {
    name: intent.name,
    mode,
    registration: { state: intent.state, code: intent.code ?? null, generation: intent.generation },
    stage: intent.activation.stage,
    delivery: intent.delivery.disposition,
    machineRevision: intent.machineRevision,
    appliedRevision: intent.appliedRevision ?? null,
    node: { uuid: intent.nodeUuid ?? null, port: intent.settings.nodePort },
    origin: { hostname: intent.origin.hostname ?? originHostname ?? null, dns: intent.origin.dns },
    retirement: retirement ? { stage: retirement.stage, code: retirement.code ?? null } : null,
    firewall: { ports: firewall },
    // An address this node was reported at that waits for an admin (`enroll`
    // holds it, `decideEndpoint` settles it). The role reads it to stop saying
    // done while the backend still dials the address in `current`.
    pendingEndpoint: pendingEndpointView(intent),
    // A hand-over to the role (`takeoverMismatch` reads the same addresses).
    takeover: intent.takeover
      ? {
          state: intent.takeover.state,
          managementAddress: intent.observed.management.address,
          publicV4: intent.observed.publicIps.v4 ?? null,
        }
      : null,
    updatedAt: new Date(intent.updatedAt).toISOString(),
  };
}

export const roleViewByName = internalQuery({
  args: { backendServerId: v.id('backendServers'), name: v.string() },
  handler: async (ctx, { backendServerId, name }) => {
    const intent = await intentByName(ctx, backendServerId, name);
    if (!intent) return null;
    const retirement = intent.retirementId ? await ctx.db.get(intent.retirementId) : null;
    const setup = await ctx.db
      .query('panelSetups')
      .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
      .unique();
    return roleView(
      intent,
      retirement,
      await modeRefOf(ctx, intent),
      await firewallPortsFor(ctx, intent),
      originHostnameOf(intent, setup),
    );
  },
});

/** The mode a node serves, as the views carry it (from the setup row; the slug alone when it is gone). */
export async function modeRefOf(
  ctx: { db: QueryCtx['db'] },
  intent: Intent,
): Promise<{ slug: string; name: string; shape: ModeShape }> {
  const setup = await ctx.db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', intent.backendServerId))
    .unique();
  // Whatever vintage the row is: a pre-modes row carries no entry at all.
  const m = setup?.modes?.find((x) => x.slug === modeSlug(intent));
  return m
    ? { slug: m.slug, name: m.name, shape: m.shape }
    : {
        slug: modeSlug(intent),
        name: modeSlug(intent),
        shape: { transport: 'reality', fronting: 'direct' },
      };
}

// --- the sweep ---------------------------------------------------------------------------------------

/** Intents whose lease expired while pending, and setups likewise: resumed from the cron. */
export const stale = internalQuery({
  args: { now: v.number() },
  handler: async (ctx, { now }) => {
    const intents = (
      await ctx.db
        .query('panelNodeIntents')
        .withIndex('by_state', (q) => q.eq('state', 'pending'))
        .take(100)
    ).filter((i) => claimAvailable(i, now));
    const setups = (await ctx.db.query('panelSetups').collect()).filter(
      (s) => s.state === 'pending' && claimAvailable(s, now),
    );
    return { intents: intents.map((i) => i._id), setups: setups.map((s) => s._id) };
  },
});

export const resume = internalMutation({
  args: { intentId: v.id('panelNodeIntents') },
  handler: async (ctx, { intentId }) => {
    const intent = await ctx.db.get(intentId);
    if (!intent || intent.state !== 'pending') return false;
    return scheduleReconcile(ctx, intent);
  },
});

export const resumeSetup = internalMutation({
  args: { setupId: v.id('panelSetups') },
  handler: async (ctx, { setupId }) => {
    const row = await ctx.db.get(setupId);
    const now = Date.now();
    if (!row || row.state !== 'pending' || !claimAvailable(row, now)) return false;
    const attemptId = crypto.randomUUID();
    await ctx.db.patch(setupId, {
      claim: { attemptId, expiresAt: now + CLAIM_LEASE_MS },
      updatedAt: now,
    });
    await ctx.scheduler.runAfter(0, internal.backendSetup.run, {
      setupId,
      generation: row.generation,
      attemptId,
    });
    return true;
  },
});

/**
 * On `backend-bootstrap-sweep`: resume what an interrupted attempt left
 * pending, and install the subscription templates again where a ready
 * backend's are not what FCP ships (`backendSetup.resyncTemplates`).
 */
export const sweep = internalAction({
  args: {},
  handler: async (ctx): Promise<{ intents: number; setups: number; templates: number }> =>
    runWithCronOutcome(ctx, 'backend-bootstrap-sweep', async () => {
      const { intents, setups } = await ctx.runQuery(internal.nodeIntents.stale, {
        now: Date.now(),
      });
      let a = 0;
      let b = 0;
      for (const id of intents)
        if (await ctx.runMutation(internal.nodeIntents.resume, { intentId: id })) a++;
      for (const id of setups)
        if (await ctx.runMutation(internal.nodeIntents.resumeSetup, { setupId: id })) b++;
      const templates: number = await ctx.runAction(internal.backendSetup.resyncTemplates, {});
      await ctx.runAction(internal.nodeRetirement.sweep, {});
      // Each node's encrypted twin with something due (a front's check an hour
      // old, a moved address, a start that failed).
      await ctx.runAction(internal.nodeTwins.sweep, {}).catch(() => undefined);
      return { intents: a, setups: b, templates };
    }),
});
