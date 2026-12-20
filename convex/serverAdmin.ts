/**
 * Admin reads for server management (Admin -> Servers) plus its two switches.
 * Every read is served from the `backend*` caches `backendObserve` fills, so the
 * page shows what ALREADY exists on a backend without making a backend call, and
 * nothing here can return a secret: the caches hold none.
 *
 * The central view is the TREE of one instance: each node with the config
 * profile it runs, the transports it serves, the Hosts members are handed for
 * those transports and the mode groups that grant them.
 */
import { ConvexError, v } from 'convex/values';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import type { DatabaseReader } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id, TableNames } from './_generated/dataModel';
import { upsertSettingRow } from './appSettings';
import { nodeNumbersOfServer } from './nodeNumbers';
import { writeAuditLog } from './lib/audit';
import { appCheckAsOf, appCheckOf } from './lib/backend/directAppCheck';
import { originNameOf } from './lib/backend/nodeRename';
import { isUnrecordedTwinHost } from './lib/backend/nodeTwin';
import { relayRemarkRegex } from './lib/edges/hosts';
import { capabilitiesOf } from './lib/backends/capabilities';
import { resolveModeCatalog } from './lib/connectionModes';
import { poolFromConfig } from './lib/remnawavePlacement';
import { flattenServerConfig, resolveServerConfig, serverConfigWrites } from './lib/serverConfig';
import { egressAckKey, egressBackendKey } from './lib/egressConfig';
import { modeRefOf, staleRoutesOf } from './nodeIntents';
import { twinViewOf } from './nodeTwins';
import { takeoverView } from './nodeTakeover';
import { deliveryBindingFor } from './relays';
import { frontKeysFor } from './lib/edges/frontKeys';
import { realityClientRefusal } from '../src/shared/contracts/realityClients';

const iso = (ms: number | undefined) => (ms ? new Date(ms).toISOString() : null);

export const observeEnabled = internalQuery({
  args: {},
  handler: async (ctx) => (await resolveServerConfig(ctx.db)).manage.observe,
});

/** The write-off switch, re-read by resumed workflows before any provider side effect. */
export const manageEnabled = internalQuery({
  args: {},
  handler: async (ctx) => (await resolveServerConfig(ctx.db)).manage.enabled,
});

/** Whether the fleet token (`admin:servers:write`) may act for every node (lib/serverConfig.ts). */
export const fleetTokenActsForNodes = internalQuery({
  args: {},
  handler: async (ctx) => (await resolveServerConfig(ctx.db)).nodes.fleetToken,
});

export const configView = internalQuery({
  args: {},
  handler: async (ctx) => ({ config: flattenServerConfig(await resolveServerConfig(ctx.db)) }),
});

export const patchConfig = internalMutation({
  args: { patch: v.any(), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { patch, actorAdminId }) => {
    const p = (patch && typeof patch === 'object' ? patch : {}) as Record<string, unknown>;
    const { writes, changedKeys } = serverConfigWrites(p);
    for (const w of writes) await upsertSettingRow(ctx, w.key, w.value, actorAdminId);
    if (changedKeys.length > 0)
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: actorAdminId ?? undefined,
        action: 'servers.config.update',
        targetType: 'app_settings',
        payload: { changedKeys },
      });
    return { changedKeys };
  },
});

function mapState(s: Doc<'panelObserveState'> | null) {
  return {
    observedAt: iso(s?.observedAt),
    attemptedAt: iso(s?.attemptedAt),
    ok: s ? s.ok : null,
    errorCode: s?.errorCode ?? null,
    // Stored under the backend's own words; the view speaks ours.
    counts: s?.counts
      ? {
          nodes: s.counts.nodes,
          profiles: s.counts.profiles,
          addresses: s.counts.hosts,
          modeGroups: s.counts.squads,
        }
      : null,
  };
}

/** The latest app check while it applies to what the node serves now; null otherwise. */
function appCheckView(i: Doc<'panelNodeIntents'>) {
  // A check whose action died is lost after its lease: the page offers to check again.
  const c = appCheckAsOf(appCheckOf(i), Date.now());
  if (!c) return null;
  return { state: c.state, code: c.code ?? null, at: new Date(c.at).toISOString() };
}

/**
 * The enrolled nodes of an instance (docs/servers.md "Node lifecycle"): what
 * the Servers page shows beside each node row and on its page. Never a
 * secret: stages, dispositions, revisions, the origin name, the retirement.
 */
export const intentsView = internalQuery({
  args: { backendServerId: v.id('backendServers') },
  handler: async (ctx, { backendServerId }) => {
    const intents = await ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
      .collect();
    const { modes: catalog } = await resolveModeCatalog(ctx.db);
    const out = [];
    for (const i of intents) {
      const retirement = i.retirementId ? await ctx.db.get(i.retirementId) : null;
      const run = i.activation.currentRunId ? await ctx.db.get(i.activation.currentRunId) : null;
      // The guided setup run protecting this node right now (fronted nodes).
      const runs = await ctx.db
        .query('edgeSetupRuns')
        .withIndex('by_origin', (q) =>
          q.eq('backendServerId', backendServerId).eq('nodeName', i.name),
        )
        .collect();
      const protection =
        runs.find(
          (r) => r.state === 'running' || r.state === 'waiting' || r.state === 'needs_you',
        ) ?? null;
      // The newest run stopped and nothing replaced it: its card (with Try again)
      // is the way on, so the page links to it (edgeOperator's setupRunsOf rule).
      const newest = runs.reduce<(typeof runs)[number] | null>(
        (a, r) => (!a || r._creationTime > a._creationTime ? r : a),
        null,
      );
      const stopped = !protection && newest?.state === 'failed' ? newest : null;
      out.push({
        id: i._id as string,
        name: i.name,
        machineName: i.machineName ?? null,
        mode: await modeRefOf(ctx, i),
        // Members can pick the mode this node serves (off: nobody gets the node).
        modeEnabled: catalog.find((m) => m.id === i.mode)?.enabled ?? false,
        state: i.state,
        code: i.code ?? null,
        stage: i.activation.stage,
        disposition: i.delivery.disposition,
        machineRevision: i.machineRevision,
        appliedRevision: i.appliedRevision ?? null,
        // When the node role last reported in (each run starts with a report).
        roleSeenAt: new Date(i.observed.at).toISOString(),
        // Where the role reports the node now, when that is not where FCP has
        // it: held for the admin (approve or reject on the node page).
        pendingEndpoint: i.pendingEndpoint
          ? {
              managementAddress: i.pendingEndpoint.management.address,
              managementPort: i.pendingEndpoint.management.port,
              publicV4: i.pendingEndpoint.publicIps.v4 ?? null,
              publicV6: i.pendingEndpoint.publicIps.v6 ?? null,
              current: {
                managementAddress: i.observed.management.address,
                managementPort: i.observed.management.port,
                publicV4: i.observed.publicIps.v4 ?? null,
                publicV6: i.observed.publicIps.v6 ?? null,
              },
              at: new Date(i.pendingEndpoint.at).toISOString(),
            }
          : null,
        nodeUuid: i.nodeUuid ?? null,
        addressUuids: i.addressUuids ?? [],
        adopted: !!i.adopted,
        origin: { hostname: i.origin.hostname ?? null, dns: i.origin.dns },
        maintenance: !!i.maintenance,
        // FCP's app check on a direct node, for what it serves now (nodeAppCheck.ts).
        appCheck: appCheckView(i),
        run: run
          ? { id: run._id as string, state: run.state, stage: run.stage, code: run.code ?? null }
          : null,
        protection: protection
          ? {
              runId: protection._id as string,
              stage: protection.stage,
              state: protection.state,
              need: protection.need?.code ?? null,
            }
          : null,
        stoppedRun: stopped
          ? {
              runId: stopped._id as string,
              stage: stopped.stage,
              need: stopped.need?.code ?? null,
            }
          : null,
        // Where the ladder is, and since when it waits there (the page words the steps).
        retirement: retirement
          ? {
              stage: retirement.stage,
              code: retirement.code ?? null,
              step: retirement.step ?? null,
              requestedBy: retirement.requestedBy,
              // It waited for an admin's decision (or got one): only then is that a step.
              decision: retirement.events.some(
                (e) => e.code === 'needs_admin' || e.code === 'decided',
              ),
              requestedAt: new Date(retirement.createdAt).toISOString(),
              since: new Date(
                retirement.events[retirement.events.length - 1]?.at ?? retirement.updatedAt,
              ).toISOString(),
            }
          : null,
        extraModes: (i.extraModes ?? []).map((m) => ({
          slug: m.slug,
          state: m.state,
          code: m.code ?? null,
          firewall: {
            port: m.firewall.port,
            protocol: m.firewall.protocol,
            confirmedBy: m.firewall.confirmedBy,
            confirmed: m.firewall.confirmedAt !== undefined,
          },
          checked: m.evidence?.checked ?? null,
          since: new Date(m.since).toISOString(),
        })),
        // Its mode's encrypted twin (docs/servers.md "A node serving the encrypted twin").
        twin: await twinViewOf(ctx, i),
        takeover: takeoverView(i),
        // Routes its front server still has from a role run whose route FCP no
        // longer hands out: the role must run again (nodeIntents.staleRoutesOf).
        staleRoutes: await staleRoutesOf(ctx, i),
        registeredAt: new Date(i.registeredAt).toISOString(),
        updatedAt: new Date(i.updatedAt).toISOString(),
      });
    }
    return out;
  },
});

/** Every instance with whether it can be observed and how its last look went. */
export const summary = internalQuery({
  args: {},
  handler: async (ctx) => {
    const [servers, states, setups, cfg] = await Promise.all([
      ctx.db.query('backendServers').collect(),
      ctx.db.query('panelObserveState').collect(),
      ctx.db.query('panelSetups').collect(),
      resolveServerConfig(ctx.db),
    ]);
    const stateBy = new Map(states.map((s) => [s.backendServerId as string, s]));
    const setupBy = new Map(setups.map((s) => [s.backendServerId as string, s]));
    return {
      config: flattenServerConfig(cfg),
      instances: servers
        .sort((a, b) => a.slug.localeCompare(b.slug))
        .map((s) => ({
          id: s._id as string,
          slug: s.slug,
          name: s.name,
          backend: s.backend,
          isActive: s.isActive,
          observable: capabilitiesOf(s.backend).panelObservation,
          writable: capabilitiesOf(s.backend).backendWrites,
          // Whether FCP has set this backend up (or adopted it): the one condition for writing it.
          setUp: setupBy.get(s._id as string)?.state === 'ready',
          ...mapState(stateBy.get(s._id as string) ?? null),
        })),
    };
  },
});

export const instanceBySlug = internalQuery({
  args: { slug: v.string() },
  handler: async (ctx, { slug }) => {
    const s = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', slug))
      .unique();
    if (!s) throw new ConvexError({ code: 'not_found', message: 'Backend server not found' });
    return { id: s._id, slug: s.slug, name: s.name, backend: s.backend };
  },
});

/**
 * The enrolled node `intentId` names, only if it belongs to the backend `slug`
 * names (null otherwise, including for a malformed id). Every intent route goes
 * through this: a valid id under another backend's path is not found.
 */
export const intentOnServer = internalQuery({
  args: { slug: v.string(), intentId: v.string() },
  handler: async (ctx, { slug, intentId }) => {
    const server = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', slug))
      .unique();
    const id = ctx.db.normalizeId('panelNodeIntents', intentId);
    if (!server || !id) return null;
    const intent = await ctx.db.get(id);
    return intent && intent.backendServerId === server._id ? id : null;
  },
});

function mapInbound(i: Doc<'panelProfiles'>['inbounds'][number]) {
  return {
    tag: i.tag,
    transportUuid: i.inboundUuid,
    protocol: i.protocol,
    port: i.port,
    listen: i.listen ?? null,
    network: i.network,
    security: i.security,
    serverNames: i.reality?.serverNames ?? null,
    realityTarget: i.reality?.target ?? null,
    tlsServerName: i.tlsServerName ?? null,
    path: i.path ?? null,
    serviceName: i.serviceName ?? null,
    realityPublicKey: i.realityAuth?.publicKey ?? null,
    realityPublicKeyMismatch: i.realityAuth?.publicKeyMismatch ?? false,
    // Runs VLESS Encryption inside the stream (docs/backends.md); never its key.
    encrypted: !!i.vlessEncryption,
  };
}

/**
 * `isFront`: whether it is an operator front the node's members no longer get
 * (`leftOutFronts`). `fcpOwned`: the Hosts FCP keeps for a fronted transport
 * (`listenerHosts`: under a node, those of the origin that fronts it).
 */
function mapHost(
  h: Doc<'panelHosts'>,
  fcpOwned: ReadonlySet<string>,
  isFront?: (h: Doc<'panelHosts'>) => boolean,
) {
  return {
    addressUuid: h.hostUuid,
    remark: h.remark,
    address: h.address,
    port: h.port,
    sni: h.sni ?? null,
    host: h.host ?? null,
    path: h.path ?? null,
    alpn: h.alpn ?? null,
    fingerprint: h.fingerprint ?? null,
    securityLayer: h.securityLayer ?? null,
    isDisabled: h.isDisabled,
    isHidden: h.isHidden,
    tag: h.tag ?? null,
    viewPosition: h.viewPosition ?? null,
    configProfileUuid: h.configProfileUuid ?? null,
    transportUuid: h.configProfileInboundUuid ?? null,
    nodeUuids: h.nodeUuids,
    operatorFront: isFront?.(h) ?? false,
    fcpOwned: fcpOwned.has(h.hostUuid),
  };
}

/**
 * The Hosts FCP keeps on this backend, one per fronted transport of a node (a
 * listener's Host): a template FCP writes and re-points by itself. A member's
 * subscription never carries it as it stands: the render gives each member one
 * of the node's pool addresses and, on REALITY, an SNI of the transport's
 * list. An operator's edit of it is refused (`servers.host_edge_owned`).
 *
 * `all`: every such Host of the backend. `ofNode`: those of the origin that
 * fronts THAT node (by the node's uuid, else its name), or of an origin that
 * fronts the whole backend. A Host is listed under every node that serves its
 * transport unless it is pinned, so under another node the same Host is not
 * that node's template: nothing says its members get pool addresses.
 */
async function listenerHosts(
  db: DatabaseReader,
  sid: Id<'backendServers'>,
): Promise<{
  all: ReadonlySet<string>;
  ofNode: (n: Pick<Doc<'panelNodes'>, 'nodeUuid' | 'name'>) => ReadonlySet<string>;
}> {
  const all = new Set<string>();
  const owners: { origin: Doc<'relays'>['origin']; uuids: string[] }[] = [];
  const relays = await db
    .query('relays')
    .withIndex('by_backend_server', (q) => q.eq('backendServerId', sid))
    .collect(); // small operator table
  for (const r of relays) {
    const uuids: string[] = [];
    for (const l of await db
      .query('relayListeners')
      .withIndex('by_relay', (q) => q.eq('relayId', r._id))
      .collect())
      if (l.host?.uuid) uuids.push(l.host.uuid);
    for (const u of uuids) all.add(u);
    if (uuids.length > 0) owners.push({ origin: r.origin, uuids });
  }
  const fronts = (
    origin: Doc<'relays'>['origin'],
    n: Pick<Doc<'panelNodes'>, 'nodeUuid' | 'name'>,
  ) =>
    origin.kind === 'backend-server' ||
    (origin.kind === 'panel-node' &&
      (origin.nodeUuid
        ? origin.nodeUuid === n.nodeUuid
        : origin.nodeName === originNameOf(n.name)));
  return {
    all,
    ofNode: (n) => new Set(owners.filter((o) => fronts(o.origin, n)).flatMap((o) => o.uuids)),
  };
}

interface NodeFronts {
  isFront: (h: Doc<'panelHosts'>) => boolean;
  keys: { stale: number; total: number } | null;
}

/**
 * Per node (by uuid), which of its Hosts are operator fronts its members no
 * longer get: those `relays.operatorFronts` records for the origin the node's
 * delivery binding names, by Host uuid (a backend does not keep remarks
 * unique; a record from before uuids were kept matches by remark until the
 * next look rewrites it). A member render leaves them out (docs/edges.md
 * "Direct-Host hides and the restore workflow"). A node with no active
 * binding is served the raw body, fronts included, so it has none. With each,
 * how many of the node's keys had not fetched since the binding was claimed
 * when last counted (`relays.frontKeys`; null when not counted for this claim):
 * their apps still use the fronts.
 */
async function leftOutFronts(
  db: DatabaseReader,
  sid: Id<'backendServers'>,
  nodes: readonly Doc<'panelNodes'>[],
): Promise<Map<string, NodeFronts>> {
  const out = new Map<string, NodeFronts>();
  const relays = await db
    .query('relays')
    .withIndex('by_backend_server', (q) => q.eq('backendServerId', sid))
    .collect(); // small operator table
  const bySlug = new Map(relays.filter((r) => r.operatorFronts).map((r) => [r.slug, r]));
  if (bySlug.size === 0) return out;
  for (const n of nodes) {
    const binding = await deliveryBindingFor(db, sid, originNameOf(n.name));
    const relay = binding ? bySlug.get(binding.relaySlug) : undefined;
    const fronts = relay?.operatorFronts;
    if (!fronts) continue;
    const counted = frontKeysFor(relay.frontKeys, binding);
    const keys = counted ? { stale: counted.stale, total: counted.total } : null;
    if (fronts.hostUuids) {
      const uuids = new Set(fronts.hostUuids.map((u) => u.toLowerCase()));
      out.set(n.nodeUuid, { isFront: (h) => uuids.has(h.hostUuid.toLowerCase()), keys });
    } else {
      const remarks = new Set(fronts.remarks);
      out.set(n.nodeUuid, { isFront: (h) => remarks.has(h.remark), keys });
    }
  }
  return out;
}

/**
 * One instance as a tree: node -> profile -> served transports -> Hosts + mode groups.
 * A Host pinned to specific nodes appears under those only; an unpinned one
 * under every node serving its transport. What hangs off no node (a profile no
 * node runs, a Host on a transport no node serves) is returned as `unattached`,
 * because that is exactly what an operator needs to notice.
 */
export const tree = internalQuery({
  args: { slug: v.string() },
  handler: async (ctx, { slug }) => {
    const server = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', slug))
      .unique();
    if (!server) throw new ConvexError({ code: 'not_found', message: 'Backend server not found' });
    const sid = server._id;
    const [nodes, profiles, hosts, squads, state] = await Promise.all([
      ctx.db
        .query('panelNodes')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect(),
      ctx.db
        .query('panelProfiles')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect(),
      ctx.db
        .query('panelHosts')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect(),
      ctx.db
        .query('panelSquads')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect(),
      ctx.db
        .query('panelObserveState')
        .withIndex('by_server', (q) => q.eq('backendServerId', server._id))
        .unique(),
    ]);
    const frontsOf = await leftOutFronts(ctx.db, sid, nodes);
    const fcpHosts = await listenerHosts(ctx.db, sid);
    // The transports that are a mode's ENCRYPTED TWIN, and the address FCP
    // keeps for a node's twin (convex/nodeTwins.ts): a template like the
    // listener's own, never a member's address as it stands.
    const setup = await ctx.db
      .query('panelSetups')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .unique();
    const twinUuids = new Set(
      (setup?.modes ?? []).map((m) => m.twin?.uuid).filter((u): u is string => !!u),
    );
    const twinHostOf = new Map<string, string>();
    for (const i of await ctx.db
      .query('panelNodeIntents')
      .withIndex('by_server', (q) => q.eq('backendServerId', sid))
      .collect())
      if (i.twin?.hostUuid) twinHostOf.set(i.name, i.twin.hostUuid);
    const twinHostsOfNode = (n: Pick<Doc<'panelNodes'>, 'name'>) =>
      hosts
        .filter(
          (h) =>
            // The address FCP recorded for the node's twin is FCP's wherever a
            // panel edit moved it: it never becomes one to edit by hand.
            h.hostUuid === twinHostOf.get(n.name) ||
            // Written, its uuid not recorded yet: only on a twin's transport,
            // under the form FCP names the node's origin addresses by.
            (!!h.configProfileInboundUuid &&
              twinUuids.has(h.configProfileInboundUuid) &&
              isUnrecordedTwinHost(h, {
                twinUuid: h.configProfileInboundUuid,
                originRemark: relayRemarkRegex(originNameOf(n.name)),
              })),
        )
        .map((h) => h.hostUuid);
    const profileBy = new Map(profiles.map((p) => [p.profileUuid, p]));
    const usedProfiles = new Set<string>();
    const placedHosts = new Set<string>();
    const tagOf = new Map<string, string>();
    for (const p of profiles) for (const i of p.inbounds) tagOf.set(i.inboundUuid, i.tag);

    // Keys, people online, traffic, CPU and the 24-hour check bars per node
    // (convex/nodeNumbers.ts): null where not known.
    const numbersOf = await nodeNumbersOfServer(ctx.db, sid, nodes);
    const nodeViews = nodes
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((n) => {
        const profile = n.configProfileUuid ? profileBy.get(n.configProfileUuid) : undefined;
        if (profile) usedProfiles.add(profile.profileUuid);
        const active = new Set(n.activeInboundUuids);
        const fcpOwned = new Set([...fcpHosts.ofNode(n), ...twinHostsOfNode(n)]);
        const transports = (profile?.inbounds ?? [])
          .filter((i) => active.has(i.inboundUuid))
          .map((i) => {
            const mine = hosts.filter(
              (h) =>
                h.configProfileInboundUuid === i.inboundUuid &&
                (h.nodeUuids.length === 0 || h.nodeUuids.includes(n.nodeUuid)),
            );
            for (const h of mine) placedHosts.add(h.hostUuid);
            return {
              ...mapInbound(i),
              // A mode's encrypted twin: it rides the node's own addresses.
              twin: twinUuids.has(i.inboundUuid),
              // Which clients it refuses on this node's Xray (unknown until observed with it).
              realityRefusal: i.realityClients
                ? realityClientRefusal(i.realityClients, n.xrayVersion ?? null)
                : null,
              addresses: mine
                .sort((a, b) => (a.viewPosition ?? 0) - (b.viewPosition ?? 0))
                .map((h) => mapHost(h, fcpOwned, frontsOf.get(n.nodeUuid)?.isFront)),
              modeGroups: squads
                .filter((sq) => sq.inboundUuids.includes(i.inboundUuid))
                .map((sq) => ({ groupUuid: sq.squadUuid, name: sq.name })),
            };
          });
        return {
          nodeUuid: n.nodeUuid,
          name: n.name,
          address: n.address ?? null,
          port: n.port ?? null,
          countryCode: n.countryCode ?? null,
          online: n.online,
          isDisabled: n.isDisabled,
          usersOnline: n.usersOnline,
          tags: n.tags,
          xrayVersion: n.xrayVersion ?? null,
          frontKeys: frontsOf.get(n.nodeUuid)?.keys ?? null,
          numbers: numbersOf.get(n.name)!.numbers,
          checks: numbersOf.get(n.name)!.checks,
          profile: profile
            ? {
                profileUuid: profile.profileUuid,
                name: profile.name,
                transportCount: profile.inbounds.length,
                changedAt: iso(profile.tokenChangedAt),
              }
            : null,
          transports,
        };
      });

    return {
      instance: { id: server._id as string, slug: server.slug, name: server.name },
      observable: capabilitiesOf(server.backend).panelObservation,
      state: mapState(state),
      nodes: nodeViews,
      profiles: profiles
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((p) => ({
          profileUuid: p.profileUuid,
          name: p.name,
          shapeHash: p.shapeHash,
          changedAt: iso(p.tokenChangedAt),
          foreignEditAt: iso(p.foreignEditAt),
          nodeCount: nodes.filter((n) => n.configProfileUuid === p.profileUuid).length,
          transports: p.inbounds.map(mapInbound),
        })),
      modeGroups: squads
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((sq) => ({
          groupUuid: sq.squadUuid,
          name: sq.name,
          membersCount: sq.membersCount ?? null,
          transportTags: sq.inboundUuids.map((u) => tagOf.get(u) ?? null),
          transportUuids: sq.inboundUuids,
        })),
      addresses: hosts
        .sort((a, b) => (a.viewPosition ?? 0) - (b.viewPosition ?? 0))
        .map((h) => mapHost(h, fcpHosts.all)),
      unattached: {
        profiles: profiles.filter((p) => !usedProfiles.has(p.profileUuid)).map((p) => p.name),
        addresses: hosts.filter((h) => !placedHosts.has(h.hostUuid)).map((h) => h.remark),
      },
    };
  },
});

/**
 * Who feels a change to these transports of a profile: the nodes the backend will
 * re-apply it to, and the origins whose listeners are bound to them.
 */
export const profileBlastRadius = internalQuery({
  args: {
    backendServerId: v.id('backendServers'),
    profileUuid: v.string(),
    inboundUuids: v.array(v.string()),
  },
  handler: async (ctx, { backendServerId: sid, profileUuid, inboundUuids }) => {
    const nodes = (
      await ctx.db
        .query('panelNodes')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect()
    ).filter((n) => !n.isDisabled && n.configProfileUuid === profileUuid);
    const wanted = new Set(inboundUuids);
    const relays = await ctx.db
      .query('relays')
      .withIndex('by_backend_server', (q) => q.eq('backendServerId', sid))
      .collect();
    const affected: { relaySlug: string; listenerKeys: string[]; publishedEdges: number }[] = [];
    for (const r of relays) {
      const listeners = (
        await ctx.db
          .query('relayListeners')
          .withIndex('by_relay', (q) => q.eq('relayId', r._id))
          .collect()
      ).filter(
        (l) =>
          !l.retired && !!l.panelBinding && wanted.has(l.panelBinding.configProfileInboundUuid),
      );
      if (listeners.length > 0)
        affected.push({
          relaySlug: r.slug,
          listenerKeys: listeners.map((l) => l.listenerKey),
          publishedEdges: r.publishedEdgeIds.length,
        });
    }
    return { restartsNodes: nodes.map((n) => n.name), affectedRelays: affected };
  },
});

/**
 * Check the mode group pools operators pasted into mode placements against the
 * mode groups the backend really has. A pool is write-only over HTTP (it is never
 * echoed), so this answers in COUNTS and mode group names, never the pasted uuids:
 * a uuid the backend lacks issues keys nobody can use, and a mode group without an
 * transport issues keys that connect to nothing.
 */
export const validatePlacements = internalQuery({
  args: { slug: v.string() },
  handler: async (ctx, { slug }) => {
    const server = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', slug))
      .unique();
    if (!server) throw new ConvexError({ code: 'not_found', message: 'Backend server not found' });
    const sid = server._id;
    const [squads, placements, state] = await Promise.all([
      ctx.db
        .query('panelSquads')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .collect(),
      ctx.db
        .query('modePlacements')
        .withIndex('by_backend', (q) => q.eq('backend', server.backend))
        .collect(),
      ctx.db
        .query('panelObserveState')
        .withIndex('by_server', (q) => q.eq('backendServerId', sid))
        .unique(),
    ]);
    const known = new Map(squads.map((sq) => [sq.squadUuid, sq]));
    return {
      observedAt: iso(state?.observedAt),
      modes: placements
        .map((p) => {
          const pool = poolFromConfig(p.config);
          const present = pool.filter((u) => known.has(u));
          return {
            modeSlug: p.modeSlug,
            modeGroups: pool.length,
            // Several instances can share a backend type: a uuid missing HERE
            // may live on another backend, so this is a count to look into, not
            // a verdict.
            unknownHere: pool.length - present.length,
            withoutTransports: present
              .map((u) => known.get(u)!)
              .filter((sq) => sq.inboundUuids.length === 0)
              .map((sq) => sq.name),
          };
        })
        .sort((a, b) => a.modeSlug.localeCompare(b.modeSlug)),
    };
  },
});

// --- removing a backend server: its server-management rows go with it ---------------------------

/**
 * What keeps a backend server from being removed (docs/servers.md "Removing a
 * backend server"): a node FCP manages on it that is not retired (retire it
 * from its page first: its addresses, origin and members' delivery are the
 * retirement's to undo), an origin Edges still protects on it (a whole-server
 * one has no node: its edges are provider resources only its removal tears
 * down), a temporary key FCP minted there and has not removed yet (a test
 * link's, a qualification's: only the backend can remove it), a setup run or
 * a rename running now, or a backend write still open. Null when nothing
 * does: what is left is FCP's record of the backend, removed with it
 * (`purgeRemovedBackend`).
 */
export async function removalBlocker(
  db: DatabaseReader,
  sid: Id<'backendServers'>,
): Promise<{ code: string; message: string } | null> {
  const intents = await db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .collect();
  const managed = intents.filter((i) => i.state !== 'retired');
  if (managed.length > 0)
    return {
      code: 'server.has_nodes',
      message: `FCP manages ${managed.length === 1 ? 'a node' : `${managed.length} nodes`} on this backend (${managed
        .slice(0, 3)
        .map((i) => i.name)
        .join(', ')}). Retire ${managed.length === 1 ? 'it' : 'them'} from Servers first`,
    };
  const origins = await db
    .query('relays')
    .withIndex('by_backend_server', (q) => q.eq('backendServerId', sid))
    .take(4);
  if (origins.length > 0)
    return {
      code: 'server.has_origins',
      message: `Edges still front ${origins.length === 1 ? 'an origin' : 'origins'} on this backend (${origins
        .slice(0, 3)
        .map((r) => r.slug)
        .join(', ')}). Remove ${origins.length === 1 ? 'its' : 'their'} fronting in Edges first`,
    };
  // A removed origin's qualification user is removed after its row, by a
  // scheduled action that needs this backend to reach it.
  if (await qualificationCleanupPending(db, sid))
    return {
      code: 'server.keys_pending',
      message:
        'A removed origin’s temporary key on this backend is still being removed. Try again shortly',
    };
  for (const removal of ['pending', 'failed'] as const) {
    const key = await db
      .query('edgeTestCredentials')
      .withIndex('by_server_removal', (q) => q.eq('backendServerId', sid).eq('removal', removal))
      .first();
    if (key)
      return {
        code: 'server.keys_pending',
        message:
          removal === 'pending'
            ? 'A temporary test key FCP made on this backend is not removed yet. Try again once it has expired and been removed'
            : 'FCP could not remove a temporary test key it made on this backend. Remove it on the backend, then try again',
      };
  }
  const setup = await db
    .query('panelSetups')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .unique();
  if (setup?.claim && setup.claim.expiresAt > Date.now())
    return { code: 'server.setup_running', message: 'This backend is being set up right now' };
  const renaming = await db
    .query('panelNodeRenames')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .filter((q) => q.eq(q.field('state'), 'running'))
    .first();
  if (renaming)
    return { code: 'server.rename_running', message: 'A node of this backend is being renamed' };
  const open = await db
    .query('panelOps')
    .withIndex('by_open', (q) => q.eq('open', true).eq('backendServerId', sid))
    .first();
  if (open)
    return {
      code: 'server.op_running',
      message: 'A change to this backend is still being made. Try again once it is done',
    };
  return null;
}

/** How far back a removed origin's scheduled key cleanup is looked for (it is scheduled to run at once). */
const CLEANUP_LOOKBACK_MS = 15 * 60_000;

/**
 * A removed origin's qualification user (or an unsettled mint of one) is
 * removed after its row by a scheduled action (`relays.finalizeDelete`),
 * which reads this backend to reach the user: true while one for this
 * backend has not run yet.
 */
async function qualificationCleanupPending(
  db: DatabaseReader,
  sid: Id<'backendServers'>,
): Promise<boolean> {
  const since = Date.now() - CLEANUP_LOOKBACK_MS;
  const recent = await db.system
    .query('_scheduled_functions')
    .withIndex('by_creation_time', (q) => q.gt('_creationTime', since))
    .collect();
  return recent.some(
    (f) =>
      (f.state.kind === 'pending' || f.state.kind === 'inProgress') &&
      f.name.includes('relayQualification') &&
      /remove(BackendUser|ByUsername)$/.test(f.name) &&
      (f.args[0] as { backendServerId?: string } | undefined)?.backendServerId === sid,
  );
}

/** A dry run reads at most this many rows of each table; a purge deletes at most this many per call. */
const PURGE_READ_CAP = 1000;
const PURGE_BATCH = 400;

/**
 * Every server-management row of a backend, per table, rows that point at
 * another one first (activation runs and retirements before their node,
 * rollouts before their binding, requirements before their port change).
 * At most `cap` per table.
 */
async function rowsOfBackend(
  db: DatabaseReader,
  sid: Id<'backendServers'>,
  cap: number,
): Promise<Array<[TableNames, Id<TableNames>[]]>> {
  const ids = (rows: { _id: Id<TableNames> }[]) => rows.map((r) => r._id);
  const intents = await db
    .query('panelNodeIntents')
    .withIndex('by_server', (q) => q.eq('backendServerId', sid))
    .take(cap);
  const bindings = await db
    .query('sniInboundBindings')
    .withIndex('by_server_inbound', (q) => q.eq('backendServerId', sid))
    .take(cap);
  const runs: Id<TableNames>[] = [];
  const retirements: Id<TableNames>[] = [];
  for (const i of intents) {
    if (runs.length < cap)
      runs.push(
        ...ids(
          await db
            .query('panelActivationRuns')
            .withIndex('by_intent', (q) => q.eq('intentId', i._id))
            .take(cap - runs.length),
        ),
      );
    if (retirements.length < cap)
      retirements.push(
        ...ids(
          await db
            .query('panelRetirements')
            .withIndex('by_intent', (q) => q.eq('intentId', i._id))
            .take(cap - retirements.length),
        ),
      );
  }
  const rollouts: Id<'sniRollouts'>[] = [];
  for (const b of bindings)
    if (rollouts.length < cap)
      rollouts.push(
        ...(
          await db
            .query('sniRollouts')
            .withIndex('by_binding', (q) => q.eq('bindingId', b._id))
            .take(cap - rollouts.length)
        ).map((r) => r._id),
      );
  // A rollout's acceptance receipts go before it (nothing else removes them once it is gone).
  const receipts: Id<TableNames>[] = [];
  for (const rolloutId of rollouts)
    if (receipts.length < cap)
      receipts.push(
        ...ids(
          await db
            .query('sniAcceptanceReceipts')
            .withIndex('by_rollout', (q) => q.eq('rolloutId', rolloutId))
            .take(cap - receipts.length),
        ),
      );
  return [
    // A guided setup run's history names an activation run: it goes first.
    [
      'edgeSetupRuns',
      ids(
        await db
          .query('edgeSetupRuns')
          .withIndex('by_origin', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    // A keep-dark removal of an origin leaves its confirmed hides behind.
    [
      'edgeHostHides',
      ids(
        await db
          .query('edgeHostHides')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'edgeDeliveryBindings',
      ids(
        await db
          .query('edgeDeliveryBindings')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    ['panelActivationRuns', runs],
    ['panelRetirements', retirements],
    ['sniAcceptanceReceipts', receipts],
    ['sniRollouts', rollouts],
    [
      'panelPortRequirements',
      ids(
        await db
          .query('panelPortRequirements')
          .withIndex('by_server_node', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelNodeAliases',
      ids(
        await db
          .query('panelNodeAliases')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelNodeRenames',
      ids(
        await db
          .query('panelNodeRenames')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelMaintenanceHolds',
      ids(
        await db
          .query('panelMaintenanceHolds')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelPortChanges',
      ids(
        await db
          .query('panelPortChanges')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelOwnership',
      ids(
        await db
          .query('panelOwnership')
          .withIndex('by_server_kind_identity', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'backendObligations',
      ids(
        await db
          .query('backendObligations')
          .withIndex('by_server_kind_identity', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelClaims',
      ids(
        await db
          .query('panelClaims')
          .withIndex('by_server_key', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelOps',
      ids(
        await db
          .query('panelOps')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'sniInboundNameHistory',
      ids(
        await db
          .query('sniInboundNameHistory')
          .withIndex('by_inbound_name', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelNodes',
      ids(
        await db
          .query('panelNodes')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelHosts',
      ids(
        await db
          .query('panelHosts')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelProfiles',
      ids(
        await db
          .query('panelProfiles')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelSquads',
      ids(
        await db
          .query('panelSquads')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'backendNodeInventory',
      ids(
        await db
          .query('backendNodeInventory')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'checkHistory',
      ids(
        await db
          .query('checkHistory')
          .withIndex('by_node', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'remnawaveNodeStats',
      ids(
        await db
          .query('remnawaveNodeStats')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'panelObserveState',
      ids(
        await db
          .query('panelObserveState')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    // The revocation watch's rows (convex/revocationWatches.ts): a watch per
    // revoked key and a pending or past cut per node of this backend.
    [
      'revocationWatches',
      ids(
        (
          await Promise.all(
            (['watching', 'leaked', 'stuck'] as const).map((state) =>
              db
                .query('revocationWatches')
                .withIndex('by_server_state', (q) =>
                  q.eq('backendServerId', sid).eq('state', state),
                )
                .take(cap),
            ),
          )
        )
          .flat()
          .slice(0, cap),
      ),
    ],
    [
      'nodeSessionCuts',
      ids(
        await db
          .query('nodeSessionCuts')
          .withIndex('by_server_node', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    ['panelNodeIntents', ids(intents)],
    ['sniInboundBindings', ids(bindings)],
    // Egress routes (convex/egress.ts): its tracked profiles and its stage.
    [
      'egressProfiles',
      ids(
        await db
          .query('egressProfiles')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
    [
      'appSettings',
      ids(
        await db
          .query('appSettings')
          .withIndex('by_key', (q) => q.eq('key', egressBackendKey(sid)))
          .take(1),
      ),
    ],
    [
      'appSettings',
      ids(
        await db
          .query('appSettings')
          .withIndex('by_key', (q) => q.eq('key', egressAckKey(sid)))
          .take(1),
      ),
    ],
    [
      'panelSetups',
      ids(
        await db
          .query('panelSetups')
          .withIndex('by_server', (q) => q.eq('backendServerId', sid))
          .take(cap),
      ),
    ],
  ];
}

/**
 * Remove what FCP kept about a backend server that is gone: its setup, nodes,
 * renames and aliases, port changes, activation runs, retirements, holds,
 * ownership, ledger, caches, the guided setup runs and delivery bindings its
 * removed origins left, and the server-name binding and history its
 * transports had (a family rollout reads a binding). A dry run unless
 * `dryRun: false`: it counts and changes nothing. A real run deletes a batch
 * and comes back for the next until nothing is left. Refused while the
 * backend server is still there. Removing a backend server runs it; a backend
 * an earlier release removed is cleared by hand, through the deployer
 * (docs/beta-deploy.md "One-off functions"), after `removedBackends` named it.
 */
export const purgeRemovedBackend = internalMutation({
  args: { backendServerId: v.id('backendServers'), dryRun: v.optional(v.boolean()) },
  handler: async (ctx, { backendServerId: sid, dryRun }) => {
    if (await ctx.db.get(sid))
      throw new ConvexError({
        code: 'server.still_there',
        message: 'That backend server is still there. Remove it first',
      });
    const dry = dryRun !== false;
    const rows = await rowsOfBackend(ctx.db, sid, dry ? PURGE_READ_CAP : PURGE_BATCH);
    const found = Object.fromEntries(
      rows.filter(([, ids]) => ids.length > 0).map(([table, ids]) => [table, ids.length]),
    );
    if (dry)
      return {
        dryRun: true as const,
        rows: found,
        capped: rows.some(([, ids]) => ids.length >= PURGE_READ_CAP),
      };
    let budget = PURGE_BATCH;
    let deleted = 0;
    for (const [, ids] of rows)
      for (const id of ids) {
        if (budget <= 0) break;
        await ctx.db.delete(id);
        budget--;
        deleted++;
      }
    const total = rows.reduce((n, [, ids]) => n + ids.length, 0);
    const more = total > deleted || rows.some(([, ids]) => ids.length >= PURGE_BATCH);
    if (more)
      await ctx.scheduler.runAfter(0, internal.serverAdmin.purgeRemovedBackend, {
        backendServerId: sid,
        dryRun: false,
      });
    if (deleted > 0)
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'admin.backend_server.purge',
        targetType: 'backend_server',
        targetId: sid,
        payload: { rows: deleted, more },
      });
    return { dryRun: false as const, rows: found, deleted, more };
  },
});

/** The tables a removed backend's rows are found in (each row names its backend server). */
const ORPHAN_TABLES = [
  'panelSetups',
  'panelObserveState',
  'panelNodeIntents',
  'sniInboundBindings',
  'edgeDeliveryBindings',
  'edgeHostHides',
  'panelOwnership',
] as const;
const orphanTable = v.union(
  v.literal('panelSetups'),
  v.literal('panelObserveState'),
  v.literal('panelNodeIntents'),
  v.literal('sniInboundBindings'),
  v.literal('edgeDeliveryBindings'),
  v.literal('edgeHostHides'),
  v.literal('panelOwnership'),
);

/** One page of a table's rows, as the backend servers they name. */
export const backendIdsPage = internalQuery({
  args: { table: orphanTable, cursor: v.union(v.string(), v.null()) },
  handler: async (ctx, { table, cursor }) => {
    // Every listed table carries `backendServerId`; one of them stands for all.
    const page = await ctx.db.query(table as 'panelOwnership').paginate({ cursor, numItems: 500 });
    return {
      ids: [...new Set(page.page.map((r) => r.backendServerId))],
      next: page.isDone ? null : page.continueCursor,
    };
  },
});

/** The ones among these backend servers that are gone. */
export const goneBackends = internalQuery({
  args: { ids: v.array(v.id('backendServers')) },
  handler: async (ctx, { ids }) => {
    const gone: Id<'backendServers'>[] = [];
    for (const id of ids) if (!(await ctx.db.get(id))) gone.push(id);
    return gone;
  },
});

/**
 * Backend servers that are gone while FCP still keeps server-management rows
 * for them (an earlier release removed the backend row alone). Each is one
 * `purgeRemovedBackend` away from clean. Every table is read to its end, a
 * page at a time.
 */
export const removedBackends = internalAction({
  args: {},
  handler: async (ctx): Promise<Id<'backendServers'>[]> => {
    const sids = new Set<Id<'backendServers'>>();
    for (const table of ORPHAN_TABLES) {
      let cursor: string | null = null;
      do {
        const page: { ids: Id<'backendServers'>[]; next: string | null } = await ctx.runQuery(
          internal.serverAdmin.backendIdsPage,
          { table, cursor },
        );
        for (const id of page.ids) sids.add(id);
        cursor = page.next;
      } while (cursor);
    }
    return ctx.runQuery(internal.serverAdmin.goneBackends, { ids: [...sids] });
  },
});
