/**
 * Admin-facing origin reads/writes that span the origin modules: the summary the
 * CMS renders, the config namespace (with write-only probe secrets), the IaC
 * by-slug view, the published-endpoint view, live LB snapshots, operator
 * resolutions for parked edges, and the per-family render preview. Route
 * plumbing is in httpEdges.ts.
 */
import { nameBlockReader } from './probeDomains';
import { ownCodesOf } from './lib/edges/ownPools';
import { ConvexError, v } from 'convex/values';
import { verificationListenerOf } from './lib/edges/verificationContext';
import { internalMutation, internalQuery } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { internal } from './_generated/api';
import { bumpFactsGen, schedulePreference } from './countryListFacts';
import { upsertSettingRow } from './appSettings';
import { writeAuditLog } from './lib/audit';
import {
  EDGE_CONFIG_BOUNDS,
  EDGE_DEFAULTS,
  EDGE_KEYS,
  RENDER_CLIENT_FAMILIES,
  flattenEdgeConfig,
  drainWarnings,
  edgeConfigWrites,
  edgeSecretStatus,
  edgeSecretWrites,
  resolveEdgeConfig,
  resolveEdgeSecrets,
  type RenderClientFamily,
} from './lib/edgeConfig';
import { clientCheckService } from './lib/edges/clientCheck/client';
import { resolveCensoredCountries } from './lib/censoredCountries';
import { resolveSniConfig } from './lib/sniConfig';
import { resolveMemberCountryConfig } from './memberCountry';
import { assignEndpoints, edgeHostname, edgeLayer } from './lib/edges/assignment';
import { hostTargetFor } from './lib/edges/layers';
import { parseIntent } from './lib/edges/intent';
import { qualificationBinding, qualificationVerdict } from './lib/edges/frontCheck/binding';
import { CLIENT_FAMILY_FORMATS } from './lib/edges/clientFamilies';
import { previewSample, withUncarried } from './lib/edges/preview';
import { applyEdgeRender } from './lib/edges/renderPipeline';
import { entryNamesOf, exitPlaceOf, relabelMemberEntries } from './lib/memberEntryNames';
import { entryNamingOf } from './subscriptions';
import { effectiveRule, ruleForDelivery } from './lib/edges/render';
import { publishedCount } from './lib/edges/pool';
import { isTerminalPhase, progressPercent } from './lib/edges/rotation';
import { isTerminalRunState } from './lib/edges/setupRuns';
import {
  assertNoRotationOrQuarantine,
  dropEdgeFromPool,
  mapRelayAdmin,
  scheduleMirrorRefresh,
} from './relays';
import { hostSniOf, listenerRemark, listenersOf, mapListenerAdmin } from './relayListeners';
import { websocketNodeOf } from './lib/edges/websocketNode';
import { EDGE_PROVIDER_CAPABILITIES } from './lib/edges/providers/capabilities';
import { protocolLabel } from './lib/edges/protocols';
import { clientCheckServiceReady } from './edgeClientCheck';
import { destroyedPatch, mapEdgeAdmin } from './edges';
import { deliveryStyleOf, latencyContextOf, publishedEdgesOf } from './edgeRender';
import { wideGuesses } from './lib/memberCountry';
import { isCountryCode } from '../src/shared/countryPoints';
import type { LatencyBand, PathFigure } from './lib/edges/latency';
import { EDGE_CREDENTIAL_FIELDS } from './lib/edges/accountSettings';
import { EDGE_NEW_ACCOUNT_OPTION_DEFAULTS, optionFieldsOf } from './lib/edges/providers/templates';
import { defaultsOf } from './lib/edges/providers/options';
import { EDGE_PROVIDER_IDS } from './lib/edgeProviderIds';
import { bumpEpochAndRefresh, setupRunLiveOn } from './lib/edges/relayGuards';
import { pickMoves } from './lib/edges/edgePick';
import { lanesOn } from './lib/edges/lanes';
import { locationsOfAccount } from './edgeLocations';
import { nameViewOf } from './edgeNames';
import { assertAdmission } from './lib/edges/maintenance';
import { AUDIENCE_NEEDS_SPREAD, holdsContainment } from './edgeAudiences';
import { lastEvalAtOf } from './lib/edges/evalStamps';

const SAMPLE_RENDER_KEY = 'sample-subscriber-0000';

// --- summary ---------------------------------------------------------------------------------------

export const summary = internalQuery({
  args: {},
  handler: async (ctx) => {
    const cfg = await resolveEdgeConfig(ctx.db);
    const origins = (await ctx.db.query('relays').collect()).sort((a, b) =>
      a.slug.localeCompare(b.slug),
    );
    const out = [];
    const counts = {
      relays: origins.length,
      published: 0,
      suspected: 0,
      rotating: 0,
      quarantined: 0,
      unreachableEdges: 0,
      needsOperator: 0,
    };
    for (const o of origins) {
      const edges = await ctx.db
        .query('edges')
        .withIndex('by_relay_status', (q) => q.eq('relayId', o._id))
        .collect();
      const pool = [];
      for (let i = 0; i < o.publishedEdgeIds.length; i++) {
        const id = o.publishedEdgeIds[i];
        if (!id) continue;
        const e = edges.find((x) => x._id === id);
        if (!e) continue;
        const unreachableIn = (e.reachability?.byCountry ?? [])
          .filter((c) => c.verdict === 'unreachable' && c.country !== 'XX')
          .map((c) => c.country);
        const mixedIn = (e.reachability?.byCountry ?? [])
          .filter((c) => c.verdict === 'mixed')
          .map((c) => c.country);
        if (unreachableIn.length > 0) counts.unreachableEdges++;
        pool.push({
          poolIndex: e.poolIndex ?? i,
          edgeId: e._id as string,
          provider: e.provider ?? null,
          managed: e.managed,
          addresses: {
            v4: e.addresses.v4 ?? null,
            v6: e.addresses.v6 ?? null,
            hostname: e.addresses.hostname ?? null,
          },
          layer: e.layer ?? 'l4',
          listenerId: e.listenerId as string,
          health: e.health,
          status: e.status,
          unreachableIn,
          mixedIn,
          accountId: (e.accountId as string | undefined) ?? null,
          locationId: (e.locationId as string | undefined) ?? null,
        });
      }
      counts.published += publishedCount(o.publishedEdgeIds);
      if (o.suspicion?.state === 'suspected') counts.suspected++;
      if (o.quarantine) counts.quarantined++;
      const needsOperator = edges.filter((e) => e.status === 'needs_operator').length;
      counts.needsOperator += needsOperator;
      let rotation: { id: string; kind: string; phase: string; percent: number } | null = null;
      if (o.activeRotationId) {
        const r = await ctx.db.get(o.activeRotationId);
        if (r && !isTerminalPhase(r.phase)) {
          counts.rotating++;
          const edge = r.toEdgeId ? edges.find((x) => x._id === r.toEdgeId) : null;
          rotation = {
            id: r._id as string,
            kind: r.kind,
            phase: r.phase,
            percent: progressPercent({
              phase: r.phase,
              stepStates: edge?.steps.map((s) => s.state),
              needsHostFlip: r.hostPlan.length > 0 || r.phase === 'host_flipping',
            }),
          };
        }
      }
      out.push({
        relay: mapRelayAdmin(
          o,
          cfg,
          await setupRunLiveOn(ctx.db, o),
          await lastEvalAtOf(ctx.db, o),
        ),
        pool,
        standbys: edges.filter((e) => e.status === 'active' && e.publication === 'unpublished')
          .length,
        draining: edges.filter((e) => e.status === 'draining').length,
        needsOperator,
        rotation,
      });
    }
    return { counts, relays: out, generatedAt: new Date().toISOString() };
  },
});

// --- config ---------------------------------------------------------------------------------------

export const configView = internalQuery({
  args: {},
  handler: async (ctx) => {
    const [config, secrets] = await Promise.all([
      resolveEdgeConfig(ctx.db),
      resolveEdgeSecrets(ctx.db),
    ]);
    // The zones a name for an address can go in: every zone of a DNS account
    // (operator-scale tables: a handful of accounts and locations).
    const nameZones: Array<{ id: string; zone: string; account: string }> = [];
    for (const acct of await ctx.db.query('edgeProviderAccounts').take(200)) {
      if (!EDGE_PROVIDER_CAPABILITIES[acct.provider].providesDns) continue;
      for (const loc of await locationsOfAccount(ctx.db, acct._id)) {
        const zone = (loc.placement as { zoneName?: unknown }).zoneName;
        if (typeof zone === 'string' && zone)
          nameZones.push({ id: loc._id, zone, account: acct.name });
      }
    }
    return {
      config,
      secrets: edgeSecretStatus(secrets),
      families: [...RENDER_CLIENT_FAMILIES],
      // Flat paths: what the settings page diffs against and resets to.
      defaults: flattenEdgeConfig(EDGE_DEFAULTS),
      bounds: EDGE_CONFIG_BOUNDS,
      nameZones,
      censoredCountries: (await resolveCensoredCountries(ctx.db)).codes,
    };
  },
});

/**
 * PATCH the `edge.*` namespace. `patch` is the nested config shape (any subset);
 * `patch.secrets` carries write-only probe credentials (blank = keep). Audited as
 * the list of changed keys only. A `render.*` change alters what every member
 * receives, so it bumps every enabled origin's publication epoch (the /sub cache
 * token) and refreshes the stored mirrors once.
 */
/** The settings that decide which accounts are trusted now (not only future strikes). */
const LANE_KEYS = new Set(['trust.promoteAfterDays', 'trust.strikesToSuspect', 'trust.strikeDays']);

export const patchConfig = internalMutation({
  args: { patch: v.any(), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { patch, actorAdminId }) => {
    const p = (patch && typeof patch === 'object' ? patch : {}) as Record<string, unknown>;
    const { secrets, ...rest } = p;
    const { writes, changedKeys } = edgeConfigWrites(rest);
    const secretWrites = edgeSecretWrites(secrets ?? {});
    for (const w of [...writes, ...secretWrites]) {
      await upsertSettingRow(ctx, w.key, w.value, actorAdminId);
    }
    const changed = [...changedKeys, ...secretWrites.map(() => 'probe.secret')];
    // Country lists switched on or off, or a new stale window: what evidence reads moved.
    if (changedKeys.some((k) => k === 'lists.enabled' || k === 'lists.staleDays'))
      await bumpFactsGen(ctx);
    // Allowlists start or stop putting their names first: the listeners follow.
    // (With a facts refresh above, they are looked at after it too.)
    if (changedKeys.includes('lists.preferNames')) await schedulePreference(ctx);
    // Switched on: feeds that waited take the version in use.
    if (changedKeys.includes('lists.enabled'))
      await ctx.scheduler.runAfter(0, internal.countryListFeeds.startPending, {});
    // Names for addresses on or off changes what every member is handed too.
    if (changedKeys.some((k) => k.startsWith('render.') || k === 'names.enabled')) {
      const now = Date.now();
      const relays = await ctx.db
        .query('relays')
        .withIndex('by_enabled', (q) => q.eq('enabled', true))
        .collect();
      for (const r of relays) {
        await ctx.db.patch(r._id, { publicationEpoch: r.publicationEpoch + 1, updatedAt: now });
      }
      await scheduleMirrorRefresh(ctx);
    } else if (changedKeys.some((k) => LANE_KEYS.has(k))) {
      // Which accounts are trusted moved (convex/edgeLanes.ts): a cached body
      // already answers only its own lane, but a stored mirror is rendered
      // again so none keeps trusted addresses for an account now open.
      await scheduleMirrorRefresh(ctx);
    }
    if (changed.length > 0) {
      const action = changed.every((k) => k.startsWith('render.'))
        ? 'admin.edge.render.change'
        : changed.every((k) => k.startsWith('probe.'))
          ? 'admin.edge.probe.change'
          : 'admin.edge.config.change';
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: actorAdminId ?? undefined,
        action,
        targetType: 'app_settings',
        payload: { changedKeys: changed },
      });
    }
    // A drain that a member's refresh cannot outlive is worth saying out loud
    // (a warning; the value is stored as given).
    const drainKeys = ['drainMinutes', 'burnedDrainMinutes', 'updateIntervalHours'];
    const warnings = changedKeys.some((k) => drainKeys.includes(k))
      ? drainWarnings(await resolveEdgeConfig(ctx.db))
      : [];
    return { changedKeys: changed, warnings };
  },
});

/**
 * The one automation switch (`POST /api/v1/admin/edges/automation {on}`): in
 * ONE mutation set `edge.enabled`, `edge.autoRotate`, `edge.probe.enabled` and
 * `edge.autoProvisionToDesired` to `on`. With FCP's own client check set up on
 * this deployment it also sets `edge.clientCheck.enabled`: a blocked address is
 * replaced by a new one FCP checks itself, so no spare is required and
 * `standbyPerListener` is left as it is, but only while the service answers
 * its health check (the same test a replace makes). Without the service, or
 * with it not answering, one verified spare per listener is kept
 * (`edge.standbyPerListener = 1`) when turning on (left as-is when turning
 * off, so nobody's bill changes twice). Never `render.enabled` or
 * `l7.autoSelect`; no origin row is touched (an origin's own `autoRotate` keeps
 * its meaning under the global gate). Audited as the boolean only.
 */
export const setAutomation = internalMutation({
  args: { on: v.boolean(), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { on, actorAdminId }) => {
    const flag = JSON.stringify(on);
    const clientCheck = clientCheckService(process.env) !== null;
    // A spare is let go only when a replace could count on the check today.
    const checkReady = clientCheck && (await clientCheckServiceReady(ctx.db));
    const writes: Array<{ key: string; value: string }> = [
      { key: EDGE_KEYS.enabled, value: flag },
      { key: EDGE_KEYS.autoRotate, value: flag },
      { key: EDGE_KEYS['probe.enabled'], value: flag },
      { key: EDGE_KEYS.autoProvisionToDesired, value: flag },
      ...(clientCheck ? [{ key: EDGE_KEYS['clientCheck.enabled'], value: flag }] : []),
      ...(on && !checkReady ? [{ key: EDGE_KEYS.standbyPerListener, value: '1' }] : []),
    ];
    for (const w of writes) await upsertSettingRow(ctx, w.key, w.value, actorAdminId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'edge.automation.set',
      targetType: 'app_settings',
      payload: { on },
    });
    return { on, changedKeys: writes.map((w) => w.key) };
  },
});

// --- origins: IaC + endpoints -----------------------------------------------------------------------

async function publishedEndpoints(
  ctx: { db: import('./_generated/server').DatabaseReader },
  origin: Doc<'relays'>,
) {
  // Role-usable endpoints ONLY: an edge that lost its address or listener must
  // make the role keep waiting, not configure a dud. (Assignment and preview
  // use the full, flagged pool elsewhere.)
  const { published } = await publishedEdgesOf(ctx, origin, { kind: 'member' });
  const listeners = await listenersOf(ctx, origin._id);
  // An L7 front answers DNS long before it carries the transport: require a
  // current, passing end-to-end proof, re-derived from the live rows.
  const usable = [];
  for (const p of published) {
    if (edgeLayer(p) !== 'l7') {
      usable.push(p);
      continue;
    }
    const edge = await ctx.db.get(p.edgeId as Id<'edges'>);
    const listener = edge ? await ctx.db.get(edge.listenerId) : null;
    const intent = edge ? parseIntent(edge.provisionIntent) : null;
    if (!edge || !listener || !intent) continue;
    const verdict = qualificationVerdict(
      edge.frontQualification,
      qualificationBinding({ listener, intent, params: listener.transportParams ?? {} }),
      Date.now(),
    );
    if (verdict === 'ok') usable.push(p);
  }
  return usable.map((p) => {
    const actives = p.serverNames.filter((s) => s.status === 'active').map((s) => s.sni);
    // ONE source for the Host tuple, shared with the flip and with assignment.
    const listenerRow = listeners.find((l) => (l._id as string) === p.listenerId);
    const target = hostTargetFor(
      p,
      p.proto,
      (listenerRow ? hostSniOf(listenerRow) : null) ?? actives[0] ?? null,
    );
    const layer = edgeLayer(p);
    const listener = listeners.find((l) => (l._id as string) === p.listenerId);
    return {
      poolIndex: p.poolIndex,
      edgeId: p.edgeId,
      provider: p.provider,
      listenerKey: p.listenerKey,
      templateHostRemark: listener ? listenerRemark(listener) : null,
      protocol: p.proto.protocol,
      streamTransport: p.proto.streamTransport,
      security: p.proto.security,
      layer,
      port: p.edgePort,
      addresses: {
        v4: p.addresses.v4 ?? null,
        v6: p.addresses.v6 ?? null,
        hostname: p.addresses.hostname ?? null,
      },
      hostname: edgeHostname(p),
      sni: target?.sni ?? null,
      hostHeader: target?.host ?? null,
      activeNames: layer === 'l7' && p.addresses.hostname ? [p.addresses.hostname] : actives,
    };
  });
}

/**
 * What a client must dial per listener (every origin kind): the listener's
 * template edge tuple. A manual origin lives off this alone.
 */
async function connectionPlan(
  ctx: { db: import('./_generated/server').DatabaseReader },
  origin: Doc<'relays'>,
  endpoints: Awaited<ReturnType<typeof publishedEndpoints>>,
) {
  const listeners = (await listenersOf(ctx, origin._id)).filter((l) => !l.retired && l.deployed);
  const out: Array<{
    listenerKey: string;
    address: string;
    port: number;
    sni: string | null;
    host: string | null;
  }> = [];
  for (const l of listeners) {
    const ep = endpoints
      .filter((e) => e.listenerKey === l.listenerKey)
      .sort((a, b) => a.poolIndex - b.poolIndex)[0];
    if (!ep) continue;
    const address = ep.hostname ?? ep.addresses.v4;
    if (!address) continue;
    out.push({
      listenerKey: l.listenerKey,
      address,
      port: ep.port,
      sni: ep.sni,
      host: ep.hostHeader,
    });
  }
  return out;
}

/** The Hosts the OPERATOR must create/keep when hostMode is `operator`. */
function hostsPlan(
  origin: Doc<'relays'>,
  listeners: Doc<'relayListeners'>[],
  plan: Awaited<ReturnType<typeof connectionPlan>>,
) {
  if (origin.hostMode !== 'operator') return { mode: origin.hostMode, hosts: [] };
  const hosts = [];
  for (const p of plan) {
    const l = listeners.find((x) => x.listenerKey === p.listenerKey);
    const remark = l ? listenerRemark(l) : null;
    if (!l || !remark || !l.panelBinding) continue;
    hosts.push({
      listenerKey: p.listenerKey,
      remark,
      address: p.address,
      port: p.port,
      sni: p.sni,
      host: p.host,
      inbound: {
        configProfileUuid: l.panelBinding.configProfileUuid,
        configProfileInboundUuid: l.panelBinding.configProfileInboundUuid,
      },
    });
  }
  return { mode: origin.hostMode, hosts };
}

function udpProviderAvailable(): boolean {
  return Object.values(EDGE_PROVIDER_CAPABILITIES).some((c) => c.udp);
}

/**
 * An origin's minimal projection (`GET …/relays/by-slug/{slug}`, an admin read
 * since the v1 role's registration route is gone). No detector state, no
 * rotation limits, no pool-wide provider names.
 */
export const relayBySlugView = internalQuery({
  args: { slug: v.string() },
  handler: async (ctx, { slug }) => {
    const origin = await ctx.db
      .query('relays')
      .withIndex('by_slug', (q) => q.eq('slug', slug))
      .unique();
    if (!origin) return null;
    const listeners = await listenersOf(ctx, origin._id);
    const endpoints = await publishedEndpoints(ctx, origin);
    const plan = await connectionPlan(ctx, origin, endpoints);
    const udp = udpProviderAvailable();
    const websocketNode = await websocketNodeOf(ctx.db, origin.origin);
    return {
      relay: {
        id: origin._id as string,
        slug: origin.slug,
        hostMode: origin.hostMode,
        delivery: origin.delivery,
        enabled: origin.enabled,
        deleting: origin.deleting ?? false,
        publicationEpoch: origin.publicationEpoch,
        originAddress: origin.originAddress,
        lastRegisteredAt: origin.lastRegisteredAt
          ? new Date(origin.lastRegisteredAt).toISOString()
          : null,
      },
      listeners: listeners
        .map((l) => {
          const m = mapListenerAdmin(l, { udpProviderAvailable: udp, websocketNode });
          return {
            listenerKey: m.listenerKey,
            protocol: m.protocol,
            streamTransport: m.streamTransport,
            security: m.security,
            transport: m.transport,
            originPort: m.originPort,
            layers: m.layers,
            excluded: m.excluded,
            deployed: m.deployed,
            retired: m.retired,
            templateHostRemark: m.templateHostRemark,
          };
        })
        .sort((a, b) => a.listenerKey.localeCompare(b.listenerKey)),
      publishedEndpoints: endpoints.map((e) => ({
        listenerKey: e.listenerKey,
        poolIndex: e.poolIndex,
        layer: e.layer,
        port: e.port,
        addresses: e.addresses,
        sni: e.sni,
        hostHeader: e.hostHeader,
      })),
      connectionPlan: plan,
      hostsPlan: hostsPlan(origin, listeners, plan),
    };
  },
});

/** The full admin view of an origin's listeners + endpoints (the CMS). */
export const relayListenersView = internalQuery({
  args: { relayId: v.id('relays') },
  handler: async (ctx, { relayId }) => {
    const origin = await ctx.db.get(relayId);
    if (!origin) return null;
    const listeners = await listenersOf(ctx, relayId);
    const udp = udpProviderAvailable();
    const websocketNode = await websocketNodeOf(ctx.db, origin.origin);
    const endpoints = await publishedEndpoints(ctx, origin);
    const plan = await connectionPlan(ctx, origin, endpoints);
    return {
      listeners: listeners
        .map((l) => ({
          ...mapListenerAdmin(l, { udpProviderAvailable: udp, websocketNode }),
          label: protocolLabel(l),
        }))
        .sort((a, b) => a.listenerKey.localeCompare(b.listenerKey)),
      publishedEndpoints: endpoints,
      connectionPlan: plan,
      hostsPlan: hostsPlan(origin, listeners, plan),
    };
  },
});

/**
 * The origin's address pick and what switching it would cost: the share of
 * members handed at least one different address, estimated over synthetic
 * seats with the pool as it is now (lib/edges/edgePick.ts), under the rule
 * members are actually rendered with: one address for a single-key backend or
 * a client family without a backup, two otherwise. Where the families differ,
 * the larger share (`upTo`). Read by the node page before the operator switches.
 */
export const edgePickView = internalQuery({
  args: { relayId: v.id('relays') },
  handler: async (ctx, { relayId }) => {
    const origin = await ctx.db.get(relayId);
    if (!origin) return null;
    const cfg = await resolveEdgeConfig(ctx.db);
    const { published } = await publishedEdgesOf(
      ctx,
      origin,
      { kind: 'member' },
      { includeIneligible: true },
    );
    const current = origin.edgePick ?? null;
    const other = current === 'hrw1' ? null : ('hrw1' as const);
    const style = origin.backendServerId
      ? await deliveryStyleOf(ctx, origin.backendServerId)
      : 'subscription';
    // The backup settings members are rendered with, across the enabled families.
    const backups = new Set(
      RENDER_CLIENT_FAMILIES.map((f) => effectiveRule(cfg.render, cfg.render.clients[f]))
        .filter((r) => r.enabled)
        .map((r) => ruleForDelivery(r, style).includeBackup),
    );
    if (backups.size === 0) backups.add(style === 'subscription');
    const estimates = [...backups].map((includeBackup) =>
      pickMoves(published, current, other, {
        now: Date.now(),
        preferDistinctProviders: cfg.render.preferDistinctProviders,
        includeBackup,
      }),
    );
    const share = (m: { sampled: number; moved: number }) =>
      m.sampled === 0 ? 0 : m.moved / m.sampled;
    const worst = estimates.reduce((a, b) => (share(b) > share(a) ? b : a));
    return {
      relaySlug: origin.slug,
      edgePick: current,
      published: published.length,
      switchTo: other,
      sampled: worst.sampled,
      moved: worst.moved,
      upTo: estimates.length > 1,
    };
  },
});

/**
 * Choose how members' addresses are picked from this origin's pool. `hrw1`
 * (rendezvous) is what stops a blocked address's holders from moving together
 * onto its replacement (docs/edges.md "Address enumeration"); `null` returns
 * to the legacy modulus walk. Every member whose pair changes gets a new
 * configuration at their next refresh (the preview says how many), so it is an
 * explicit, audited operator action and never a side effect.
 */
export const setEdgePick = internalMutation({
  args: {
    relayId: v.id('relays'),
    version: v.union(v.literal('hrw1'), v.null()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { relayId, version, actorAdminId }) => {
    await assertAdmission(ctx.db, 'registration');
    const origin = await ctx.db.get(relayId);
    if (!origin) throw new ConvexError({ code: 'not_found', message: 'Origin not found' });
    await assertNoRotationOrQuarantine(ctx.db, origin);
    // Contained addresses need the rendezvous walk (docs/edges.md "Addresses only for some countries").
    if (version === null && (await holdsContainment(ctx.db, origin)))
      throw new ConvexError(AUDIENCE_NEEDS_SPREAD);
    const changed = (origin.edgePick ?? null) !== version;
    if (changed) {
      await ctx.db.patch(relayId, { edgePick: version ?? undefined, updatedAt: Date.now() });
      // Reads the fresh row: the epoch is bumped on top of the patch above.
      const fresh = (await ctx.db.get(relayId))!;
      await bumpEpochAndRefresh(ctx, fresh);
    }
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'relay.edge_pick',
      targetType: 'relay',
      targetId: relayId,
      payload: { relaySlug: origin.slug, version: version ?? 'legacy' },
    });
    return { ok: true as const, changed, edgePick: version };
  },
});

/**
 * The step before rolling back to a build without seats and the address pick
 * (docs/edges.md § "Deploy notes"): drops `users.renderSeat` and
 * `relays.edgePick`, page by page, scheduling itself until done. Every key keeps
 * its `renderKey`, so nobody moves; origins go back to the legacy walk.
 */
export const clearSeatsForRollback = internalMutation({
  args: {
    phase: v.optional(v.union(v.literal('users'), v.literal('relays'))),
    cursor: v.optional(v.union(v.string(), v.null())),
  },
  handler: async (ctx, { phase, cursor }) => {
    let cleared = 0;
    // Run the contained addresses' rollback first: they need the rendezvous walk.
    if ((phase ?? 'users') === 'users' && !cursor)
      for (const r of await ctx.db.query('relays').collect())
        if (await holdsContainment(ctx.db, r)) throw new ConvexError(AUDIENCE_NEEDS_SPREAD);
    if ((phase ?? 'users') === 'users') {
      const page = await ctx.db.query('users').paginate({ cursor: cursor ?? null, numItems: 200 });
      for (const u of page.page)
        if (u.renderSeat !== undefined) {
          await ctx.db.patch(u._id, { renderSeat: undefined });
          cleared++;
        }
      await ctx.scheduler.runAfter(
        0,
        internal.edgeAdmin.clearSeatsForRollback,
        page.isDone ? { phase: 'relays' } : { phase: 'users', cursor: page.continueCursor },
      );
      return { cleared, done: false };
    }
    // Checked again where the walks change: containment may have begun since the first page.
    const relays = await ctx.db.query('relays').collect();
    for (const r of relays)
      if (await holdsContainment(ctx.db, r)) throw new ConvexError(AUDIENCE_NEEDS_SPREAD);
    for (const r of relays)
      if (r.edgePick !== undefined) {
        await ctx.db.patch(r._id, { edgePick: undefined });
        cleared++;
      }
    return { cleared, done: true };
  },
});

export const endpoints = internalQuery({
  args: { relayId: v.id('relays') },
  handler: async (ctx, { relayId }) => {
    const origin = await ctx.db.get(relayId);
    if (!origin) return null;
    const cfg = await resolveEdgeConfig(ctx.db);
    const { published } = await publishedEdgesOf(
      ctx,
      origin,
      { kind: 'member' },
      { includeIneligible: true },
    );
    // The sample must be assigned under the SAME family rule the renderer uses,
    // not under a default: with IPv6 emission off for a family, an edge that
    // only has a v6 address is not assignable, so a sample computed with v6
    // allowed would name an edge that family never renders.
    const assigned = assignEndpoints(SAMPLE_RENDER_KEY, published, {
      now: Date.now(),
      preferDistinctProviders: cfg.render.preferDistinctProviders,
      ...(origin.edgePick ? { edgePick: origin.edgePick } : {}),
      includeBackup: true,
      canEmitV6: RENDER_CLIENT_FAMILIES.every(
        (f) => effectiveRule(cfg.render, cfg.render.clients[f]).ipv6Mode !== 'off',
      ),
      namesPerEndpoint: cfg.render.namesPerEndpoint,
      backupNames: cfg.render.backupNames,
    });
    return {
      relaySlug: origin.slug,
      epoch: origin.publicationEpoch,
      published: await publishedEndpoints(ctx, origin),
      sample: {
        primary: assigned.primary
          ? { edgeId: assigned.primary.edge.edgeId, sni: assigned.primary.sni }
          : null,
        backup: assigned.backup
          ? { edgeId: assigned.backup.edge.edgeId, sni: assigned.backup.sni }
          : null,
      },
    };
  },
});

// --- render preview ---------------------------------------------------------------------------------

export const renderPreview = internalQuery({
  args: {
    relayId: v.id('relays'),
    family: v.string(),
    sampleKey: v.optional(v.string()),
    /**
     * "As a member in <country>": render as a freedom-family member whose
     * stored country this is (a listed country, or any real country while
     * latency ordering makes guesses of any: lib/memberCountry.ts
     * `wideGuesses`), with their names chosen and, while
     * `delivery.country.steer` is on, their addresses ordered for it.
     */
    country: v.optional(v.string()),
    /**
     * "As an open / a trusted member" on a node with address lanes on
     * (convex/edgeLanes.ts); absent = a trusted member there.
     */
    lane: v.optional(v.union(v.literal('open'), v.literal('trusted'))),
  },
  handler: async (ctx, { relayId, family, sampleKey, country, lane }) => {
    if (!(RENDER_CLIENT_FAMILIES as readonly string[]).includes(family)) {
      throw new ConvexError({ code: 'validation', message: 'unknown client family' });
    }
    const origin = await ctx.db.get(relayId);
    if (!origin) throw new ConvexError({ code: 'not_found', message: 'Origin not found' });
    const code = country?.trim().toUpperCase();
    if (code) {
      const listed = (await resolveCensoredCountries(ctx.db)).codes;
      const wide = wideGuesses(await resolveMemberCountryConfig(ctx.db));
      if (!listed.includes(code) && !(wide && isCountryCode(code)))
        throw new ConvexError({
          code: 'validation',
          message: wide ? 'Not a country code' : 'The country is not on the censored-country list',
        });
    }
    return renderPreviewFor(ctx, origin, family as RenderClientFamily, sampleKey, code, lane);
  },
});

/** The per-family preview over the sample body (shared with the setup-status rendering step). */
export async function renderPreviewFor(
  ctx: { db: import('./_generated/server').DatabaseReader },
  origin: Doc<'relays'>,
  fam: RenderClientFamily,
  sampleKey?: string,
  /** A country to render for (the member's stored country); absent = no country at all. */
  country?: string,
  /** The member's address lane on a node with lanes on; absent = a trusted member. */
  lane?: 'open' | 'trusted',
) {
  {
    const cfg = await resolveEdgeConfig(ctx.db);
    const steer = country ? (await resolveMemberCountryConfig(ctx.db)).steer : false;
    const curated = country ? (await resolveSniConfig(ctx.db)).curatedCountries : [];
    const { published, matchers } = await publishedEdgesOf(
      ctx,
      origin,
      { kind: 'member' },
      { includeIneligible: true },
    );
    const format = CLIENT_FAMILY_FORMATS[fam];
    // The preview body must speak what the listeners speak: one template entry
    // per listener (by its remark, or a synthetic one for an address-matched
    // listener at the origin address:port), each in the listener's own shape,
    // and none for a listener this family cannot carry (the panel builds none).
    const listeners = await listenersOf(ctx, origin._id);
    const active = listeners.filter((l) => !l.retired && l.deployed && l.enabled);
    const sample = previewSample(
      format,
      active.map((l) => ({
        key: l.listenerKey,
        remark: listenerRemark(l) ?? `${origin.slug}-${l.listenerKey}`,
        proto: { protocol: l.protocol, streamTransport: l.streamTransport, security: l.security },
      })),
    );
    const input = sample.body;
    // Address-matched listeners are found by origin address:port; the fixture
    // carries the example origin, so give those matchers the fixture's address.
    const previewMatchers = matchers.map((m) =>
      m.rule.kind === 'remark' ? m : { ...m, originAddress: '192.0.2.10' },
    );
    // The names members read: the node's own place leads every entry
    // (src/shared/entryNames.ts), and the relabel below names the groups.
    const naming = await entryNamingOf(ctx.db, origin.backendServerId ?? undefined);
    const out = applyEdgeRender(
      {
        epoch: origin.publicationEpoch,
        matchers: previewMatchers,
        published,
        rule: effectiveRule(cfg.render, cfg.render.clients[fam]),
        preferDistinctProviders: cfg.render.preferDistinctProviders,
        ...(origin.edgePick ? { edgePick: origin.edgePick } : {}),
        ...(lanesOn(origin) ? { memberLane: lane ?? 'trusted' } : {}),
        ...(origin.ownPools?.length ? { ownCountries: ownCodesOf(origin) } : {}),
        originAddress: '192.0.2.10',
        deliveryStyle: origin.backendServerId
          ? await deliveryStyleOf(ctx, origin.backendServerId)
          : 'subscription',
        minProvenForExclusive: cfg.country.minProvenForExclusive,
        ...(await latencyContextOf(ctx.db, origin, published)),
        exit: exitPlaceOf(naming),
      },
      input,
      sampleKey && sampleKey.length > 0 ? sampleKey : SAMPLE_RENDER_KEY,
      {
        now: Date.now(),
        ...(country ? { where: { country, curated }, edgeCountry: steer ? country : null } : {}),
      },
    );
    // What members receive: the rendered body through the member relabel (the
    // backend's group named after the site), and the names their app lists
    // (docs/edges.md "Names in apps").
    const body =
      out.delivery.kind === 'serve' ? relabelMemberEntries(out.body, naming).content : out.body;
    return {
      family: fam,
      format,
      input,
      body,
      names: out.delivery.kind === 'serve' ? entryNamesOf(body) : { entries: [], groups: [] },
      applied: out.applied,
      reason: out.reason ?? null,
      emitted: out.emitted,
      delivery: out.delivery,
      listeners: withUncarried(out.listeners ?? [], sample.uncarried),
      // "As a member in <country>": the country, whether edges were ordered by
      // it, and the tier each endpoint came from there.
      country: country ?? null,
      steered: !!country && steer,
      primaryTier: out.snapshot.primaryTier ?? null,
      backupTier: out.snapshot.backupTier ?? null,
      // Why each was picked there, beyond its tier (docs/edges.md "Locations
      // meant for a country", "Latency over the whole path").
      primaryWhy:
        out.meantFor && out.snapshot.primaryEdgeId
          ? {
              meantFor: out.meantFor.primary,
              ...latencyWhy(out.latency?.primary),
              ...audienceWhy(published, out.snapshot.primaryEdgeId),
            }
          : null,
      backupWhy:
        out.meantFor && out.snapshot.backupEdgeId
          ? {
              meantFor: out.meantFor.backup,
              ...latencyWhy(out.latency?.backup),
              ...audienceWhy(published, out.snapshot.backupEdgeId),
            }
          : null,
    };
  }
}

/** A contained endpoint's countries for the preview; nothing for one everyone may be handed. */
function audienceWhy(
  published: readonly { edgeId: string; audience?: string[] }[],
  edgeId: string,
): { audience?: string[] } {
  const a = published.find((e) => e.edgeId === edgeId)?.audience;
  return a?.length ? { audience: a } : {};
}

/** An endpoint's band and path for the preview; nothing while latency ordering is off. */
function latencyWhy(l: { band: LatencyBand; path: PathFigure | null } | null | undefined): {
  latency?: { band: 'near' | 'medium' | 'far'; ms: number | null; measured: boolean };
} {
  if (!l) return {};
  return {
    latency: {
      band: l.band === 0 ? 'near' : l.band === 1 ? 'medium' : 'far',
      ms: l.path?.ms ?? null,
      measured: l.path?.measured ?? false,
    },
  };
}

// --- edges: detail, live, operator resolutions ---------------------------------------------------------

export const edgeDetail = internalQuery({
  args: { edgeId: v.id('edges') },
  handler: async (ctx, { edgeId }) => {
    const e = await ctx.db.get(edgeId);
    if (!e) return null;
    const probes = await ctx.db
      .query('probeRuns')
      .withIndex('by_target_requested', (q) =>
        q.eq('targetKind', 'edge').eq('targetRef', edgeId as string),
      )
      .order('desc')
      .take(10);
    return {
      edge: await (async () => {
        const l = await ctx.db.get(e.listenerId);
        return mapEdgeAdmin(
          e,
          l ? await verificationListenerOf(ctx.db, l) : null,
          (await nameBlockReader(ctx.db))(e),
        );
      })(),
      live: parseLive(e),
      probes: probes.map((r) => ({
        id: r._id as string,
        source: r.source,
        status: r.status,
        requestedAt: new Date(r.requestedAt).toISOString(),
        okVantages: r.results.filter((x) => x.ok).length,
        failVantages: r.results.filter((x) => !x.ok).length,
      })),
      // Names for addresses (edgeNames.ts): admin display only.
      name: await (async () => {
        const n = await nameViewOf(ctx.db, edgeId);
        return n
          ? {
              ...n,
              movedAt: n.movedAt !== undefined ? new Date(n.movedAt).toISOString() : null,
              failure: n.failure
                ? { code: n.failure.code, at: new Date(n.failure.at).toISOString() }
                : null,
            }
          : null;
      })(),
    };
  },
});

function parseLive(e: Doc<'edges'>) {
  if (!e.liveSnapshot || !e.liveAt) return null;
  try {
    const parsed = JSON.parse(e.liveSnapshot) as { summary?: unknown; raw?: unknown };
    return {
      summary: parsed.summary ?? { addresses: {}, members: [], listeners: [] },
      raw: parsed.raw ?? null,
      liveAt: new Date(e.liveAt).toISOString(),
    };
  } catch {
    return null;
  }
}

export const liveView = internalQuery({
  args: { edgeId: v.id('edges') },
  handler: async (ctx, { edgeId }) => {
    const e = await ctx.db.get(edgeId);
    return { live: e ? parseLive(e) : null };
  },
});

export const recordLive = internalMutation({
  args: {
    edgeId: v.id('edges'),
    snapshot: v.string(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { edgeId, snapshot, actorAdminId }) => {
    const e = await ctx.db.get(edgeId);
    if (!e) throw new ConvexError({ code: 'not_found', message: 'Edge not found' });
    const now = Date.now();
    await ctx.db.patch(edgeId, {
      liveSnapshot: snapshot.slice(0, 200_000),
      liveAt: now,
      updatedAt: now,
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'edge.live.pulled',
      targetType: 'edge',
      targetId: edgeId,
      payload: { edgeId, accountId: e.accountId ?? null },
    });
    return { ok: true as const };
  },
});

/** Audit an edge's DDoS protection change (the provider call already happened). */
export const recordDdosChange = internalMutation({
  args: {
    edgeId: v.id('edges'),
    action: v.union(v.literal('enable'), v.literal('disable'), v.literal('remove')),
    state: v.union(v.literal('done'), v.literal('pending'), v.literal('unchanged')),
    profileTemplateSet: v.boolean(),
    bgp: v.optional(v.boolean()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const e = await ctx.db.get(a.edgeId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.edge.ddos.change',
      targetType: 'edge',
      targetId: a.edgeId,
      payload: {
        edgeId: a.edgeId,
        accountId: e?.accountId ?? null,
        action: a.action,
        state: a.state,
        profileTemplateSet: a.profileTemplateSet,
        bgp: a.bgp ?? null,
      },
    });
    return { ok: true as const };
  },
});

/**
 * Operator resolution for a parked edge (`needs_operator` / `ambiguous` steps):
 *  - `destroy`: the ledger is trusted; walk the destroy path again;
 *  - `forget`: the operator cleaned the provider by hand; mark destroyed with no calls;
 *  - `reactivate`: the resource turned out fine; back to an unpublished active edge.
 * Refused while the origin is quarantined or a rotation runs (the shared gate);
 * `forget` also heals the pool lists (an id that was still listed is removed and
 * the epoch bumped). Audited as `edge.destroy` / `edge.forget` / `edge.reactivate`.
 */
export const resolveOperator = internalMutation({
  args: {
    edgeId: v.id('edges'),
    action: v.union(v.literal('destroy'), v.literal('forget'), v.literal('reactivate')),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { edgeId, action, actorAdminId }) => {
    const e = await ctx.db.get(edgeId);
    if (!e) throw new ConvexError({ code: 'not_found', message: 'Edge not found' });
    if (e.publication === 'published') {
      throw new ConvexError({ code: 'conflict', message: 'Unpublish the edge first' });
    }
    const now = Date.now();
    const origin = await ctx.db.get(e.relayId);
    if (origin) await assertNoRotationOrQuarantine(ctx.db, origin);
    if (action === 'destroy') {
      await ctx.db.patch(edgeId, {
        status: 'destroying',
        destroyAttempts: 0,
        destroyConfirm: undefined,
        // Restart a parked shared-resource teardown from its first phase.
        sharedTeardown: undefined,
        sharedTeardownState: undefined,
        currentOp: undefined,
        failure: undefined,
        steps: e.steps.map((s) => (s.state === 'ambiguous' ? { ...s, state: 'done' as const } : s)),
        statusChangedAt: now,
        updatedAt: now,
      });
      if (origin) await dropEdgeFromPool(ctx, origin, e, { reason: 'operator_destroy' });
    } else if (action === 'forget') {
      await ctx.db.patch(edgeId, {
        ...destroyedPatch(now),
        resources: e.resources.map((r) => ({ ...r, deleteState: 'confirmed_gone' as const })),
      });
      if (origin) await dropEdgeFromPool(ctx, origin, e, { reason: 'operator_forget' });
    } else {
      // A contained address that drains stays gone: kept as a spare, a build
      // that knows no audience could hand it to everyone (docs/edges.md
      // "Addresses only for some countries", rollback).
      if (e.audience?.length)
        throw new ConvexError({
          code: 'edge.audience_drain_final',
          message:
            'An address only for some countries is not kept as a spare once it drains: make a new one',
        });
      // Back to an unpublished, selectable standby: a row that came off the
      // drain path still carries `draining` + an expired drainUntil, which
      // would leave it active yet invisible to the standby picker.
      await ctx.db.patch(edgeId, {
        status: 'active',
        publication: 'unpublished',
        poolIndex: undefined,
        drainUntil: undefined,
        currentOp: undefined,
        failure: undefined,
        steps: e.steps.map((s) =>
          s.state === 'ambiguous' || s.state === 'needs_operator'
            ? { ...s, state: 'done' as const }
            : s,
        ),
        statusChangedAt: now,
        updatedAt: now,
      });
      if (origin && !origin.standbyEdgeIds.includes(edgeId)) {
        await ctx.db.patch(origin._id, {
          standbyEdgeIds: [...origin.standbyEdgeIds, edgeId],
          updatedAt: now,
        });
      }
    }
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action:
        action === 'destroy'
          ? 'edge.destroy'
          : action === 'forget'
            ? 'edge.forget'
            : 'edge.reactivate',
      targetType: 'edge',
      targetId: edgeId,
      payload: { relaySlug: origin?.slug ?? '', edgeId, provider: e.provider ?? null },
    });
    return { ok: true as const };
  },
});

/**
 * DELETE an edge: refuses while published, quarantined or rotating; unmanaged
 * rows are forgotten, managed ones destroyed. Heals the pool lists on the way out.
 * On a DRAINING edge this is "Delete now" (the node page): the drain ends early,
 * members who have not refreshed since lose the address, and the audit says so
 * (`drainEndedEarly`).
 */
export const deleteEdge = internalMutation({
  args: { edgeId: v.id('edges'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { edgeId, actorAdminId }) => {
    const e = await ctx.db.get(edgeId);
    if (!e) return { ok: true as const };
    if (e.publication === 'published') {
      throw new ConvexError({ code: 'conflict', message: 'Unpublish the edge first' });
    }
    const now = Date.now();
    const origin = await ctx.db.get(e.relayId);
    if (origin) await assertNoRotationOrQuarantine(ctx.db, origin);
    const drainEndedEarly =
      e.publication === 'draining' && e.drainUntil !== undefined && e.drainUntil > now;
    if (!e.managed || e.status === 'destroyed') {
      await ctx.db.patch(edgeId, {
        ...destroyedPatch(now),
        destroyedAt: e.destroyedAt ?? now,
      });
    } else {
      await ctx.db.patch(edgeId, {
        status: 'destroying',
        publication: 'unpublished',
        poolIndex: undefined,
        destroyAttempts: 0,
        destroyConfirm: undefined,
        statusChangedAt: now,
        updatedAt: now,
      });
    }
    if (origin) await dropEdgeFromPool(ctx, origin, e, { reason: 'operator_delete' });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'edge.delete',
      targetType: 'edge',
      targetId: edgeId,
      payload: { relaySlug: origin?.slug ?? '', edgeId, force: false, drainEndedEarly },
    });
    return { ok: true as const };
  },
});

/** Every published edge of an origin gets a probe round (admin "Probe now"). */
export const publishedEdgeIdsOf = internalQuery({
  args: { relayId: v.id('relays') },
  handler: async (ctx, { relayId }): Promise<Id<'edges'>[]> => {
    const o = await ctx.db.get(relayId);
    return (o?.publishedEdgeIds ?? []).filter((x): x is Id<'edges'> => x !== null);
  },
});

/**
 * Nodes the backend currently lists (the healthcheck cron's inventory cache, or a
 * fresh pull via backendNodes.refreshNodeInventory), with whether an origin is
 * already registered for each: the "New origin" picker pre-fills from these.
 * `leftover`: that origin is one an earlier guided setup left half set up (it
 * still owns it, no run is working on it): a new protect picks it up.
 */
export const nodeCandidates = internalQuery({
  args: { backendServerId: v.id('backendServers') },
  handler: async (ctx, { backendServerId }) => {
    const rows = await ctx.db
      .query('backendNodeInventory')
      .withIndex('by_server', (q) => q.eq('backendServerId', backendServerId))
      .collect();
    const relays = await ctx.db
      .query('relays')
      .withIndex('by_backend_server', (q) => q.eq('backendServerId', backendServerId))
      .collect();
    const bound = new Map(relays.filter((r) => r.nodeName).map((r) => [r.nodeName!, r.slug]));
    const runs = await ctx.db
      .query('edgeSetupRuns')
      .withIndex('by_origin', (q) => q.eq('backendServerId', backendServerId))
      .collect();
    const working = new Set(
      runs.filter((r) => !isTerminalRunState(r.state)).map((r) => r.nodeName),
    );
    const leftovers = new Set(
      relays
        .filter(
          (r) =>
            r.nodeName && r.setupOwned && !r.deleting && !r.restore && !working.has(r.nodeName),
        )
        .map((r) => r.nodeName!),
    );
    return {
      fetchedAt: rows.length
        ? new Date(Math.max(...rows.map((r) => r.lastStatsAt))).toISOString()
        : null,
      nodes: rows
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((r) => ({
          nodeUuid: r.nodeUuid,
          name: r.name,
          address: r.address ?? null,
          port: r.port ?? null,
          countryCode: r.countryCode ?? null,
          online: r.online,
          usersOnline: r.usersOnline,
          relaySlug: bound.get(r.name) ?? null,
          leftover: leftovers.has(r.name),
        })),
    };
  },
});

export const credentialFields = internalQuery({
  args: {},
  handler: async () => EDGE_CREDENTIAL_FIELDS,
});

/**
 * Every provider's options as the forms render them: the tuning ones a
 * template holds and the certificate ones an account defaults, with the value
 * each takes when nothing sets one (lib/edges/providers/templates.ts).
 */
export const optionSchemas = internalQuery({
  args: {},
  handler: async () =>
    Object.fromEntries(
      EDGE_PROVIDER_IDS.map((p) => {
        const fields = optionFieldsOf(p).filter((f) => !f.hidden);
        return [
          p,
          {
            fields,
            defaults: defaultsOf(fields),
            newAccountDefaults: EDGE_NEW_ACCOUNT_OPTION_DEFAULTS[p] ?? {},
          },
        ];
      }),
    ),
});
