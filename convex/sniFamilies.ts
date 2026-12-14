/**
 * Server-name families (REALITY): the only writer of `sniFamilies`,
 * `sniNames`, `sniInboundBindings` and `sniInboundNameHistory`.
 *
 * A family is a TARGET plus the names that target genuinely serves. A name may
 * be used only once it qualifies against the target (sniQualifyOps.ts). Binding
 * a family to a backend transport makes it the one authoritative allowlist for that
 * transport; what reaches members is decided later, per node, by proof.
 *
 * Audit payloads carry slugs and COUNTS only, never a hostname.
 */
import { dayOf, suspectNames, type NameCount } from './lib/edges/sni/health';
import { ConvexError, v } from 'convex/values';
import {
  internalMutation,
  internalQuery,
  type MutationCtx,
  type QueryCtx,
} from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { internal } from './_generated/api';
import { upsertSettingRow } from './appSettings';
import { writeAuditLog } from './lib/audit';
import { isPublicIpLiteral } from './lib/edges/ip';
import { bumpEpochAndRefresh } from './lib/edges/relayGuards';
import { normalizeName } from './lib/edges/registration';
import { hostSniOf, retireFamilyNames } from './relayListeners';
import { dropPreferencesOf } from './sniPreferences';
import { frontNetworksOf, syncOffNetwork, syncSiteNetworks } from './sniRouter';
import {
  MAX_NAMES_PER_FAMILY,
  judgeImport,
  sameTarget,
  type Qualification,
} from './lib/edges/sni/family';
import { parseRealityTarget } from './lib/edges/inboundMapping';
import { SNI_LIST_SLUG, isReservedSniListSlug } from '../src/shared/contracts/sniRules';
import { renamedSlug, sniFamilyBySlug, withFormerSlug } from './lib/edges/sni/slug';
import { frontsOffNetwork } from './lib/edges/sni/router';
import {
  resolveSniConfig,
  resolveSniHuntConfig,
  resolveSniVantageConfig,
  sniConfigWrites,
  sniHuntConfigWrites,
  sniVantageConfigWrites,
  usableSources,
  vantageCountries,
} from './lib/sniConfig';
import { resolveEdgeSecrets } from './lib/edgeConfig';
import { clientCheckReadiness } from './edgeClientCheck';
import { decide, listBlocks, resolveSuggestion, suggest, type Mark } from './lib/edges/sni/vantage';
import { listLabels, onListsView } from './lib/edges/lists/facts';
import {
  auditPickForMarks,
  marksOfName,
  pickForJudgedNames,
  preferContext,
  withoutMarks,
} from './lib/edges/sni/marks';
import { edgeNetworkVerdict, type NetworkPrefixes } from './lib/edges/networks';
import { listenersOfTransport, syncTransportNetwork } from './lib/edges/networkScope';
import { networkIdOfSlug, networkPrefixes } from './edgeNetworks';
import { familyUsable, markCandidatesAdded } from './lib/edges/sni/hunt/store';
import {
  combineDeliveries,
  countDeliveries,
  nameDelivery,
  type DeliveryFacts,
} from './lib/edges/sni/delivery';

const refuse = (code: string, message: string): never => {
  throw new ConvexError({ code, message });
};
const actor = { actorAdminId: v.optional(v.id('adminUsers')) };

async function audit(
  ctx: MutationCtx,
  action: string,
  actorAdminId: Id<'adminUsers'> | undefined,
  payload: Record<string, unknown>,
) {
  await writeAuditLog(ctx, {
    actorType: 'admin',
    actorId: actorAdminId ?? undefined,
    action,
    targetType: 'sni_family',
    payload,
  });
}

/** The family at a slug: its slug now, or one it held before a rename. */
async function familyBySlug(ctx: { db: QueryCtx['db'] }, slug: string) {
  return (await sniFamilyBySlug(ctx.db, slug)) ?? refuse('not_found', 'No such family');
}

const namesOf = (ctx: { db: QueryCtx['db'] }, familyId: Id<'sniFamilies'>) =>
  ctx.db
    .query('sniNames')
    .withIndex('by_family_seq', (q) => q.eq('familyId', familyId))
    .collect();

/** A target is a PUBLIC place: a literal must be public, a name is resolved and checked at dial time. */
function checkTarget(address: string, port: number) {
  const a = address.trim().toLowerCase();
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    refuse('validation', 'A port is 1 to 65535');
  const literal = /^[0-9.]+$/.test(a) || a.includes(':');
  if (literal ? !isPublicIpLiteral(a) : !normalizeName(a))
    refuse('edge.sni.bad_target', 'The target must be a public address or hostname');
  return { kind: 'static' as const, address: a, port };
}

// --- config ---------------------------------------------------------------------------------------

export const configView = internalQuery({
  args: {},
  handler: async (ctx) => {
    const vantage = await resolveSniVantageConfig(ctx.db);
    const usable = usableSources(vantage, await resolveEdgeSecrets(ctx.db));
    return {
      config: await resolveSniConfig(ctx.db),
      vantage,
      hunt: await resolveSniHuntConfig(ctx.db),
      // Whether FCP's client check could run a test of a send now (the switch aside).
      clientCheck: await clientCheckReadiness(ctx.db, { clientCheck: { enabled: true } }),
      // Which sources can run now (RIPE Atlas needs its key, set under Edges, Settings).
      vantageSources: {
        globalping: usable.includes('globalping'),
        ripeatlas: usable.includes('ripeatlas'),
      },
    };
  },
});

export const patchConfig = internalMutation({
  args: { patch: v.any(), ...actor },
  handler: async (ctx, { patch, actorAdminId }) => {
    const body = (patch && typeof patch === 'object' ? patch : {}) as Record<string, unknown>;
    const base = sniConfigWrites(body);
    const vantage = sniVantageConfigWrites(
      body.vantage && typeof body.vantage === 'object'
        ? (body.vantage as Record<string, unknown>)
        : {},
    );
    const hunt = sniHuntConfigWrites(
      body.hunt && typeof body.hunt === 'object' ? (body.hunt as Record<string, unknown>) : {},
    );
    const writes = [...base.writes, ...vantage.writes, ...hunt.writes];
    const changedKeys: string[] = [
      ...base.changedKeys,
      ...vantage.changedKeys,
      ...hunt.changedKeys,
    ];
    for (const w of writes) await upsertSettingRow(ctx, w.key, w.value, actorAdminId);
    // A new spread moves the bands copied onto listener names (sniPreferences.ts).
    if (base.changedKeys.includes('preferSpread'))
      await ctx.scheduler.runAfter(0, internal.countryListFacts.applyPreference, {});
    if (changedKeys.length > 0)
      await audit(ctx, 'edge.sni.config.update', actorAdminId, { changedKeys });
    return { changedKeys };
  },
});

// --- families ----------------------------------------------------------------------------------------

/** A family's network as the pages show it (null: anywhere). */
async function networkView(ctx: { db: QueryCtx['db'] }, f: Doc<'sniFamilies'>) {
  const n = f.networkId ? await ctx.db.get(f.networkId) : null;
  return n
    ? {
        slug: n.slug,
        label: n.label,
        ranges: n.prefixes.v4.length + n.prefixes.v6.length,
      }
    : null;
}

function summarize(
  f: Doc<'sniFamilies'>,
  names: Doc<'sniNames'>[],
  bindings: number,
  network: Awaited<ReturnType<typeof networkView>>,
) {
  const count = (p: (n: Doc<'sniNames'>) => boolean) => names.filter(p).length;
  return {
    id: f._id as string,
    slug: f.slug,
    // Slugs it held before a rename: each still opens it (lib/edges/sni/slug.ts).
    formerSlugs: f.formerSlugs ?? [],
    label: f.label,
    target: f.target,
    enabled: f.enabled,
    requireH2: f.requireH2,
    network,
    bindings,
    counts: {
      total: names.length,
      ready: count((n) => n.status === 'active' && n.qualification.state === 'ok'),
      waiting: count((n) => n.status === 'active' && n.qualification.state === 'pending'),
      failing: count((n) => n.status === 'active' && n.qualification.state === 'failed'),
      suspended: count((n) => n.status === 'suspended'),
      retired: count((n) => n.status === 'retired'),
      burned: count((n) => n.status === 'burned'),
    },
  };
}

/**
 * Where a family's names stand on their way to members, across its transports
 * (lib/edges/sni/delivery.ts): each transport answers for itself (its own
 * backend list, newest confirmed rollout and nodes), then the answers combine.
 * Also the newest rollout of each binding, which the family page follows.
 */
async function deliveryFactsOf(
  ctx: { db: QueryCtx['db'] },
  bindings: Doc<'sniInboundBindings'>[],
  /** The family sends each name to its own site: a transport needs its router first. */
  routerList = false,
) {
  const latest = new Map<string, string>();
  const perBinding: DeliveryFacts[] = [];
  for (const b of bindings) {
    const onBackend = new Set<string>();
    const provable = new Set<string>();
    const handedOut: Set<string>[] = [];
    // The newest is the last made (one row read, never the whole history).
    const newest = await ctx.db
      .query('sniRollouts')
      .withIndex('by_binding', (q) => q.eq('bindingId', b._id))
      .order('desc')
      .first();
    if (newest) latest.set(b._id as string, newest._id as string);
    if (newest?.phase === 'panel_confirmed') for (const n of newest.names) provable.add(n);
    const profile = await ctx.db
      .query('panelProfiles')
      .withIndex('by_server_uuid', (q) =>
        q.eq('backendServerId', b.backendServerId).eq('profileUuid', b.profileUuid),
      )
      .unique();
    for (const n of profile?.inbounds.find((i) => i.inboundUuid === b.inboundUuid)?.reality
      ?.serverNames ?? [])
      onBackend.add(n);
    for (const l of await listenersOfTransport(ctx.db, b.backendServerId, b.inboundUuid))
      handedOut.push(
        new Set((l.tlsNames ?? []).filter((n) => n.status === 'active').map((n) => n.name)),
      );
    perBinding.push({ bound: true, onBackend, provable, nodes: handedOut });
  }
  const unbound: DeliveryFacts = {
    bound: false,
    onBackend: new Set(),
    provable: new Set(),
    nodes: [],
  };
  const deliveryOf = (n: Doc<'sniNames'>) => {
    const dn = { name: n.name, status: n.status, qualification: n.qualification.state };
    const views = perBinding.map((facts) => nameDelivery(dn, facts));
    return {
      ...combineDeliveries(views, nameDelivery(dn, unbound)),
      // Each transport's own answer (the combined one names only the step still missing somewhere).
      ports: views.map((view, k) => ({
        bindingId: bindings[k]!._id as string,
        tag: bindings[k]!.inboundTag,
        state: view.state,
        inUseOn: view.inUseOn,
        nodes: view.nodes,
        // A send here is refused until the transport's router is on (sniRollouts.plan).
        needsRouter: routerList && !bindings[k]!.router?.written,
      })),
    };
  };
  return { latest, deliveryOf };
}

export const list = internalQuery({
  args: {},
  handler: async (ctx) => {
    const families = await ctx.db.query('sniFamilies').collect();
    const out = [];
    for (const f of families.sort((a, b) => a.slug.localeCompare(b.slug))) {
      const bindings = await ctx.db
        .query('sniInboundBindings')
        .withIndex('by_family', (q) => q.eq('familyId', f._id))
        .collect();
      const names = await namesOf(ctx, f._id);
      // The same counts as the family page and the node page (one answer per name).
      const { deliveryOf } = await deliveryFactsOf(ctx, bindings);
      out.push({
        ...summarize(f, names, bindings.length, await networkView(ctx, f)),
        delivery: countDeliveries(names.map((n) => deliveryOf(n).state)),
        suggestions: await familyUsable(ctx.db, f._id),
      });
    }
    return { families: out };
  },
});

/**
 * One (name, country) row as the family page shows it: what the checks from
 * inside the country say, or only what a block list says (no evidence row),
 * judged by the one suggestion rule (`resolveSuggestion`).
 */
function vantageView(
  country: string,
  ev: Doc<'sniVantageEvidence'> | null,
  o: {
    reportSuspect: boolean;
    mark: Mark | null;
    minVantages: number;
    minNetworks: number;
    listBlocks: boolean;
  },
) {
  const probe = ev
    ? suggest(
        {
          measurements: ev.measurements,
          okVantages: ev.okVantages,
          okNetworks: ev.okNetworks,
          lastOkAt: ev.lastOkAt ?? null,
          lastFailAt: ev.lastFailAt ?? null,
          lastAt: ev.lastAt ?? null,
          latest: ev.latest,
          streak: ev.streak ?? null,
        },
        o,
      )
    : null;
  const s = resolveSuggestion(probe, { blocks: o.listBlocks });
  const iso = (t: number | undefined) => (t ? new Date(t).toISOString() : null);
  return {
    country,
    latest: ev?.latest ?? ('none' as const),
    suggestion: s.suggestion,
    reason: s.reason,
    provenance: s.provenance,
    decision: decide(s.suggestion, o.mark),
    okVantages: ev?.okVantages ?? 0,
    okNetworks: ev?.okNetworks ?? 0,
    failVantages: ev?.streak?.nameFailures ?? 0,
    failNetworks: ev?.streak?.networks ?? 0,
    pathFailures: ev?.streak?.pathFailures ?? 0,
    reportsAgree: o.reportSuspect,
    lastAt: iso(ev?.lastAt),
    lastOkAt: iso(ev?.lastOkAt),
    lastRequestedAt: iso(ev?.lastRequestedAt),
  };
}

export const detail = internalQuery({
  args: { slug: v.string() },
  handler: async (ctx, { slug }) => {
    const f = await familyBySlug(ctx, slug);
    const names = await namesOf(ctx, f._id);
    const bindings = await ctx.db
      .query('sniInboundBindings')
      .withIndex('by_family', (q) => q.eq('familyId', f._id))
      .collect();
    const servers = new Map<string, string>();
    for (const b of bindings) {
      const s = await ctx.db.get(b.backendServerId);
      servers.set(b.backendServerId as string, s?.slug ?? '');
    }
    // One read for the whole judgement table (small: names x curated countries).
    const judged = new Map<
      string,
      { blockedIn: string[]; provenIn: string[]; byProbe: string[]; marks: Map<string, Mark> }
    >();
    const mine = new Set(names.map((n) => n.name));
    for (const row of await ctx.db.query('sniNameCountry').collect()) {
      if (!mine.has(row.name)) continue;
      const at = judged.get(row.name) ?? {
        blockedIn: [],
        provenIn: [],
        byProbe: [],
        marks: new Map<string, Mark>(),
      };
      (row.state === 'blocked' ? at.blockedIn : at.provenIn).push(row.country);
      if (row.source === 'probe') at.byProbe.push(row.country);
      at.marks.set(row.country, { state: row.state, source: row.source });
      judged.set(row.name, at);
    }
    // The newest rollout of each binding: what the page follows. And where each
    // name stands on its way to members (lib/edges/sni/delivery.ts).
    const { latest, deliveryOf } = await deliveryFactsOf(
      ctx,
      bindings,
      f.target.kind === 'sni-router',
    );
    // Where member reports single a name out (a hint; lib/edges/sni/health.ts).
    const sniCfg = await resolveSniConfig(ctx.db);
    const since = dayOf(Date.now() - sniCfg.reportWindowDays * 86_400_000);
    const counts: NameCount[] = [];
    // Rows exist only for names that were reported, so this is bounded by report
    // volume (rate-limited and deduplicated per member), not by the family's
    // size. Still capped, newest days first: a read limit is a 500 (docs). The
    // cap is per curated country, so a busy country cannot crowd out another
    // (the checks from inside a country read the same rows the same way).
    const perCountry = Math.floor(8000 / Math.max(1, sniCfg.curatedCountries.length));
    for (const country of sniCfg.curatedCountries)
      for (const row of await ctx.db
        .query('sniReportCounts')
        .withIndex('by_country_day', (q) => q.eq('country', country).gte('day', since))
        .order('desc')
        .take(perCountry))
        if (mine.has(row.name))
          counts.push({ name: row.name, country: row.country, weight: row.weight });
    const suspects = suspectNames(counts);
    // What the checks from inside a country say (docs/edges.md "Checks from
    // inside a country"): the stored aggregates, judged NOW, because member
    // reports and the thresholds move independently of the measurements.
    const vCfg = await resolveSniVantageConfig(ctx.db);
    const vantage = new Map<string, ReturnType<typeof vantageView>[]>();
    const onLists = new Map(names.map((n) => [n.name, n.onLists]));
    const opts = (name: string, country: string) => ({
      reportSuspect: (suspects.get(name) ?? []).includes(country),
      mark: judged.get(name)?.marks.get(country) ?? null,
      minVantages: vCfg.minVantages,
      minNetworks: vCfg.minNetworks,
      listBlocks: listBlocks(onLists.get(name), country),
    });
    for (const ev of await ctx.db
      .query('sniVantageEvidence')
      .withIndex('by_family', (q) => q.eq('familyId', f._id))
      .take(8000)) {
      if (!mine.has(ev.name) || !sniCfg.curatedCountries.includes(ev.country)) continue;
      const view = vantageView(ev.country, ev, opts(ev.name, ev.country));
      vantage.set(ev.name, [...(vantage.get(ev.name) ?? []), view]);
    }
    // A block list may suggest what no check has looked at yet.
    for (const n of names)
      for (const country of sniCfg.curatedCountries) {
        if (!listBlocks(n.onLists, country)) continue;
        if ((vantage.get(n.name) ?? []).some((r) => r.country === country)) continue;
        vantage.set(n.name, [
          ...(vantage.get(n.name) ?? []),
          vantageView(country, null, opts(n.name, country)),
        ]);
      }
    const labels = await listLabels(ctx.db);
    // Where an allowlist puts each name first now (docs/edges.md "Names on a country's allowlist").
    // From the copies on the listeners in service: what selection reads now, so
    // the page never runs ahead of (or behind) the pass that writes them.
    const preferredIn = new Map<string, Set<string>>();
    const originOn = new Map<string, boolean>();
    for (const l of await ctx.db.query('relayListeners').collect()) {
      if (l.retired || !l.enabled || !l.deployed || l.sniPick !== 'hrw1') continue;
      if (!originOn.has(l.relayId))
        originOn.set(l.relayId, (await ctx.db.get(l.relayId))?.enabled === true);
      if (!originOn.get(l.relayId)) continue;
      for (const n of l.tlsNames ?? []) {
        if (n.status !== 'active' || !n.listedIn?.length) continue;
        const at = preferredIn.get(n.name) ?? new Set<string>();
        for (const c of n.listedIn) at.add(c);
        preferredIn.set(n.name, at);
      }
    }
    // A cover-site router list: the network of every front its ports are
    // published through (front coherence, lib/edges/sni/router.ts), so each
    // name's sheet says where its own site lives and which fronts it misses.
    const router = f.target.kind === 'sni-router';
    const frontNetworks: (string | undefined)[] = [];
    const networkLabels = new Map<string, string>();
    if (router) {
      for (const b of bindings)
        frontNetworks.push(...(await frontNetworksOf(ctx.db, b.backendServerId, b.inboundUuid)));
      for (const n of await ctx.db.query('edgeNetworks').collect())
        networkLabels.set(n._id as string, n.label);
    }
    const siteOf = (n: Doc<'sniNames'>) => {
      if (!router) return null;
      const nets = n.qualification.networks?.map((x) => x as string);
      return {
        networks: nets ? nets.map((x) => networkLabels.get(x) ?? x).sort() : null,
        ...frontsOffNetwork(nets, frontNetworks),
      };
    };
    // Who said "use anyway" (an admin's display name, for the page).
    const admins = new Map<Id<'adminUsers'>, string>();
    for (const n of names) {
      const by = n.networkOverride?.by;
      if (!by || admins.has(by)) continue;
      const u = await ctx.db.get(by);
      if (u) admins.set(by, u.displayName || u.username);
    }
    return {
      family: {
        ...summarize(f, names, bindings.length, await networkView(ctx, f)),
        delivery: countDeliveries(names.map((n) => deliveryOf(n).state)),
        suggestions: await familyUsable(ctx.db, f._id),
      },
      curatedCountries: sniCfg.curatedCountries,
      vantage: {
        enabled: sniCfg.enabled && vCfg.enabled,
        countries: vantageCountries(vCfg, sniCfg.curatedCountries),
        autoApply: vCfg.autoApply,
        sources: usableSources(vCfg, await resolveEdgeSecrets(ctx.db)),
      },
      names: names.map((n) => ({
        probeMarkedIn: (judged.get(n.name)?.byProbe ?? []).sort(),
        vantage: (vantage.get(n.name) ?? []).sort((a, b) => a.country.localeCompare(b.country)),
        blockedIn: (judged.get(n.name)?.blockedIn ?? []).sort(),
        provenIn: (judged.get(n.name)?.provenIn ?? []).sort(),
        // An operator's own "Works in XX" (not the checks'): a name marked so
        // that no port can hand out is worth an alert (docs/edges.md "What a
        // member gets").
        operatorProvenIn: [...(judged.get(n.name)?.marks ?? new Map<string, Mark>())]
          .filter(([, m]) => m.state === 'proven' && m.source === 'operator')
          .map(([c]) => c)
          .sort(),
        // Not where it is already judged blocked: that hint has been acted on.
        suspectIn: (suspects.get(n.name) ?? []).filter(
          (c) => !(judged.get(n.name)?.blockedIn ?? []).includes(c),
        ),
        name: n.name,
        onLists: onListsView(n.onLists, labels),
        preferredIn: [...(preferredIn.get(n.name) ?? [])].sort(),
        seq: n.seq,
        status: n.status,
        qualification: n.qualification.state,
        code: n.qualification.code ?? null,
        tlsVersion: n.qualification.tlsVersion ?? null,
        alpn: n.qualification.alpn ?? null,
        checkedAt: n.checkedAt ? new Date(n.checkedAt).toISOString() : null,
        offNetwork: n.qualification.offNetwork === true,
        useAnyway: n.networkOverride
          ? {
              at: new Date(n.networkOverride.at).toISOString(),
              by: n.networkOverride.by ? (admins.get(n.networkOverride.by) ?? null) : null,
              reason: n.networkOverride.reason ?? null,
            }
          : null,
        delivery: ((d) => ({
          ...d,
          ports: d.ports.map((port, k) => ({
            ...port,
            backendSlug: servers.get(bindings[k]!.backendServerId as string) ?? '',
          })),
        }))(deliveryOf(n)),
        site: siteOf(n),
      })),
      suggestions: await familyUsable(ctx.db, f._id),
      bindings: bindings.map((b) => ({
        id: b._id as string,
        backendSlug: servers.get(b.backendServerId as string) ?? '',
        profileUuid: b.profileUuid,
        inboundTag: b.inboundTag,
        generation: b.generation,
        panelConfirmedGeneration: b.panelConfirmedGeneration,
        rolloutId: latest.get(b._id as string) ?? null,
      })),
    };
  },
});

export const create = internalMutation({
  args: {
    slug: v.string(),
    label: v.string(),
    targetAddress: v.string(),
    targetPort: v.number(),
    requireH2: v.optional(v.boolean()),
    // The network's slug (docs/edges.md "Networks"): the target and every name
    // must resolve inside it.
    network: v.optional(v.string()),
    /**
     * `sni-router`: each name is served by its OWN site through a router on
     * the node (convex/sniRouter.ts); the target is the default cover site
     * for names off the list. Only while `edge.sni.router.enabled` is on.
     */
    targetKind: v.optional(v.union(v.literal('static'), v.literal('sni-router'))),
    ...actor,
  },
  handler: async (ctx, a) => {
    const f = await insertFamily(ctx, a);
    return { id: f._id as string, slug: f.slug };
  },
});

/** A new family (the create route, and managing a transport's names in one call). */
export async function insertFamily(
  ctx: MutationCtx,
  a: {
    slug: string;
    label: string;
    targetAddress: string;
    targetPort: number;
    requireH2?: boolean;
    network?: string;
    targetKind?: 'static' | 'sni-router';
    actorAdminId?: Id<'adminUsers'>;
  },
): Promise<Doc<'sniFamilies'>> {
  if (a.targetKind === 'sni-router' && !(await resolveSniConfig(ctx.db)).routerEnabled)
    refuse('edge.sni.router_disabled', 'Cover-site routers are switched off');
  // Each SNI of a router list is checked against its own site, and per front
  // (front coherence): a list network would judge every SNI by one network.
  if (a.targetKind === 'sni-router' && a.network)
    refuse(
      'edge.sni.router_no_network',
      'A list with a site per SNI is checked per front. It takes no network',
    );
  if (!SNI_LIST_SLUG.test(a.slug))
    refuse('validation', 'A slug is lowercase letters, digits and dashes');
  // The SNIs tab's own views sit beside the lists at /admin/servers/snis/<slug>.
  if (isReservedSniListSlug(a.slug))
    refuse('validation', 'That slug is the address of an SNIs page. Pick another');
  // Taken by a list now, or held by one that was renamed (its old address still opens it).
  if (await sniFamilyBySlug(ctx.db, a.slug)) refuse('conflict', 'A family with that slug exists');
  const target = {
    ...checkTarget(a.targetAddress, a.targetPort),
    kind: a.targetKind ?? ('static' as const),
  };
  const networkId = a.network ? await networkIdOfSlug(ctx.db, a.network) : null;
  const id = await ctx.db.insert('sniFamilies', {
    slug: a.slug,
    label: a.label.trim().slice(0, 80) || a.slug,
    target,
    enabled: true,
    requireH2: a.requireH2 ?? false,
    ...(networkId ? { networkId } : {}),
    nextSeq: 1,
    updatedAt: Date.now(),
  });
  await audit(ctx, 'edge.sni.family.create', a.actorAdminId, {
    slug: a.slug,
    targetKind: target.kind,
    ...(a.network ? { network: a.network } : {}),
  });
  return (await ctx.db.get(id))!;
}

/**
 * A new list with its SNIs, checked now (Set up FCP, docs/servers.md "Set up
 * FCP"): the create route and the names route in one write, so a refused SNI
 * never leaves an empty list behind, then the SNI check starts at once
 * (`cronGates.sniQualifyNow`) instead of at the next tick. The check only runs
 * while `edge.sni.enabled` is on: the flow turns it on first (sni/config).
 * Refused when no SNI could be added.
 */
export const startList = internalMutation({
  args: {
    slug: v.string(),
    label: v.string(),
    targetAddress: v.string(),
    targetPort: v.number(),
    names: v.array(v.string()),
    ...actor,
  },
  handler: async (ctx, a) => {
    const f = await insertFamily(ctx, a);
    const { added, lines } = await addFamilyNames(ctx, f, a.names);
    if (added === 0)
      refuse('edge.sni.no_names', 'None of these SNIs could be added: check each line');
    await audit(ctx, 'edge.sni.names.import', a.actorAdminId, {
      slug: f.slug,
      added,
      rejected: lines.length - added,
    });
    await ctx.scheduler.runAfter(0, internal.cronGates.sniQualifyNow, {});
    return { slug: f.slug, added, lines };
  },
});

/**
 * Label, the enabled switch, the HTTP/2 requirement and the network. A new
 * label moves the SLUG with it (lib/edges/sni/slug.ts): the slug is the list
 * page's address, derived from the name by the rule the create dialog uses and
 * checked like a new list's; a slug another list holds is refused, never
 * suffixed. The slug it leaves stays on the row and keeps resolving. Answers
 * the slug after the change. The
 * TARGET is immutable: every name was qualified against it, and a transport's
 * allowlist is only safe for the target it was built for. A different target
 * is a new family. The network changes only while no transport is bound (a
 * bound transport's edges were chosen for the network it had), and every name
 * is checked again.
 */
export const update = internalMutation({
  args: {
    slug: v.string(),
    label: v.optional(v.string()),
    enabled: v.optional(v.boolean()),
    requireH2: v.optional(v.boolean()),
    network: v.optional(v.union(v.string(), v.null())),
    ...actor,
  },
  handler: async (ctx, a) => {
    const f = await familyBySlug(ctx, a.slug);
    const patch: Partial<Doc<'sniFamilies'>> = { updatedAt: Date.now() };
    // What actually moved, for the audit row (the field names, never the label:
    // it can name the cover site).
    const changed: string[] = [];
    let slug = f.slug;
    if (a.label !== undefined) {
      patch.label = a.label.trim().slice(0, 80) || f.slug;
      if (patch.label !== f.label) {
        changed.push('label');
        const next = renamedSlug(patch.label);
        if (!next.ok) return refuse(next.code, next.message);
        if (next.slug !== f.slug) {
          // Another list has it, or held it before its own rename.
          const holder = await sniFamilyBySlug(ctx.db, next.slug);
          if (holder && holder._id !== f._id)
            refuse(
              'edge.sni.slug_taken',
              'Another list has, or had, the address this name gives. Pick another name',
            );
          slug = next.slug;
          patch.slug = slug;
          patch.formerSlugs = withFormerSlug(f, slug);
          changed.push('slug');
        }
      }
    }
    if (a.enabled !== undefined) {
      patch.enabled = a.enabled;
      if (a.enabled !== f.enabled) changed.push('enabled');
    }
    let recheck = false;
    let networkMoved = false;
    if (a.requireH2 !== undefined && a.requireH2 !== f.requireH2) {
      patch.requireH2 = a.requireH2;
      recheck = true;
      changed.push('requireH2');
    }
    if (a.network && f.target.kind === 'sni-router')
      refuse(
        'edge.sni.router_no_network',
        'A list with a site per SNI is checked per front. It takes no network',
      );
    if (a.network !== undefined) {
      const networkId = await networkIdOfSlug(ctx.db, a.network);
      if ((networkId ?? undefined) !== f.networkId) {
        const bound = await ctx.db
          .query('sniInboundBindings')
          .withIndex('by_family', (q) => q.eq('familyId', f._id))
          .first();
        if (bound)
          refuse(
            'edge.sni.network_bound',
            'A transport is bound to this family. Unbind it before changing its network',
          );
        patch.networkId = networkId ?? undefined;
        recheck = true;
        networkMoved = true;
        changed.push('network');
      }
    }
    // An operator's "use anyway" was about the old network: it goes with it,
    // and so does the mark it left.
    if (networkMoved)
      for (const n of await namesOf(ctx, f._id))
        if (n.networkOverride || n.qualification.offNetwork) {
          const { offNetwork: _off, ...qualification } = n.qualification;
          await ctx.db.patch(n._id, { networkOverride: undefined, qualification });
        }
    // The bar moved: every name is judged again. A new network is a new claim
    // about every name (where it lives), so none counts as qualified until it
    // was checked against it: a rebind must not hand out names judged under
    // the old one.
    if (recheck)
      for (const n of await namesOf(ctx, f._id))
        if (n.status === 'active' || n.status === 'suspended')
          await ctx.db.patch(n._id, {
            checkedAt: 0,
            ...(networkMoved
              ? {
                  qualification: {
                    state: 'pending' as const,
                    consecutiveFails: n.qualification.consecutiveFails,
                  },
                }
              : {}),
            updatedAt: Date.now(),
          });
    // What was found for it on the old network was checked against that
    // network: it goes (docs/edges.md "Finding names").
    if (networkMoved)
      await ctx.scheduler.runAfter(0, internal.sniHunt.dropFamilyScope, {
        familyId: f._id,
        ...(f.networkId ? { networkId: f.networkId } : {}),
      });
    // Switched back on: names the qualification walked past meanwhile are due.
    if (a.enabled === true && !f.enabled && !recheck)
      await ctx.scheduler.runAfter(0, internal.edgeNetworks.requeueFamilyNames, {
        familyId: f._id,
      });
    await ctx.db.patch(f._id, patch);
    await audit(ctx, 'edge.sni.family.update', a.actorAdminId, {
      slug,
      ...(slug !== f.slug ? { formerSlug: f.slug } : {}),
      ...(a.network !== undefined ? { network: a.network ?? 'none' } : {}),
      changed,
    });
    return { ok: true as const, slug };
  },
});

export const remove = internalMutation({
  args: { slug: v.string(), ...actor },
  handler: async (ctx, a) => {
    const f = await familyBySlug(ctx, a.slug);
    const bound = await ctx.db
      .query('sniInboundBindings')
      .withIndex('by_family', (q) => q.eq('familyId', f._id))
      .first();
    if (bound)
      refuse('edge.sni.family_in_use', 'A transport still uses this family. Unbind it first');
    const names = await namesOf(ctx, f._id);
    // A burned name stays known (it must never be offered again, by any family).
    for (const n of names) if (n.status !== 'burned') await ctx.db.delete(n._id);
    // What the checks from inside a country said about them goes with them
    // (the measurement rows themselves age out with their window).
    for (const ev of await ctx.db
      .query('sniVantageEvidence')
      .withIndex('by_family', (q) => q.eq('familyId', f._id))
      .collect())
      await ctx.db.delete(ev._id);
    if (names.some((n) => n.status === 'burned'))
      await ctx.db.patch(f._id, { enabled: false, updatedAt: Date.now() });
    else await ctx.db.delete(f._id);
    // Names found for it go with it (docs/edges.md "Finding names").
    await ctx.scheduler.runAfter(0, internal.sniHunt.dropScope, { familyId: f._id });
    // A name left on a listener (unbinding leaves names on origins) lost the
    // stored list facts its allowlist preference was copied from: the copy goes
    // too (docs/edges.md "Names on a country's allowlist").
    if (names.some((n) => n.status !== 'burned' && (n.onLists?.length ?? 0) > 0))
      await ctx.scheduler.runAfter(0, internal.countryListFacts.applyPreference, {});
    await audit(ctx, 'edge.sni.family.delete', a.actorAdminId, {
      slug: f.slug,
      nameCount: names.length,
    });
    return { ok: true as const };
  },
});

// --- names ---------------------------------------------------------------------------------------------

export const importNames = internalMutation({
  args: { slug: v.string(), lines: v.array(v.string()), ...actor },
  handler: async (ctx, a) => {
    const f = await familyBySlug(ctx, a.slug);
    const { added, lines } = await addFamilyNames(ctx, f, a.lines);
    await audit(ctx, 'edge.sni.names.import', a.actorAdminId, {
      slug: f.slug,
      added,
      rejected: lines.length - added,
    });
    return { added, lines };
  },
});

/**
 * Add names to a family, each judged like a pasted line (`judgeImport`):
 * added (active, waiting for its first qualification), or the reason it is
 * not. Refused past the family cap.
 */
async function addFamilyNames(ctx: MutationCtx, f: Doc<'sniFamilies'>, input: readonly string[]) {
  const existing = new Map<string, { familyId: string; status: string }>();
  const wanted = new Set(input.map((l) => normalizeName(l)).filter((n): n is string => !!n));
  for (const name of wanted) {
    const row = await ctx.db
      .query('sniNames')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique();
    if (row) existing.set(name, { familyId: row.familyId as string, status: row.status });
  }
  const verdicts = judgeImport([...input], f._id as string, existing);
  const current = (await namesOf(ctx, f._id)).length;
  let seq = f.nextSeq;
  let added = 0;
  const addedNames: string[] = [];
  for (const l of verdicts) {
    if (l.verdict !== 'added' || !l.name) continue;
    if (current + added >= MAX_NAMES_PER_FAMILY)
      return refuse('edge.sni.cap', `A family holds at most ${MAX_NAMES_PER_FAMILY} names`);
    addedNames.push(l.name);
    await ctx.db.insert('sniNames', {
      familyId: f._id,
      name: l.name,
      seq: seq++,
      status: 'active',
      qualification: { state: 'pending', consecutiveFails: 0 },
      checkedAt: 0,
      updatedAt: Date.now(),
    });
    added++;
  }
  await ctx.db.patch(f._id, { nextSeq: seq, updatedAt: Date.now() });
  // A found name a family now holds is no longer a candidate anywhere,
  // whichever route added it (docs/edges.md "Finding names").
  await markCandidatesAdded(ctx.db, addedNames, Date.now());
  return { added, lines: verdicts };
}

/** retire / reactivate / burn / recheck, by name. A burned name never comes back. */
export const setNames = internalMutation({
  args: {
    slug: v.string(),
    names: v.array(v.string()),
    action: v.union(
      v.literal('retire'),
      v.literal('reactivate'),
      v.literal('burn'),
      v.literal('recheck'),
    ),
    ...actor,
  },
  handler: async (ctx, a) => {
    const f = await familyBySlug(ctx, a.slug);
    const wanted = new Set(a.names.map((n) => normalizeName(n)).filter((n): n is string => !!n));
    let count = 0;
    // The family's names this retire or burn takes out of use for good (one
    // already retired included: its preferences go too).
    const outOfUse: string[] = [];
    for (const n of await namesOf(ctx, f._id)) {
      if (!wanted.has(n.name) || n.status === 'burned') continue;
      const now = Date.now();
      if (a.action === 'burn' || a.action === 'retire') outOfUse.push(n.name);
      if (a.action === 'burn') {
        // Never used again: a "use anyway" on it goes too.
        const { offNetwork: _off, ...qualification } = n.qualification;
        await ctx.db.patch(n._id, {
          status: 'burned',
          suspendedAt: undefined,
          ...(n.networkOverride || n.qualification.offNetwork
            ? { networkOverride: undefined, qualification }
            : {}),
          updatedAt: now,
        });
      } else if (a.action === 'retire' && n.status !== 'retired')
        await ctx.db.patch(n._id, { status: 'retired', suspendedAt: undefined, updatedAt: now });
      else if (a.action === 'reactivate' && n.status !== 'active')
        await ctx.db.patch(n._id, {
          status: 'active',
          qualification: { state: 'pending', consecutiveFails: 0 },
          suspendedAt: undefined,
          checkedAt: 0,
          updatedAt: now,
        });
      else if (a.action === 'recheck') await ctx.db.patch(n._id, { checkedAt: 0, updatedAt: now });
      else continue;
      count++;
    }
    // A name out of use here leaves the origins too. A burn may take an origin's
    // last name (a name known blocked is worse than none); a retire may not.
    const left =
      a.action === 'burn' || a.action === 'retire'
        ? await retireFamilyNames(ctx, [...wanted], { keepLast: a.action !== 'burn', by: 'admin' })
        : null;
    // Out of use for good: out of every country's order too (a move keeps them).
    const preferences =
      a.action === 'burn' || a.action === 'retire'
        ? await dropPreferencesOf(ctx, outOfUse, a.action, a.actorAdminId)
        : 0;
    await audit(ctx, `edge.sni.names.${a.action}`, a.actorAdminId, {
      slug: f.slug,
      count,
      ...(left ? { listeners: left.listeners, skipped: left.skipped, preferences } : {}),
    });
    return { count, relays: left };
  },
});

/** The longest reason an operator may give for "use anyway". */
const USE_ANYWAY_REASON_MAX = 300;

/**
 * An operator's "use anyway" on names of a family on a network (docs/edges.md
 * "Using a server name off the network anyway"): `on` lets each name qualify
 * although it resolves outside the network; off puts the normal check back.
 * Either way the names are checked again on the next qualification pass. Only
 * this mutation writes `networkOverride`, and only an admin route calls it:
 * no hunt, check or auto-confirm ever does. A burned name never gets one (a
 * burn clears it).
 */
export const setUseAnyway = internalMutation({
  args: {
    slug: v.string(),
    names: v.array(v.string()),
    on: v.boolean(),
    reason: v.optional(v.string()),
    ...actor,
  },
  handler: async (ctx, a) => {
    const f = await familyBySlug(ctx, a.slug);
    // A cover-site router list is checked per name and front (the front's
    // network against the name's own site), whatever the list's network.
    if (a.on && !f.networkId && f.target.kind !== 'sni-router')
      refuse('edge.sni.no_network', 'This list has no network, so every server name is on it');
    const wanted = new Set(a.names.map((n) => normalizeName(n)).filter((n): n is string => !!n));
    const reason = a.reason?.trim().slice(0, USE_ANYWAY_REASON_MAX) || undefined;
    const now = Date.now();
    let count = 0;
    for (const n of await namesOf(ctx, f._id)) {
      if (!wanted.has(n.name)) continue;
      // A burned name never comes back; taking a say back is always allowed.
      if (a.on && n.status === 'burned') continue;
      if (!a.on && !n.networkOverride) continue;
      // Taken back: the mark it left goes too (the next check judges it afresh).
      const { offNetwork: _off, ...qualification } = n.qualification;
      await ctx.db.patch(n._id, {
        networkOverride: a.on
          ? {
              at: now,
              ...(a.actorAdminId ? { by: a.actorAdminId } : {}),
              ...(reason ? { reason } : {}),
            }
          : undefined,
        ...(a.on ? {} : { qualification }),
        checkedAt: 0,
        updatedAt: now,
      });
      count++;
    }
    // Copied onto the names handed out now, so a render reads it at once.
    if (f.target.kind === 'sni-router') await syncOffNetwork(ctx, f._id, [...wanted], a.on);
    // Counts only: the reason is free text and may name the cover site.
    await audit(ctx, 'edge.sni.names.use_anyway', a.actorAdminId, {
      slug: f.slug,
      on: a.on,
      count,
      withReason: a.on && !!reason,
    });
    return { count };
  },
});

/** Lists "Find a list for it" tests at most (one handshake each). */
const FIND_LIST_MAX = 30;

/**
 * Every enabled list's cover site, for "Find a list for it"
 * (sniQualifyOps.ts `findList`): what a name would be checked against there,
 * and which list holds the name now. A list on a network carries its ranges
 * (none yet: it cannot be judged, and is left out).
 */
export const coverSites = internalQuery({
  args: { name: v.string() },
  handler: async (ctx, { name }) => {
    const norm = normalizeName(name);
    if (!norm) return refuse('validation', 'That is not a hostname');
    const row = await ctx.db
      .query('sniNames')
      .withIndex('by_name', (q) => q.eq('name', norm))
      .unique();
    if (row?.status === 'burned')
      refuse('edge.sni.burned', 'That SNI is burned. It is never used again, in any list');
    const out = [];
    for (const f of (await ctx.db.query('sniFamilies').collect()).sort((a, b) =>
      a.slug.localeCompare(b.slug),
    )) {
      if (!f.enabled) continue;
      const network = f.networkId ? await networkPrefixes(ctx.db, f.networkId) : null;
      if (f.networkId && !network) continue;
      out.push({
        slug: f.slug,
        label: f.label,
        address: f.target.address,
        port: f.target.port,
        requireH2: f.requireH2,
        ...(network ? { network } : {}),
        holds: row?.familyId === f._id,
      });
      if (out.length >= FIND_LIST_MAX) break;
    }
    return { name: norm, lists: out };
  },
});

/**
 * Move names to another list (docs/edges.md "Moving a name to another list"):
 * for a name its list's cover site refuses but another list's serves. One
 * mutation deletes each row and inserts it into the other list, so a name
 * still belongs to exactly one list at every moment.
 *
 *  - What is said about the NAME goes with it: its country marks and its
 *    places in country orders (keyed by name, never touched here), what the
 *    country lists say about it, and what the checks from inside a country
 *    found (their evidence row follows it).
 *  - What was said about it against the old cover site does not: it is
 *    checked against the new one before it is offered there (active, waiting
 *    for its first check, like a pasted name), and an operator's "Allow
 *    off-network" was about the old list's network, so it is dropped.
 *  - On the old list's ports it is retired through the normal drain: members
 *    holding it keep connecting until their app refreshes. A port's last name
 *    is kept (`retireFamilyNames`), as a retire does. A node the drain would
 *    skip (busy) refuses the whole move, so nothing is left behind unmanaged.
 *
 * A burned name never moves (it is never used again, in any list).
 */
export const moveNames = internalMutation({
  args: { slug: v.string(), names: v.array(v.string()), to: v.string(), ...actor },
  handler: async (ctx, a) => {
    const from = await familyBySlug(ctx, a.slug);
    const to = await familyBySlug(ctx, a.to);
    if (from._id === to._id) refuse('edge.sni.move_same', 'The names are on that list already');
    const wanted = new Set(a.names.map((n) => normalizeName(n)).filter((n): n is string => !!n));
    const rows = (await namesOf(ctx, from._id)).filter((n) => wanted.has(n.name));
    const movable = rows.filter((n) => n.status !== 'burned');
    const held = (await namesOf(ctx, to._id)).length;
    if (held + movable.length > MAX_NAMES_PER_FAMILY)
      refuse('edge.sni.cap', `A family holds at most ${MAX_NAMES_PER_FAMILY} names`);
    const now = Date.now();
    let seq = to.nextSeq;
    const moved: string[] = [];
    for (const n of movable) {
      await ctx.db.delete(n._id);
      await ctx.db.insert('sniNames', {
        familyId: to._id,
        name: n.name,
        seq: seq++,
        status: 'active',
        qualification: { state: 'pending', consecutiveFails: 0 },
        checkedAt: 0,
        ...(n.onLists ? { onLists: n.onLists } : {}),
        ...(n.onListsGen !== undefined ? { onListsGen: n.onListsGen } : {}),
        updatedAt: now,
      });
      // What the checks from inside a country found is about the name.
      for (const ev of await ctx.db
        .query('sniVantageEvidence')
        .withIndex('by_name_country', (q) => q.eq('name', n.name))
        .collect())
        if (ev.familyId === from._id) await ctx.db.patch(ev._id, { familyId: to._id });
      moved.push(n.name);
    }
    if (moved.length > 0) {
      await ctx.db.patch(to._id, { nextSeq: seq, updatedAt: now });
      await ctx.db.patch(from._id, { updatedAt: now });
      // A found name a list now holds is no longer a candidate anywhere.
      await markCandidatesAdded(ctx.db, moved, now);
    }
    // Off the old list's ports through the drain; never a port's last name.
    // A port already bound to the new list keeps them: they are its list's now
    // (a port moved to a new list, then its names after it).
    const theirs = new Set<Id<'relayListeners'>>();
    if (moved.length > 0)
      for (const b of await ctx.db
        .query('sniInboundBindings')
        .withIndex('by_family', (q) => q.eq('familyId', to._id))
        .collect())
        for (const l of await listenersOfTransport(ctx.db, b.backendServerId, b.inboundUuid))
          theirs.add(l._id);
    const left =
      moved.length > 0
        ? await retireFamilyNames(ctx, moved, { keepLast: true, by: 'admin', skip: theirs })
        : null;
    // A node that is rotating, restoring or being changed is skipped by the
    // drain and would keep handing the name out with no list left to retire it
    // from: the whole move is refused (this mutation rolls back) and is made
    // again once the node is settled.
    if (left && left.skipped > 0)
      refuse(
        'edge.sni.move_busy',
        'A node that hands out one of these names is busy. Move them again in a few minutes',
      );
    // Counts and the two slugs only: never a hostname.
    await audit(ctx, 'edge.sni.names.move', a.actorAdminId, {
      slug: from.slug,
      to: to.slug,
      count: moved.length,
      skipped: rows.length - moved.length,
      ...(left ? { listeners: left.listeners, kept: left.kept } : {}),
    });
    return {
      count: moved.length,
      skipped: rows.length - moved.length,
      to: to.slug,
      relays: left,
    };
  },
});

// --- per-country judgement ----------------------------------------------------------------------------

/** The marks of one name, as they are copied onto a listener's entry for it. */
export async function countryMarks(ctx: { db: QueryCtx['db'] }, name: string) {
  return marksOfName(ctx.db, name);
}

/**
 * Write per-country marks for names (already normalized, already known to be
 * family names) and copy them onto every origin listener entry that carries
 * them, so a render reads them with no extra reads; those origins' renders move
 * on at once, and an FCP-owned Host follows its name. `source` says who judged:
 * an operator (`setCountry`, or applying a suggestion) or the checks from
 * inside a country by themselves (`autoApply`). The one writer of
 * `sniNameCountry`.
 */
export async function writeCountryMarks(
  ctx: MutationCtx,
  names: readonly string[],
  country: string,
  state: 'proven' | 'blocked' | 'unknown',
  source: 'operator' | 'probe',
): Promise<{ count: number; relays: number; switched: number }> {
  const wanted = [...new Set(names)];
  const now = Date.now();
  for (const name of wanted) {
    const row = await ctx.db
      .query('sniNameCountry')
      .withIndex('by_name_country', (q) => q.eq('name', name).eq('country', country))
      .unique();
    if (state === 'unknown') {
      if (row) await ctx.db.delete(row._id);
    } else if (row) await ctx.db.patch(row._id, { state, source, updatedAt: now });
    else await ctx.db.insert('sniNameCountry', { name, country, state, source, updatedAt: now });
  }
  // Copy the marks onto every listener entry for these names.
  const touched = new Set(wanted);
  const prefer = await preferContext(ctx.db, now);
  const listeners = await ctx.db.query('relayListeners').collect();
  const relays = new Set<Id<'relays'>>();
  let switched = 0;
  // Listeners whose backend Host name (`hostSniOf`) moves with the marks.
  const hostMoved = new Map<Id<'relayListeners'>, Id<'relays'>>();
  for (const l of listeners) {
    if (l.retired || !(l.tlsNames ?? []).some((n) => touched.has(n.name))) continue;
    const next = [];
    for (const n of l.tlsNames ?? []) {
      if (!touched.has(n.name)) {
        next.push(n);
        continue;
      }
      next.push({ ...withoutMarks(n), ...(await marksOfName(ctx.db, n.name, prefer)) });
    }
    // A judged name only counts on the growth-stable pick (lib/edges/sni/marks.ts).
    const pick = pickForJudgedNames(l.sniPick, next);
    await ctx.db.patch(l._id, {
      tlsNames: next,
      ...(pick !== l.sniPick ? { sniPick: pick } : {}),
      namesRevision: (l.namesRevision ?? 0) + 1,
      updatedAt: now,
    });
    if (pick !== l.sniPick) {
      switched++;
      await auditPickForMarks(ctx, l, pick);
    }
    relays.add(l.relayId);
    if (l.host?.uuid && hostSniOf(l) !== hostSniOf({ tlsNames: next }))
      hostMoved.set(l._id, l.relayId);
  }
  for (const relayId of relays) {
    const relay = await ctx.db.get(relayId);
    if (!relay) continue;
    await bumpEpochAndRefresh(ctx, relay);
    // The Host follows its name (as it does on a retire): a name just judged
    // blocked must not stay on the backend Host, which is what a member who
    // copies the raw config gets.
    if (relay.hostMode !== 'fcp') continue;
    for (const [listenerId, rid] of hostMoved)
      if (rid === relayId)
        await ctx.scheduler.runAfter(0, internal.hostOps.resyncSni, { listenerId });
  }
  return { count: wanted.length, relays: relays.size, switched };
}

/**
 * An operator's judgement: these names work / are blocked / are unjudged in one
 * curated country. A name that is fine elsewhere can be blocked in one place, so
 * "usable" is per country.
 */
export const setCountry = internalMutation({
  args: {
    slug: v.string(),
    names: v.array(v.string()),
    country: v.string(),
    state: v.union(v.literal('proven'), v.literal('blocked'), v.literal('unknown')),
    ...actor,
  },
  handler: async (ctx, a) => {
    const f = await familyBySlug(ctx, a.slug);
    const country = a.country.trim().toUpperCase();
    const { curatedCountries } = await resolveSniConfig(ctx.db);
    if (!curatedCountries.includes(country))
      refuse('edge.sni.country_not_curated', 'That country is not on the curated list');
    const mine = new Set((await namesOf(ctx, f._id)).map((n) => n.name));
    const wanted = [
      ...new Set(a.names.map((n) => normalizeName(n)).filter((n): n is string => !!n)),
    ].filter((n) => mine.has(n));
    const { relays, switched } = await writeCountryMarks(ctx, wanted, country, a.state, 'operator');
    await audit(ctx, 'edge.sni.names.country', a.actorAdminId, {
      slug: f.slug,
      country,
      state: a.state,
      count: wanted.length,
    });
    return { count: wanted.length, relays, switched };
  },
});

// --- qualification ---------------------------------------------------------------------------------------

/** Names looked at per qualification pass to find the due ones. */
const QUALIFY_SCAN_CAP = 1000;

/** The oldest-checked names that are due, with their family's target. */
/**
 * Whether `dueForQualification` has any name to walk: the feature is on and some
 * name was last checked before the requalify cutoff. The V8 cron gate
 * (cronGates.ts) asks this first, so an idle tick never starts the Node
 * qualification action. Names the walk would only defer still count as due, so
 * the Node pass can move them out of the head of the queue as before.
 */
export async function hasDueQualification(db: QueryCtx['db'], now: number): Promise<boolean> {
  const cfg = await resolveSniConfig(db);
  if (!cfg.enabled) return false;
  const cutoff = now - cfg.requalifyHours * 3_600_000;
  const first = await db
    .query('sniNames')
    .withIndex('by_checked', (q) => q.lt('checkedAt', cutoff))
    .first();
  return first !== null;
}

export const dueForQualification = internalQuery({
  args: {},
  handler: async (ctx) => {
    const cfg = await resolveSniConfig(ctx.db);
    if (!cfg.enabled) return { names: [], networks: {}, allNetworks: {}, defer: [] };
    const cutoff = Date.now() - cfg.requalifyHours * 3_600_000;
    // Oldest-checked first. What is not checked now (a retired or burned name,
    // a switched-off family, a network without ranges yet) is walked past and
    // handed back to be deferred (`deferQualification`), so it leaves the head
    // of the queue and can never crowd out the names that are due. Whatever
    // makes such a name checkable again marks it due itself (a reactivation, a
    // family switched back on, a network's ranges moving).
    const due = ctx.db.query('sniNames').withIndex('by_checked', (q) => q.lt('checkedAt', cutoff));
    const defer: { id: Id<'sniNames'>; checkedAt: number }[] = [];
    let scanned = 0;
    const out: {
      id: Id<'sniNames'>;
      name: string;
      address: string;
      port: number;
      requireH2: boolean;
      /** The family's network (its key in `networks`), when it has one. */
      network?: string;
      /** An operator's "use anyway": the name may resolve off the network. */
      useAnyway?: true;
      /**
       * A cover-site router list (`target.kind: 'sni-router'`): the name is
       * its own target, dialled on its own public answers, port 443.
       */
      own?: true;
    }[] = [];
    const families = new Map<string, Doc<'sniFamilies'> | null>();
    // A family's network once per family; `null` = it has no ranges yet.
    const networks = new Map<string, NetworkPrefixes | null>();
    for await (const n of due) {
      if (++scanned > QUALIFY_SCAN_CAP) break;
      const skip = () => defer.push({ id: n._id, checkedAt: n.checkedAt });
      if (n.status !== 'active' && n.status !== 'suspended') {
        skip();
        continue;
      }
      const key = n.familyId as string;
      if (!families.has(key)) families.set(key, await ctx.db.get(n.familyId));
      const f = families.get(key);
      if (!f || !f.enabled) {
        skip();
        continue;
      }
      // A router list's SNI is judged per front, never by a list network.
      const own = f.target.kind === 'sni-router';
      if (f.networkId && !own) {
        const nk = f.networkId as string;
        if (!networks.has(nk)) networks.set(nk, await networkPrefixes(ctx.db, f.networkId));
        // Nothing to compare with yet: the name waits (it is never failed for it).
        if (!networks.get(nk)) {
          skip();
          continue;
        }
      }
      out.push({
        id: n._id,
        name: n.name,
        address: f.target.address,
        port: f.target.port,
        requireH2: f.requireH2,
        ...(f.networkId && !own ? { network: f.networkId as string } : {}),
        ...(f.networkId && !own && n.networkOverride ? { useAnyway: true as const } : {}),
        ...(own ? { own: true as const } : {}),
      });
      if (out.length >= cfg.qualifyPerTick) break;
    }
    const used = new Set(out.map((o) => o.network).filter((k): k is string => !!k));
    // A router list's name records every network its own site lives on
    // (coherence per front, lib/edges/sni/router.ts): all of them, once.
    const all: Record<string, NetworkPrefixes> = {};
    if (out.some((o) => o.own))
      for (const n of await ctx.db.query('edgeNetworks').collect()) {
        const p = await networkPrefixes(ctx.db, n._id);
        if (p) all[n._id as string] = p;
      }
    return {
      names: out,
      networks: Object.fromEntries(
        [...networks].filter(([k, p]) => used.has(k) && p) as [string, NetworkPrefixes][],
      ),
      allNetworks: all,
      defer,
    };
  },
});

/**
 * Names the qualification pass walked past (not checkable now) step out of the
 * head of the queue: their `checkedAt` becomes now, their state stays. A name
 * whose `checkedAt` moved since it was read (marked due, checked) is left alone.
 */
export const deferQualification = internalMutation({
  args: { names: v.array(v.object({ id: v.id('sniNames'), checkedAt: v.number() })) },
  handler: async (ctx, { names }) => {
    const now = Date.now();
    let deferred = 0;
    for (const { id, checkedAt } of names) {
      const n = await ctx.db.get(id);
      if (!n || n.checkedAt !== checkedAt) continue;
      await ctx.db.patch(id, { checkedAt: now, updatedAt: now });
      deferred++;
    }
    return { deferred };
  },
});

const DAY_MS = 86_400_000;

/**
 * An operator vouched for the name: a "Works in" mark in some country, or a
 * place in some country's order (Everywhere's included). The automatic retire
 * leaves such a name suspended for the operator to judge: retiring it would
 * drop that order silently (`dropPreferencesOf`).
 */
async function vouchedFor(db: QueryCtx['db'], name: string): Promise<boolean> {
  const preferred = await db
    .query('sniPreferences')
    .withIndex('by_name', (q) => q.eq('name', name))
    .first();
  if (preferred) return true;
  const marks = await db
    .query('sniNameCountry')
    .withIndex('by_name', (q) => q.eq('name', name))
    .collect();
  return marks.some((m) => m.source === 'operator' && m.state === 'proven');
}

/**
 * `edge.sni.autoRetireAfterDays`: the qualify cron retires a name suspended
 * that long, through an operator's Retire path (`setNames`): off the origins
 * with the normal drain, never a listener's last name (`keepLast`), and out of
 * every country's order (none, since a preferred name is never retired here).
 * The status is already written by the caller. Audited as automatic, with the
 * family's slug and counts only.
 */
async function autoRetire(ctx: MutationCtx, n: Doc<'sniNames'>, afterDays: number) {
  const left = await retireFamilyNames(ctx, [n.name], { keepLast: true, by: 'admin' });
  const preferences = await dropPreferencesOf(ctx, [n.name], 'auto_retire');
  const f = await ctx.db.get(n.familyId);
  await writeAuditLog(ctx, {
    actorType: 'system',
    action: 'edge.sni.names.auto_retire',
    targetType: 'sni_family',
    targetId: n.familyId,
    payload: {
      slug: f?.slug ?? '',
      count: 1,
      afterDays,
      listeners: left.listeners,
      skipped: left.skipped,
      kept: left.kept,
      preferences,
    },
  });
}

export const recordQualification = internalMutation({
  args: {
    id: v.id('sniNames'),
    ok: v.boolean(),
    code: v.optional(v.string()),
    tlsVersion: v.optional(v.string()),
    alpn: v.optional(v.string()),
    /** Under `networkOverride`: the name resolved outside its family's network. */
    offNetwork: v.optional(v.boolean()),
    /**
     * Whether the verdict was judged under "use anyway" (the pass, for a family
     * on a network). When the row says otherwise now, an operator changed it
     * while the check ran: the verdict is dropped and the name stays due.
     */
    useAnyway: v.optional(v.boolean()),
    /** A cover-site router list's name: the networks its own site resolved on. */
    networks: v.optional(v.array(v.id('edgeNetworks'))),
  },
  handler: async (ctx, a) => {
    const n = await ctx.db.get(a.id);
    if (!n || (n.status !== 'active' && n.status !== 'suspended')) return null;
    if (a.useAnyway !== undefined && a.useAnyway !== !!n.networkOverride) return null;
    const cfg = await resolveSniConfig(ctx.db);
    const fails = a.ok ? 0 : n.qualification.consecutiveFails + 1;
    const q: Qualification & { state: 'ok' | 'failed'; consecutiveFails: number } = {
      ok: a.ok,
      state: a.ok ? 'ok' : 'failed',
      consecutiveFails: fails,
    };
    // A name that stops qualifying is suspended (the target no longer serves
    // it); one that qualifies again comes back by itself.
    const status: Doc<'sniNames'>['status'] = a.ok
      ? 'active'
      : fails >= cfg.suspendAfterFails
        ? 'suspended'
        : n.status;
    // The target stopped serving it: it leaves the origins, but never as a
    // origin's last name (a doubtful name still serves members; none serves nobody).
    if (status === 'suspended' && n.status !== 'suspended')
      await retireFamilyNames(ctx, [n.name], { keepLast: true, by: 'admin' });
    const now = Date.now();
    // Since when it is out (a name suspended before `suspendedAt` existed
    // counts from now). Any other status clears it.
    const suspendedAt =
      status === 'suspended'
        ? n.status === 'suspended'
          ? (n.suspendedAt ?? now)
          : now
        : undefined;
    const retire =
      suspendedAt !== undefined &&
      cfg.autoRetireAfterDays > 0 &&
      now - suspendedAt >= cfg.autoRetireAfterDays * DAY_MS &&
      !(await vouchedFor(ctx.db, n.name));
    await ctx.db.patch(a.id, {
      status: retire ? 'retired' : status,
      suspendedAt: retire ? undefined : suspendedAt,
      qualification: {
        state: q.state,
        consecutiveFails: fails,
        ...(a.code ? { code: a.code } : {}),
        ...(a.tlsVersion ? { tlsVersion: a.tlsVersion } : {}),
        ...(a.alpn ? { alpn: a.alpn } : {}),
        ...(a.offNetwork ? { offNetwork: true } : {}),
        ...(a.networks ? { networks: a.networks } : {}),
      },
      checkedAt: now,
      updatedAt: now,
    });
    if (retire) await autoRetire(ctx, n, cfg.autoRetireAfterDays);
    // A router list's name whose own site moved networks: the copies members'
    // entries carry (coherence per front) follow.
    if (a.networks) {
      const was = [...(n.qualification.networks ?? [])].map(String).sort().join(',');
      const now = [...a.networks].map(String).sort().join(',');
      if (was !== now) await syncSiteNetworks(ctx, n.familyId, n.name, a.networks.map(String));
    }
    return null;
  },
});

// --- binding a family to a transport ---------------------------------------------------------------------------

export const bind = internalMutation({
  args: {
    slug: v.string(),
    backendSlug: v.string(),
    inboundTag: v.string(),
    // The exact transport, where the caller knows it (setup does): a tag is only
    // unique per profile, so a second profile reusing a conventional tag such
    // as VLESS_REALITY must not make an unambiguous binding fail.
    inboundUuid: v.optional(v.string()),
    // Take the names the transport lists now into the family (a transport whose
    // names were set by hand: an unmanaged or adopted node). They then qualify,
    // can be judged per country and stay on the transport through every
    // rollout, like any family name.
    importNames: v.optional(v.boolean()),
    ...actor,
  },
  handler: async (ctx, a) => {
    if (!(await resolveSniConfig(ctx.db)).enabled)
      refuse('edge.sni.disabled', 'Server-name families are switched off');
    const f = await familyBySlug(ctx, a.slug);
    const server = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', a.backendSlug))
      .unique();
    if (!server) return refuse('not_found', 'Backend server not found');
    return bindFamily(ctx, f, server, a);
  },
});

/**
 * Bind a family to one backend transport (the bind route, and managing a
 * transport's names in one call): the checks, the names it lists recorded as
 * seen (and taken into the family on asking), the transport scoped to the
 * family's network.
 */
export async function bindFamily(
  ctx: MutationCtx,
  f: Doc<'sniFamilies'>,
  server: Doc<'backendServers'>,
  a: {
    inboundTag: string;
    inboundUuid?: string;
    importNames?: boolean;
    actorAdminId?: Id<'adminUsers'>;
  },
) {
  const cfg = await resolveSniConfig(ctx.db);
  if (!cfg.enabled) refuse('edge.sni.disabled', 'Server-name families are switched off');
  if (!f.enabled) refuse('edge.sni.disabled', 'This family is switched off');
  const profiles = await ctx.db
    .query('panelProfiles')
    .withIndex('by_server', (q) => q.eq('backendServerId', server._id))
    .collect();
  const hits = profiles.flatMap((p) =>
    p.inbounds
      .filter((i) => (a.inboundUuid ? i.inboundUuid === a.inboundUuid : i.tag === a.inboundTag))
      .map((i) => ({ p, i })),
  );
  if (hits.length !== 1)
    return refuse(
      'servers.unknown_inbound',
      'That transport is not on this backend. Refresh Servers',
    );
  const { p, i } = hits[0]!;
  if (i.security !== 'reality' || !i.reality)
    return refuse('servers.not_reality', 'Only a REALITY transport takes a server-name family');
  // An allowlist is only safe for the target it was qualified against.
  if (!sameTarget(parseRealityTarget(i.reality.target), f.target))
    refuse(
      'edge.sni.target_mismatch',
      'The transport forwards to a different target than this family was checked against',
    );
  const taken = await ctx.db
    .query('sniInboundBindings')
    .withIndex('by_server_inbound', (q) =>
      q.eq('backendServerId', server._id).eq('inboundUuid', i.inboundUuid),
    )
    .unique();
  if (taken) refuse('conflict', 'This transport already has a family');
  // A family on a network scopes the transport to it: every address already
  // in use on the transport must lie on it (docs/edges.md "Networks").
  if (f.networkId) {
    const prefixes = await networkPrefixes(ctx.db, f.networkId);
    if (!prefixes)
      refuse(
        'edge.sni.network_unknown',
        'The family’s network has no address ranges yet. Refresh it, or add ranges by hand',
      );
    let off = 0;
    for (const l of await listenersOfTransport(ctx.db, server._id, i.inboundUuid))
      for (const e of await ctx.db
        .query('edges')
        .withIndex('by_relay_publication', (q) =>
          q.eq('relayId', l.relayId).eq('publication', 'published'),
        )
        .collect())
        if (e.listenerId === l._id && edgeNetworkVerdict(e.addresses, prefixes) !== 'on') off++;
    if (off > 0)
      refuse(
        'edge.sni.network_edges_off',
        `${off} address${off === 1 ? '' : 'es'} in use on this transport ${off === 1 ? 'is' : 'are'} not on the family’s network`,
      );
  }
  const imported = a.importNames ? await addFamilyNames(ctx, f, i.reality.serverNames) : null;
  // Everything the transport lists today has been accepted before: none of it
  // can ever serve as a witness that a NEW generation was applied.
  for (const name of i.reality.serverNames) {
    const norm = normalizeName(name);
    if (!norm) continue;
    const seen = await ctx.db
      .query('sniInboundNameHistory')
      .withIndex('by_inbound_name', (q) =>
        q.eq('backendServerId', server._id).eq('inboundUuid', i.inboundUuid).eq('name', norm),
      )
      .unique();
    if (!seen)
      await ctx.db.insert('sniInboundNameHistory', {
        backendServerId: server._id,
        inboundUuid: i.inboundUuid,
        name: norm,
        firstSeenGeneration: 0,
      });
  }
  const id = await ctx.db.insert('sniInboundBindings', {
    backendServerId: server._id,
    profileUuid: p.profileUuid,
    inboundTag: i.tag,
    inboundUuid: i.inboundUuid,
    familyId: f._id,
    generation: 0,
    panelConfirmedGeneration: 0,
    updatedAt: Date.now(),
  });
  if (f.networkId) await syncTransportNetwork(ctx, server._id, i.inboundUuid, f.networkId);
  await audit(ctx, 'edge.sni.inbound.bind', a.actorAdminId, {
    slug: f.slug,
    backendSlug: server.slug,
    inboundTag: i.tag,
    ...(imported
      ? { imported: imported.added, notImported: imported.lines.length - imported.added }
      : {}),
  });
  return { id: id as string, ...(imported ? { imported } : {}) };
}

/** Unbind: the names stay on the backend and on the origins; only the management link goes. */
export const unbind = internalMutation({
  args: { bindingId: v.id('sniInboundBindings'), ...actor },
  handler: async (ctx, a) => {
    const b = await ctx.db.get(a.bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    // The router's pieces are FCP's only while the binding records them.
    if (b.router)
      refuse('edge.sni.router_on', 'This transport has its cover-site router. Turn it off first');
    const f = await ctx.db.get(b.familyId);
    const server = await ctx.db.get(b.backendServerId);
    await ctx.db.delete(b._id);
    // The transport is no longer scoped to the family's network.
    await syncTransportNetwork(ctx, b.backendServerId, b.inboundUuid, undefined);
    await audit(ctx, 'edge.sni.inbound.unbind', a.actorAdminId, {
      slug: f?.slug ?? '',
      backendSlug: server?.slug ?? '',
      inboundTag: b.inboundTag,
    });
    return { ok: true as const };
  },
});

/**
 * Rollback (docs/edges.md "Deploy notes"): a build from before
 * `edge.sni.autoRetireAfterDays` has no `sniNames.suspendedAt` in its schema,
 * so a row carrying one refuses the push. Clears it everywhere; the next
 * deploy with this build starts each suspended name's clock again at its next
 * failed check. Run with no arguments.
 */
export const clearSuspendedAtForRollback = internalMutation({
  args: {},
  handler: async (ctx) => {
    let cleared = 0;
    // Operator-curated lists: a few hundred rows at most.
    for (const n of await ctx.db.query('sniNames').collect()) {
      if (n.suspendedAt === undefined) continue;
      await ctx.db.patch(n._id, { suspendedAt: undefined });
      cleared++;
    }
    return { cleared };
  },
});
