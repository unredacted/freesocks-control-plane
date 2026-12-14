/**
 * "What a member gets", DB half (docs/edges.md "What a member gets"): reads
 * the ports an SNI list is used on (or, for a country page, every port that
 * presents names), narrowed to one connection mode, and hands each to the pure
 * sampler (lib/edges/sni/preview.ts), which runs the real assignment for one
 * sample member in one country with one client's rule.
 *
 * Read only, admin only. No member row is read: the sample member is a key
 * derived from a seed the page holds. The answer carries names and addresses'
 * places, which the admin pages already show; nothing is audited.
 */
import { ConvexError, v } from 'convex/values';
import { internalQuery, type QueryCtx } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { resolveEdgeConfig, RENDER_CLIENT_FAMILIES, isRenderClientFamily } from './lib/edgeConfig';
import { resolveSniConfig } from './lib/sniConfig';
import { resolveCensoredCountries } from './lib/censoredCountries';
import { resolveMemberCountryConfig } from './memberCountry';
import { wideGuesses } from './lib/memberCountry';
import { isCountryCode } from '../src/shared/countryPoints';
import { resolveModeCatalog } from './lib/connectionModes';
import { resolveModeSquadPool } from './lib/remnawavePlacement';
import { deliveryStyleOf, latencyContextOf, publishedEdgesOf } from './edgeRender';
import { listenersOf } from './relayListeners';
import { lanesOn } from './lib/edges/lanes';
import { CLIENT_FAMILY_FORMATS, RENDER_FORMAT_OF } from './lib/edges/clientFamilies';
import {
  effectiveRule,
  formatHasAutoGroup,
  namesInBody,
  ruleCanEmitV6,
  ruleForDelivery,
} from './lib/edges/render';
import { fnv1a32, type AssignableSni } from './lib/edges/assignment';
import { formatSupported, protocolNeedsTarget, protocolUsesSni } from './lib/edges/protocols';
import { planAllowlist } from './lib/edges/sni/family';
import { sniFamilyBySlug } from './lib/edges/sni/slug';
import { NODE_KEY_COUNTER, nodeKeysOfServer, type NodeKeys } from './lib/nodeKeyCounts';
import { readCounter } from './lib/statusCounters';
import {
  boundExplanations,
  samplePort,
  type ListNameFacts,
  type PortSample,
  type PreviewPort,
} from './lib/edges/sni/preview';

type Db = QueryCtx['db'];
/** Ports one sample reads at most (a country page over a big fleet). */
const MAX_PORTS = 40;
/** Names explained per port, and over the whole answer (the most fixable first). */
const MAX_EXPLAINED_PER_PORT = 200;
const MAX_EXPLAINED = 1000;

/**
 * The sample member's render key from the page's seed: 64 hex characters, the
 * same shape as a real one (its first 8 seed the address walk).
 */
export function sampleKeyOf(seed: string): string {
  let out = '';
  for (let k = 0; k < 8; k++)
    out += fnv1a32(`sni-sample:${seed}:${k}`).toString(16).padStart(8, '0');
  return out;
}

const refuse = (message: string): never => {
  throw new ConvexError({ code: 'validation', message });
};

/**
 * The inbounds a mode's keys sit in (its groups, and its backup mode's), per
 * backend: a group's membership is its own backend's, so two backends that
 * reuse an inbound UUID never borrow each other's. Null = not known.
 */
export async function inboundsOfMode(
  db: Db,
  squads: readonly Doc<'panelSquads'>[],
  slug: string,
  fallback: string | null,
) {
  // The mode's own groups: a key is counted under its own mode's group, never its backup's.
  const own = await resolveModeSquadPool(db, slug);
  const pool = [...own, ...(fallback ? await resolveModeSquadPool(db, fallback) : [])];
  if (pool.length === 0) return { own, inbounds: null };
  const wanted = new Set(pool);
  const inbounds = new Map<Id<'backendServers'>, Set<string>>();
  for (const sq of squads) {
    if (!wanted.has(sq.squadUuid)) continue;
    const set = inbounds.get(sq.backendServerId) ?? new Set<string>();
    for (const i of sq.inboundUuids) set.add(i);
    inbounds.set(sq.backendServerId, set);
  }
  return { own, inbounds };
}

/**
 * How many active keys of a mode's OWN groups are pinned to one node (the
 * maintained counter, lib/nodeKeyCounts.ts; counts only). A backup mode's
 * groups are left out: their keys are that mode's members. No pool: every key
 * on the node. Null: not counted yet, or the port is on no backend node.
 */
export function keysOnNode(
  byNode: ReadonlyMap<string, NodeKeys> | null,
  nodeName: string | null,
  pool: readonly string[],
): number | null {
  if (!byNode || !nodeName) return null;
  const keys = byNode.get(nodeName);
  if (!keys) return 0;
  if (pool.length === 0) return keys.total;
  const wanted = new Set(pool);
  return keys.byGroup.reduce((n, g) => (wanted.has(g.groupUuid) ? n + g.keys : n), 0);
}

/**
 * The ports a sample could have shown but has no node for: the mode's REALITY
 * transports (a list's, when one is asked for) that no listener of an enabled
 * origin sits on, so no node behind them is fronted. Read only when a sample
 * shows no port at all, to tell "no port" from "no fronted node".
 */
async function unfrontedPortsOf(
  db: Db,
  a: {
    family: Doc<'sniFamilies'> | null;
    inbounds: Map<Id<'backendServers'>, Set<string>> | null;
    relays: readonly Doc<'relays'>[];
  },
): Promise<number> {
  const fronted = new Set<string>();
  for (const relay of a.relays) {
    if (!relay.backendServerId) continue;
    for (const l of await listenersOf({ db }, relay._id)) {
      const inbound = l.panelBinding?.configProfileInboundUuid;
      if (!l.retired && inbound) fronted.add(`${relay.backendServerId}|${inbound}`);
    }
  }
  const candidates: Array<[Id<'backendServers'>, string]> = [];
  if (a.family) {
    const familyId = a.family._id;
    for (const b of await db
      .query('sniInboundBindings')
      .withIndex('by_family', (q) => q.eq('familyId', familyId))
      .collect())
      candidates.push([b.backendServerId, b.inboundUuid]);
  } else
    for (const profile of await db.query('panelProfiles').collect())
      for (const i of profile.inbounds)
        if (i.reality) candidates.push([profile.backendServerId, i.inboundUuid]);
  const seen = new Set<string>();
  for (const [server, inbound] of candidates) {
    if (a.inbounds !== null && !(a.inbounds.get(server)?.has(inbound) ?? false)) continue;
    const key = `${server}|${inbound}`;
    if (!fronted.has(key)) seen.add(key);
  }
  return seen.size;
}

/** A list's names as the sampler reads them, with their marks in one country. */
async function listFacts(db: Db, familyId: Id<'sniFamilies'>, country: string | null) {
  const names = await db
    .query('sniNames')
    .withIndex('by_family_seq', (q) => q.eq('familyId', familyId))
    .collect();
  const facts = new Map<string, ListNameFacts>();
  for (const n of names) {
    const blockedIn: string[] = [];
    if (country) {
      const mark = await db
        .query('sniNameCountry')
        .withIndex('by_name_country', (q) => q.eq('name', n.name).eq('country', country))
        .unique();
      if (mark?.state === 'blocked') blockedIn.push(country);
    }
    facts.set(n.name, {
      name: n.name,
      status: n.status,
      qualification: n.qualification.state,
      code: n.qualification.code ?? null,
      blockedIn,
    });
  }
  return { names, facts };
}

/**
 * The list's eligible names that do not fit a port's allowlist: the rollout's
 * own rule (`planAllowlist`), with what the port hands out or still drains kept.
 */
function overCapOf(names: Doc<'sniNames'>[], listener: Doc<'relayListeners'>, now: number) {
  const retained = (listener.tlsNames ?? [])
    .filter((n) => n.status === 'active' || (n.drainUntil !== undefined && n.drainUntil > now))
    .map((n) => n.name);
  const planned = new Set(
    planAllowlist(
      names.map((n) => ({
        name: n.name,
        seq: n.seq,
        status: n.status,
        qualified: n.qualification.state === 'ok',
      })),
      retained,
    ).names,
  );
  return new Set(
    names
      .filter((n) => n.status === 'active' && n.qualification.state === 'ok')
      .map((n) => n.name)
      .filter((n) => !planned.has(n)),
  );
}

export const sample = internalQuery({
  args: {
    /** An SNI list's slug: its ports. Absent: every port that presents names. */
    list: v.optional(v.string()),
    /** The member's country; absent or empty: none. */
    country: v.optional(v.string()),
    /** A connection mode's slug; absent: the default. */
    mode: v.optional(v.string()),
    /** The client family (`RENDER_CLIENT_FAMILIES`); absent: `other`. */
    client: v.optional(v.string()),
    /** The sample member's seed (the page reseeds it); absent: `0`. */
    seed: v.optional(v.string()),
  },
  handler: async (ctx, a) => {
    const db = ctx.db;
    const now = Date.now();
    const [cfg, sniCfg, member, censored, catalog] = await Promise.all([
      resolveEdgeConfig(db),
      resolveSniConfig(db),
      resolveMemberCountryConfig(db),
      resolveCensoredCountries(db),
      resolveModeCatalog(db),
    ]);
    // The country: a listed one, or any real one while latency ordering makes guesses of any.
    const country = a.country?.trim().toUpperCase() || null;
    if (country) {
      const wide = wideGuesses(member);
      if (!censored.codes.includes(country) && !(wide && isCountryCode(country)))
        refuse(wide ? 'Not a country code' : 'The country is not on the censored-country list');
    }
    const client = a.client ?? 'other';
    if (!isRenderClientFamily(client)) return refuse('Unknown client');
    const modes = catalog.modes.filter((m) => m.enabled);
    const seed = (a.seed ?? '0').slice(0, 64);
    const key = sampleKeyOf(seed);

    // The ports: the list's transports, or every port that presents names.
    let family: Doc<'sniFamilies'> | null = null;
    const transports = new Map<string, Id<'sniFamilies'>>();
    if (a.list) {
      family = await sniFamilyBySlug(db, a.list);
      if (!family) throw new ConvexError({ code: 'not_found', message: 'No such family' });
    }
    for (const b of await db.query('sniInboundBindings').collect())
      transports.set(`${b.backendServerId}|${b.inboundUuid}`, b.familyId);
    const relays = (
      await db
        .query('relays')
        .withIndex('by_enabled', (q) => q.eq('enabled', true))
        .collect()
    ).sort((x, y) => x.slug.localeCompare(y.slug));
    const listenersByRelay = new Map<string, Doc<'relayListeners'>[]>();
    for (const relay of relays)
      listenersByRelay.set(
        relay._id,
        (await listenersOf({ db }, relay._id)).filter((l) => !l.retired),
      );
    type Inbounds = Map<Id<'backendServers'>, Set<string>> | null;
    /** A port the sample shows for a mode: the list's (or one presenting names), in the mode's groups. */
    const shown = (relay: Doc<'relays'>, l: Doc<'relayListeners'>, inbounds: Inbounds) => {
      const inbound = l.panelBinding?.configProfileInboundUuid;
      const bound =
        relay.backendServerId && inbound
          ? (transports.get(`${relay.backendServerId}|${inbound}`) ?? null)
          : null;
      if (family) {
        if (bound !== family._id) return false;
      } else if (!protocolUsesSni(l)) return false;
      // The mode's keys sit only in its groups' transports, on that backend.
      return (
        inbounds === null ||
        (!!inbound &&
          !!relay.backendServerId &&
          (inbounds.get(relay.backendServerId)?.has(inbound) ?? false))
      );
    };
    // The ports published through an L4 address: there the member is handed the
    // port's own names. An L7 front presents only its own hostname.
    const throughL4 = new Set<string>();
    for (const relay of relays)
      for (const e of await db
        .query('edges')
        .withIndex('by_relay_publication', (q) =>
          q.eq('relayId', relay._id).eq('publication', 'published'),
        )
        .collect())
        if ((e.layer ?? 'l4') === 'l4') throughL4.add(e.listenerId);
    /**
     * A shown port that hands out SNIs: it is on an SNI list, it is REALITY
     * (its names set by hand), or it presents names through an L4 address (a
     * TLS port behind a load balancer). A port reached only through L7 fronts
     * (WebSocket through a CDN) is shown, with no SNI of its own to hand out.
     */
    const handsSnis = (relay: Doc<'relays'>, l: Doc<'relayListeners'>, inbounds: Inbounds) => {
      if (!shown(relay, l, inbounds)) return false;
      const inbound = l.panelBinding?.configProfileInboundUuid;
      return (
        protocolNeedsTarget(l) ||
        throughL4.has(l._id) ||
        (!!relay.backendServerId &&
          !!inbound &&
          transports.has(`${relay.backendServerId}|${inbound}`))
      );
    };
    // Each mode's groups, and whether any port here in them hands out SNIs.
    const squads = await db.query('panelSquads').collect();
    const modeFacts = new Map<string, { own: string[]; inbounds: Inbounds; ports: boolean }>();
    for (const m of modes) {
      const { own, inbounds } = await inboundsOfMode(db, squads, m.id, m.fallbackModeSlug);
      const ports = relays.some((relay) =>
        (listenersByRelay.get(relay._id) ?? []).some((l) => handsSnis(relay, l, inbounds)),
      );
      modeFacts.set(m.id, { own, inbounds, ports });
    }
    // The mode: the one asked for; else the default, unless no port of it hands
    // out SNIs while another mode's does (a default on WebSocket fronts opens a
    // sample with no SNI in it).
    const defaultMode = modes.find((m) => m.isDefault) ?? modes[0] ?? null;
    const withPorts = (m: (typeof modes)[number]) => modeFacts.get(m.id)?.ports === true;
    const mode = a.mode
      ? (modes.find((m) => m.id === a.mode) ?? refuse('Unknown connection mode'))
      : defaultMode && !withPorts(defaultMode)
        ? (modes.find(withPorts) ?? defaultMode)
        : defaultMode;
    // Names and addresses follow a member's country only in the freedom family.
    const namesByCountry = mode?.family === 'freedom';
    const steer = namesByCountry && member.steer && !!country;
    const inbounds = mode ? (modeFacts.get(mode.id)?.inbounds ?? null) : null;
    const ownPool = mode ? (modeFacts.get(mode.id)?.own ?? []) : [];
    // Keys per node (counts only): a sample on a node nobody has a key on says so.
    const keyCounter = await readCounter(db, NODE_KEY_COUNTER);
    const keysByServer = new Map<string, ReturnType<typeof nodeKeysOfServer>>();
    const nodeNames = new Map<string, Map<string, string>>();
    const keysOf = async (relay: Doc<'relays'>) => {
      const server = relay.backendServerId;
      if (!server || relay.origin.kind !== 'panel-node') return null;
      if (!keysByServer.has(server)) {
        keysByServer.set(
          server,
          nodeKeysOfServer(keyCounter.counts, keyCounter.initialized, server),
        );
        const names = new Map<string, string>();
        for (const n of await db
          .query('panelNodes')
          .withIndex('by_server', (q) => q.eq('backendServerId', server))
          .collect())
          names.set(n.nodeUuid, n.name);
        nodeNames.set(server, names);
      }
      const origin = relay.origin;
      // A key is pinned to a node NAME: the backend's own, where the node is known by id.
      const name =
        (origin.nodeUuid ? nodeNames.get(server)?.get(origin.nodeUuid) : undefined) ??
        origin.nodeName ??
        null;
      return keysOnNode(keysByServer.get(server) ?? null, name, ownPool);
    };
    const lists = new Map<string, Awaited<ReturnType<typeof listFacts>>>();
    const listOf = async (id: Id<'sniFamilies'>) => {
      if (!lists.has(id)) lists.set(id, await listFacts(db, id, country));
      return lists.get(id)!;
    };
    const labels = new Map<string, string | null>();
    const labelOf = async (id: Id<'edgeLocations'> | undefined) => {
      if (!id) return null;
      if (!labels.has(id)) labels.set(id, (await db.get(id))?.label ?? null);
      return labels.get(id) ?? null;
    };
    const format = CLIENT_FAMILY_FORMATS[client];
    const ports: Array<
      PortSample & {
        relaySlug: string;
        relayLabel: string | null;
        transportTag: string | null;
        list: { slug: string; label: string } | null;
        keys: number | null;
      }
    > = [];
    let truncated = false;
    // The nodes with a port to show, where the members are first: the cap
    // below then leaves out empty nodes, never the ones members use (a stable
    // sort: ties keep the node order).
    const candidates: Array<{
      relay: Doc<'relays'>;
      listeners: Doc<'relayListeners'>[];
      keys: number | null;
    }> = [];
    for (const relay of relays) {
      const listeners = (listenersByRelay.get(relay._id) ?? []).filter((l) =>
        shown(relay, l, inbounds),
      );
      if (listeners.length > 0) candidates.push({ relay, listeners, keys: await keysOf(relay) });
    }
    candidates.sort((x, y) => (y.keys ?? -1) - (x.keys ?? -1));
    for (const { relay, listeners, keys } of candidates) {
      const { published } = await publishedEdgesOf(
        { db },
        relay,
        { kind: 'member' },
        { includeIneligible: true },
      );
      const style = relay.backendServerId
        ? await deliveryStyleOf({ db }, relay.backendServerId)
        : 'subscription';
      const rule = ruleForDelivery(effectiveRule(cfg.render, cfg.render.clients[client]), style);
      const autoGroup = formatHasAutoGroup(rule, format);
      // A client whose format has no codec for an address's port never gets it.
      const pool = published.map((e) =>
        formatSupported(e.proto, RENDER_FORMAT_OF[format]) ? e : { ...e, eligible: false },
      );
      const locations = new Map<string, string | null>();
      for (const e of pool) {
        const doc = await db.get(e.edgeId as Id<'edges'>);
        locations.set(e.edgeId, e.memberPlace?.name ?? (await labelOf(doc?.locationId)));
      }
      const origin = {
        published: pool,
        ...(relay.edgePick ? { edgePick: relay.edgePick } : {}),
        ...(lanesOn(relay) ? { lanes: true } : {}),
        ...(relay.ownPools?.length ? { ownCountries: relay.ownPools.map((p) => p.code) } : {}),
        ...(steer ? await latencyContextOf(db, relay, published) : {}),
      };
      for (const l of listeners) {
        if (ports.length >= MAX_PORTS) {
          truncated = true;
          break;
        }
        const inbound = l.panelBinding?.configProfileInboundUuid;
        const listId =
          family?._id ??
          (relay.backendServerId && inbound
            ? (transports.get(`${relay.backendServerId}|${inbound}`) ?? null)
            : null);
        const held = listId ? await listOf(listId) : null;
        const listDoc = family ?? (listId ? await db.get(listId) : null);
        const names: AssignableSni[] = (l.tlsNames ?? []).map((n) => ({
          sni: n.name,
          status: n.status,
          ...(n.blockedIn ? { blockedIn: n.blockedIn } : {}),
          ...(n.provenIn ? { provenIn: n.provenIn } : {}),
          ...(n.listedIn ? { listedIn: n.listedIn } : {}),
        }));
        const port: PreviewPort = {
          listenerId: l._id,
          listenerKey: l.listenerKey,
          presentsNames: protocolUsesSni(l),
          sniPick: l.sniPick ?? null,
          usable: l.enabled && l.deployed && !l.retired,
          names,
          overCap: held ? overCapOf(held.names, l, now) : new Set(),
        };
        const out = samplePort(
          origin,
          port,
          held?.facts ?? new Map(),
          {
            key,
            country,
            curated: sniCfg.curatedCountries,
            steer,
            namesByCountry,
            rule: {
              includeBackup: rule.includeBackup,
              canEmitV6: ruleCanEmitV6(rule, autoGroup),
              ...namesInBody(rule, autoGroup),
              backupFirst: rule.includeBackup && rule.order === 'backup-first',
            },
            preferDistinctProviders: cfg.render.preferDistinctProviders,
            minProvenForExclusive: cfg.country.minProvenForExclusive,
            now,
            // Rendering off, and the body's entry cap, as a render applies them.
            body: { rule, autoGroup },
          },
          locations,
        );
        ports.push({
          ...out,
          relaySlug: relay.slug,
          relayLabel: relay.label ?? null,
          transportTag: l.panelBinding?.inboundTag ?? null,
          list: listDoc ? { slug: listDoc.slug, label: listDoc.label } : null,
          keys,
        });
      }
      if (truncated) break;
    }
    return {
      seed,
      country,
      client,
      clients: [...RENDER_CLIENT_FAMILIES],
      mode: mode ? { slug: mode.id, label: mode.label, family: mode.family } : null,
      // The default mode, when the sample shows another because the default has no port here.
      skippedDefault:
        !a.mode && mode && defaultMode && mode.id !== defaultMode.id
          ? { slug: defaultMode.id, label: defaultMode.label }
          : null,
      modes: modes.map((m) => ({
        slug: m.id,
        label: m.label,
        family: m.family,
        ports: modeFacts.get(m.id)?.ports ?? false,
      })),
      // Whether the mode narrowed the ports (it is bound to groups FCP has read).
      byMode: inbounds !== null,
      namesByCountry,
      steered: steer,
      // The countries names are judged in (the page's country choices).
      countries: censored.codes,
      truncated,
      // No port shown: the mode's ports that exist with no fronted node behind them.
      unfrontedPorts:
        ports.length === 0 ? await unfrontedPortsOf(db, { family, inbounds, relays }) : 0,
      ports: boundExplanations(ports, MAX_EXPLAINED_PER_PORT, MAX_EXPLAINED),
    };
  },
});
