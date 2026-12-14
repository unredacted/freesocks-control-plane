/**
 * "What a member gets" (docs/edges.md "What a member gets"; pure, unit-tested):
 * one sample member, in one country, on one port, run through the REAL
 * assignment (`assignEndpoints`), and every name of the port's list that the
 * member was NOT handed, each with the one reason that keeps it away.
 *
 * A port is one listener (one REALITY transport behind one node). As the
 * country view does (`handedOn`), the pool is the node's published addresses
 * with every OTHER listener's ineligible: a body carrying only this transport.
 * The sample member is a stable key the page holds (and reseeds on "Try
 * another member"), never a member's own: no member row is read.
 *
 * The reasons, in the order they are judged (the first that holds wins):
 *
 *   retired        an operator retired or burned it
 *   cover_refuses  its list's cover site refuses it (failing or suspended;
 *                  `code` is the qualification code)
 *   checking       waiting for its first check against the cover site
 *   blocked        known blocked in the member's country (a mark)
 *   over_cap       eligible, but the port's allowlist is full
 *   not_on_node    eligible, not handed out on this node yet (being sent,
 *                  or waiting for a test there)
 *   off_network    on the node, but its own site is not on the network of
 *                  any address this member was given, and no operator allowed
 *                  it off-network (a cover-site router's name, `offeredThrough`)
 *   blocked_elsewhere  the member's country is not one names are judged in,
 *                  and the name is blocked in a country that is: offered only
 *                  where no other name is left
 *   outside_slots  usable there: this member's slots went to other names
 *                  (each member gets a few, in an order of their own)
 */
import {
  assignEndpoints,
  countryTier,
  edgeHostname,
  type AssignableSni,
  type Assignment,
  type AssignedEndpoint,
  type CountryContext,
  type EdgePickVersion,
  type PublishedEdge,
} from '../assignment';
import { pathMsOf, type LatencyInputs } from '../latency';
import { firstEndpointOf } from '../meantFor';
import { renderEntries, type EffectiveRule } from '../render';
import { orderEndpoints } from '../render/types';

export type NotHandedReason =
  | 'retired'
  | 'cover_refuses'
  | 'checking'
  | 'blocked'
  | 'over_cap'
  | 'not_on_node'
  | 'off_network'
  | 'blocked_elsewhere'
  | 'outside_slots';

/** The order explanations are listed (and cut) in: what can be fixed first, the harmless one last. */
export const REASON_ORDER: readonly NotHandedReason[] = [
  'cover_refuses',
  'blocked',
  'over_cap',
  'not_on_node',
  'off_network',
  'checking',
  'blocked_elsewhere',
  'retired',
  'outside_slots',
];

/** One name of the port's list, as the list holds it. */
export interface ListNameFacts {
  name: string;
  status: 'active' | 'suspended' | 'retired' | 'burned';
  qualification: 'pending' | 'ok' | 'failed';
  /** The qualification code of its last failed check (`q_cert`, ...). */
  code?: string | null;
  /** Countries its marks say it is blocked in (`sniNameCountry`). */
  blockedIn: readonly string[];
}

export interface PreviewPort {
  listenerId: string;
  listenerKey: string;
  /** The listener presents names (REALITY, TLS); false: nothing to explain. */
  presentsNames: boolean;
  sniPick: 'hrw1' | null;
  /** Enabled, deployed, not retired. */
  usable: boolean;
  /** The listener's names as selection reads them (its copy of the marks). */
  names: readonly AssignableSni[];
  /** The list's names that did not fit the port's allowlist (`planAllowlist` overflow). */
  overCap: ReadonlySet<string>;
}

export interface PreviewOrigin {
  published: readonly PublishedEdge[];
  edgePick?: EdgePickVersion;
  /** Lanes on: the sample is a trusted member (the render preview's default). */
  lanes?: boolean;
  ownCountries?: readonly string[];
  latency?: LatencyInputs;
}

export interface PreviewSettings {
  /** The sample member's render key. */
  key: string;
  /** The member's country (their stored one); null = no country at all. */
  country: string | null;
  /** The countries names are judged in. */
  curated: readonly string[];
  /** Addresses are ordered by the country (`delivery.country.steer`, freedom family). */
  steer: boolean;
  /** Names are chosen for the country (freedom family). False: the member is located nowhere. */
  namesByCountry: boolean;
  rule: {
    includeBackup: boolean;
    canEmitV6: boolean;
    namesPerEndpoint: number;
    backupNames: number;
    backupFirst?: boolean;
  };
  preferDistinctProviders: boolean;
  minProvenForExclusive: number;
  now: number;
  /**
   * The client's whole rule and whether its body has an auto group: the
   * entries the body keeps are cut exactly as a render cuts them (the entry cap,
   * `orderEndpoints`), so a name or a backup the cap drops is never shown as
   * handed. Its `enabled` false (rendering off, or off for this client): the
   * member gets no rendered body, and the port says so. Absent: no cut.
   */
  body?: { rule: EffectiveRule; autoGroup: boolean };
}

export interface SampleEndpoint {
  role: 'primary' | 'backup';
  /** The address the member's app tries first (the backup where the rule puts it first). */
  first: boolean;
  edgeId: string;
  /** The location's label, from the caller (null: none known). */
  location: string | null;
  /** Its location is meant for the member's country. */
  meantFor: boolean;
  /** The names handed on it, in order. Empty for an L7 front's own hostname. */
  names: string[];
  /** An L7 front: the hostname is the name. */
  front: string | null;
}

export interface NotHanded {
  name: string;
  reason: NotHandedReason;
  /** For `cover_refuses`: the qualification code. */
  code: string | null;
}

export type PortSkip = 'not_usable' | 'no_names' | 'no_address' | 'render_off';

export interface PortSample {
  listenerKey: string;
  /** Null when something was handed (or tried); otherwise why the port hands nothing. */
  skip: PortSkip | null;
  endpoints: SampleEndpoint[];
  /** Every name handed on this port, in the order the member's app holds them. */
  handed: string[];
  /** Most fixable first (`REASON_ORDER`); cut by `boundExplanations`. */
  notHanded: NotHanded[];
  /** Explanations left out by the cut (`boundExplanations`). */
  notHandedMore: number;
}

const activeOn = (names: readonly AssignableSni[]) =>
  new Set(names.filter((n) => n.status === 'active').map((n) => n.sni));

function namesOf(e: AssignedEndpoint | null): string[] {
  if (!e || e.sni === null || edgeHostname(e.edge)) return [];
  return [e.sni, ...(e.alternates ?? []).map((a) => a.sni)];
}

/**
 * Why one name of the list was not handed to the sample member on this port,
 * or null when it was. `facts` absent = a name the port carries that is not on
 * the list (set by hand): judged by the port's copy alone. `given` = the
 * addresses the member was handed: a name none of them offers (each address's
 * `serverNames` already leaves out a router name whose own site is on another
 * network, unless it was allowed off-network) is `off_network`.
 */
export function whyNotHanded(
  name: string,
  facts: ListNameFacts | null,
  port: Pick<PreviewPort, 'names' | 'overCap'>,
  handed: ReadonlySet<string>,
  where: CountryContext | null,
  given: readonly PublishedEdge[] = [],
): NotHanded | null {
  if (handed.has(name)) return null;
  const out = (reason: NotHandedReason, code: string | null = null): NotHanded => ({
    name,
    reason,
    code,
  });
  if (facts) {
    if (facts.status === 'retired' || facts.status === 'burned') return out('retired');
    if (facts.status === 'suspended' || facts.qualification === 'failed')
      return out('cover_refuses', facts.code ?? null);
    if (facts.qualification === 'pending') return out('checking');
  }
  const onPort = port.names.find((n) => n.sni === name && n.status === 'active');
  const country = where
    ? where.country && where.curated.includes(where.country)
      ? where.country
      : null
    : null;
  const blockedIn = new Set([...(facts?.blockedIn ?? []), ...(onPort?.blockedIn ?? [])]);
  if (country && blockedIn.has(country)) return out('blocked');
  if (!onPort) return out(port.overCap.has(name) ? 'over_cap' : 'not_on_node');
  // An L7 front's own hostname is the name: only addresses that present names count.
  const presenting = given.filter((e) => !edgeHostname(e));
  if (
    presenting.length > 0 &&
    !presenting.some((e) => e.serverNames.some((n) => n.sni === name && n.status === 'active'))
  )
    return out('off_network');
  // On the port and not blocked there: without a judged country, a name blocked
  // in some judged country is the last resort (`rankSniHrwTiered`).
  if (where && !country && (countryTier(onPort, where) ?? 0) > 0) {
    const universal = port.names.some((n) => n.status === 'active' && countryTier(n, where) === 0);
    if (universal) return out('blocked_elsewhere');
  }
  return out('outside_slots');
}

/** The pool a body carrying only this listener sees (`handedOn`). */
function poolFor(origin: PreviewOrigin, listenerId: string): PublishedEdge[] {
  return origin.published.map((e) => (e.listenerId === listenerId ? e : { ...e, eligible: false }));
}

/**
 * The sample member on one port: the endpoints the real assignment picks, the
 * names on each, and the list's other names with their reason. `list` = the
 * names of the list(s) on the port, by name; names the port carries that no
 * list holds are explained too.
 */
export function samplePort(
  origin: PreviewOrigin,
  port: PreviewPort,
  list: ReadonlyMap<string, ListNameFacts>,
  s: PreviewSettings,
  locations: ReadonlyMap<string, string | null>,
): PortSample {
  // As the member path does (`memberWhere`): a country only in the freedom
  // family; any other member is located nowhere (the universal pool).
  const where: CountryContext = {
    country: s.namesByCountry ? s.country : null,
    curated: s.curated,
  };
  const candidates = [...list.keys(), ...[...activeOn(port.names)].filter((n) => !list.has(n))];
  const explain = (handed: ReadonlySet<string>, given: readonly PublishedEdge[] = []) =>
    candidates
      .map((n) => whyNotHanded(n, list.get(n) ?? null, port, handed, where, given))
      .filter((x): x is NotHanded => x !== null)
      .map((x, i) => ({ x, i }))
      .sort(
        (p, q) => REASON_ORDER.indexOf(p.x.reason) - REASON_ORDER.indexOf(q.x.reason) || p.i - q.i,
      )
      .map(({ x }) => x);
  const base = { listenerKey: port.listenerKey, endpoints: [], handed: [], notHandedMore: 0 };
  if (!port.usable) return { ...base, skip: 'not_usable', notHanded: explain(new Set()) };
  if (!port.presentsNames) return { ...base, skip: 'no_names', notHanded: [] };
  // Rendering off (everywhere, or for this client): the member gets no
  // rendered body at all, so no address and no name is handed here.
  if (s.body && !s.body.rule.enabled) return { ...base, skip: 'render_off', notHanded: [] };
  const pool = poolFor(origin, port.listenerId);
  const listed = s.country !== null && s.curated.includes(s.country);
  const edgeCountry = s.steer && s.namesByCountry && s.country ? s.country : null;
  const pathMs =
    edgeCountry && origin.latency ? pathMsOf(pool, edgeCountry, origin.latency) : undefined;
  const a: Assignment = assignEndpoints(s.key, pool, {
    now: s.now,
    preferDistinctProviders: s.preferDistinctProviders,
    ...(origin.edgePick ? { edgePick: origin.edgePick } : {}),
    ...(origin.lanes ? { memberLane: 'trusted' as const } : {}),
    includeBackup: s.rule.includeBackup,
    canEmitV6: s.rule.canEmitV6,
    namesPerEndpoint: s.rule.namesPerEndpoint,
    backupNames: s.rule.backupNames,
    where,
    edgeCountry,
    ...(edgeCountry && listed && origin.ownCountries?.includes(edgeCountry)
      ? { ownPool: true }
      : {}),
    minProvenForExclusive: s.minProvenForExclusive,
    ...(pathMs ? { pathMs } : {}),
  });
  // The entries the body keeps, in its order and under its cap (a render's own cut).
  const kept = s.body
    ? orderEndpoints(renderEntries(a, s.body.rule, s.body.autoGroup), s.body.rule)
    : null;
  const firstRole = kept
    ? (kept[0]?.role ?? null)
    : (firstEndpointOf(a, s.rule.backupFirst === true)?.role ?? null);
  const endpoints: SampleEndpoint[] = [];
  const given: PublishedEdge[] = [];
  for (const [e, meant] of [
    [a.primary, a.primaryMeantFor === true],
    [a.backup, a.backupMeantFor === true],
  ] as const) {
    if (!e) continue;
    const mine = kept?.filter((k) => k.role === e.role) ?? null;
    // Cut by the cap: the body does not carry this endpoint at all.
    if (mine && mine.length === 0) continue;
    given.push(e.edge);
    const front = edgeHostname(e.edge);
    const names = front
      ? []
      : mine
        ? [...new Set(mine.map((k) => k.sni).filter((n): n is string => n !== null))]
        : namesOf(e);
    endpoints.push({
      role: e.role,
      first: e.role === firstRole,
      edgeId: e.edge.edgeId,
      location: locations.get(e.edge.edgeId) ?? null,
      meantFor: meant,
      names,
      front,
    });
  }
  // The address tried first leads, as the member's app holds them.
  endpoints.sort((x, y) => Number(y.first) - Number(x.first));
  const handed = [...new Set(endpoints.flatMap((e) => e.names))];
  const skip: PortSkip | null = endpoints.length === 0 ? 'no_address' : null;
  return {
    listenerKey: port.listenerKey,
    skip,
    endpoints,
    handed,
    notHanded: explain(new Set(handed), given),
    notHandedMore: 0,
  };
}

/**
 * Cut the explanations so one answer stays small whatever the lists hold (a
 * list may hold thousands of names, and a sample reads many ports): at most
 * `perPort` per port and `total` over the answer, in port order, the most
 * fixable first (`REASON_ORDER`). What is cut is counted on its port.
 */
export function boundExplanations<P extends Pick<PortSample, 'notHanded' | 'notHandedMore'>>(
  ports: readonly P[],
  perPort: number,
  total: number,
): P[] {
  let left = total;
  return ports.map((p) => {
    const keep = Math.max(0, Math.min(perPort, left, p.notHanded.length));
    left -= keep;
    return {
      ...p,
      notHanded: p.notHanded.slice(0, keep),
      notHandedMore: p.notHandedMore + (p.notHanded.length - keep),
    };
  });
}

/** How many of each reason, for one line over the list (`outside_slots` last). */
export function reasonCounts(rows: readonly NotHanded[]): Partial<Record<NotHandedReason, number>> {
  const out: Partial<Record<NotHandedReason, number>> = {};
  for (const r of rows) out[r.reason] = (out[r.reason] ?? 0) + 1;
  return out;
}
