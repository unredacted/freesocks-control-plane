/**
 * Subscriber → endpoint ASSIGNMENT for origin origins (pure, deterministic).
 *
 * Inputs: the subscriber's opaque `renderKey` (a random 64-hex secret minted
 * per subscription and never exposed — passed RAW, its first 32 bits seed the
 * pool pick and the whole string feeds the SNI PRF) and the origin's PUBLISHED
 * edges ordered by pool index, each with its listener (the ordered server
 * names list, active + retired). Output: a primary and, when
 * another assignable edge exists, a backup (preferring a different provider),
 * each with exactly ONE SNI.
 *
 * Stability rules:
 *  - legacy (an origin without `edgePick`): primary = published[ h0 mod
 *    publishedCount ] over the FULL pool order (ineligible edges included in
 *    the modulus); when that edge is not assignable the walk continues forward
 *    in pool order, so an edge losing eligibility (profile disabled, no active
 *    name, no emittable address) moves only the subscribers that were on it. A
 *    replacement edge inherits its predecessor's pool index, so only
 *    subscribers on that index move, together. A modulus over the pool LENGTH:
 *    one more published edge moves almost every subscriber.
 *  - `hrw1` (rendezvous over edges, `edgeScore`): every edge scores on its own
 *    for (subscriber, edge) and the walk takes them best first. An edge that
 *    leaves moves only its holders, each to their OWN next best (they scatter
 *    over the pool instead of moving as a group); a new edge takes only the
 *    subscribers it now outranks, about 2 in P for a primary and a backup, a
 *    random slice that has nothing to do with who held the address it
 *    replaced (docs/edges.md "Address enumeration").
 *  - the SNI PRF runs over the profile's FULL ordered serverNames list (retired
 *    entries keep their index) so a retirement never shifts other subscribers;
 *    a subscriber whose pick is retired re-hashes over the ACTIVE set only. A
 *    retired name is NEVER selected for a render — the drain only means the
 *    node keeps ACCEPTING it for clients that have not refreshed yet.
 *  - that legacy PRF is a modulus over the list LENGTH, so it is stable under
 *    retirement but NOT under growth: appending one name moves almost every
 *    subscriber. A listener whose list is meant to grow opts into `hrw1`
 *    (rendezvous hashing, `pickSniHrw`): each name scores independently, so
 *    adding a name moves only the subscribers it now wins (about 1/(N+1)) and
 *    retiring one moves only its holders. The version is per listener and the
 *    legacy path is untouched when it is absent, so nobody moves by surprise.
 *  - IPv6 is an extra entry for the same endpoint, never a separate assignment.
 *  - an L7 (CDN-fronted) edge is ONE hostname: it is the address, the SNI and
 *    the HTTP Host header at once, so the profile's server names play no part
 *    in its assignment and it never carries an IPv6 entry.
 */

import { hostTargetFor } from './layers';
import { bandsOf, type LatencyBand } from './latency';
import { inAudience } from './audience';
import { markIn, orderFor, type PreferenceMark } from './sni/preferences';
import type { EdgeLayer } from './providers/capabilities';
import {
  formatSupported,
  protocolUsesSni,
  type ListenerProto,
  type RenderFormat,
} from './protocols';
import type { MatchRule } from './registration';

/** Name-selection PRF versions a listener can opt into (absent = legacy modulus). */
export type SniPickVersion = 'hrw1';

/** Edge-selection versions an origin can opt into (absent = the legacy modulus walk). */
export type EdgePickVersion = 'hrw1';

export interface AssignableSni {
  sni: string;
  status: 'active' | 'retired';
  /** Curated countries where this name is KNOWN blocked: never offered there. */
  blockedIn?: string[];
  /** Curated countries where this name is proven to work. */
  provenIn?: string[];
  /**
   * Curated countries where an allowlist that prefers its names holds this one
   * (docs/edges.md "Names on a country's allowlist"): offered there after the
   * proven names and before the ones nobody judged.
   */
  listedIn?: string[];
  /**
   * Where an operator ranked this name (docs/edges.md "Names for the member's
   * country"): a curated country or `*` (Everywhere), with the band its rank
   * falls in. Ranked names come before every tier, band by band.
   */
  preferredIn?: PreferenceMark[];
  retiredAt?: number;
  drainUntil?: number;
}

export interface PublishedEdge {
  edgeId: string;
  poolIndex: number;
  provider: string;
  /** The provisioning account (absent for an edge without one). */
  accountId?: string;
  /**
   * `<provider>:<placeKey>`, the edge's location (absent = unknown). The backup
   * avoids the primary's provider first, then its location (admin-only: never
   * rendered into a member body).
   */
  locationKey?: string;
  listenerId: string;
  listenerKey: string;
  /** How the renderer finds this listener's template entry in a body. */
  matchRule: MatchRule;
  /** What the listener speaks: SNI-presenting ones select a name per connection, `none` security rewrites address/port only. */
  proto: ListenerProto;
  edgePort: number;
  /** Absent = `l4` (rows written before edges could be L7 fronts). */
  layer?: EdgeLayer;
  /** L4: IP literals. L7: the fronted hostname members connect to. */
  addresses: { v4?: string; v6?: string; hostname?: string };
  /**
   * L4 only: where members are told this address is (`edgeLocations.memberPlace`:
   * the place name and country an operator gave its location for members,
   * src/shared/entryNames.ts). Absent = the location has none (`via relay A`).
   * Never the provider's own region name.
   */
  memberPlace?: { name?: string; country?: string };
  /**
   * L4 only: the address's NAME (convex/edgeNames.ts), when names for
   * addresses are on and the name is in use. A subscription body dials it
   * instead of the IP literals (lib/edges/render.ts); absent = the IPs.
   */
  addressName?: string;
  /** Empty for a listener that presents no name. */
  serverNames: AssignableSni[];
  /** How one name is chosen from `serverNames`. Absent = the legacy modulus PRF. */
  sniPick?: SniPickVersion;
  /**
   * L7 only: when the front's proof expires. A body that hands this front out
   * is only good until then (`validUntil` of the render); absent for L4.
   */
  proofExpiresAt?: number;
  /**
   * Checked countries where this edge is EFFECTIVELY proven / blocked
   * (`edges.countryState`, entries past their `until` already dropped). Read
   * only when the assignment is given an `edgeCountry` (delivery by country).
   */
  provenIn?: string[];
  blockedIn?: string[];
  /**
   * Checked countries where this edge is blocked over IPv4 (a subset of
   * `blockedIn`) but its own IPv6 path is PROVEN to work there
   * (`edges.countryState.byCountry[].v6Works`; docs/edges.md "Served over
   * IPv6"). Where the render can emit IPv6, a member there gets it as a
   * working address (`edgeTier`), IPv6 first and IPv4 kept behind it as the
   * fallback (`AssignedEndpoint.v6Lead`). Read only with an `edgeCountry`.
   */
  v6ProvenIn?: string[];
  /**
   * The countries the operator meant the edge's LOCATION for
   * (`edgeLocations.forCountries`, docs/edges.md "Locations meant for a
   * country"). Read only when the assignment is given an `edgeCountry`: a
   * member there ranks these edges first among those not blocked there.
   * Absent = meant for no country in particular.
   */
  meantFor?: string[];
  /**
   * `trusted`: handed only to trusted members (lib/edges/lanes.ts); absent =
   * open. Read only when the assignment is given a `memberLane`.
   */
  lane?: 'trusted';
  /**
   * The countries this address may be handed to (`edges.audience`,
   * lib/edges/audience.ts): only a member whose `edgeCountry` is one of them
   * gets it; anyone else (no country at all included) never does. It keeps its
   * position, as a trusted address does for an open member. Absent = everyone.
   */
  audience?: string[];
  /**
   * False when the edge is published but must not be selected (listener retired,
   * undeployed or disabled, no codec for the body, no template entry). It still occupies its pool index so the
   * modulus does not shift the other subscribers. Absent = eligible.
   */
  eligible?: boolean;
}

export interface AssignedEndpoint {
  role: 'primary' | 'backup';
  edge: PublishedEdge;
  /** The selected server name; null for a slot whose protocol carries none. */
  sni: string | null;
  /**
   * The HTTP Host header the renderer must write (null = the protocol carries
   * none, leave the template's own parameters alone). Comes from the same
   * `hostTargetFor` tuple the backend Host flip writes, so a render and a flip
   * can never disagree.
   */
  hostHeader: string | null;
  /**
   * Further server names for the SAME endpoint, best first after `sni`: the
   * renderer emits one more entry per name so a member whose first name is
   * blocked still holds working ones. Only ever filled for an L4 listener on
   * the `hrw1` PRF (a ranking is what makes "the next best name" stable), and
   * only asked for a body with an auto group (render.ts `namesInBody`);
   * absent everywhere else.
   */
  alternates?: { sni: string; hostHeader: string | null }[];
  /**
   * The member's country blocks this edge over IPv4 while its IPv6 is proven
   * there (`servedOverV6`): the render puts the IPv6 entry first and keeps the
   * IPv4 behind it as a fallback, never dropped. Only ever set by the tiered
   * walk for a member with an `edgeCountry` on a render that can emit IPv6.
   */
  v6Lead?: true;
}

export interface AssignableOptions {
  /** Whether the current render rule can emit an IPv6-only edge (false → such an edge is not assignable). */
  canEmitV6?: boolean;
}

/**
 * The edge's layer: `layer` when the row carries one, else inferred from the
 * address shape (a hostname is only ever an L7 front's address).
 */
export function edgeLayer(e: Pick<PublishedEdge, 'layer' | 'addresses'>): EdgeLayer {
  return e.layer ?? (e.addresses.hostname ? 'l7' : 'l4');
}

/** The fronted hostname of an L7 edge; null for an L4 edge (or an L7 one still without a hostname). */
export function edgeHostname(e: Pick<PublishedEdge, 'layer' | 'addresses'>): string | null {
  return edgeLayer(e) === 'l7' ? (e.addresses.hostname ?? null) : null;
}

/**
 * An edge can be assigned when it is eligible and it has something to emit: an
 * L7 edge needs its hostname (which is also its only server name, so the
 * profile's names are not consulted); an L4 edge needs an address the render
 * can emit (IPv4 always; IPv6 only when the rule allows it) and, when its
 * protocol presents a name, at least one ACTIVE server name.
 */
export function edgeAssignable(e: PublishedEdge, opts: AssignableOptions = {}): boolean {
  if (e.eligible === false) return false;
  if (edgeLayer(e) === 'l7') return !!e.addresses.hostname;
  const hasAddress = !!e.addresses.v4 || (opts.canEmitV6 !== false && !!e.addresses.v6);
  if (!hasAddress) return false;
  return !protocolUsesSni(e.proto) || e.serverNames.some((s) => s.status === 'active');
}

function sniFor(
  subscriberKey: string,
  edge: PublishedEdge,
  where?: CountryContext,
): { ok: true; sni: string | null } | { ok: false } {
  // An L7 front terminates TLS on the CDN under its own hostname: that name is
  // the SNI, whatever the profile's (origin-facing) names say.
  const hostname = edgeHostname(edge);
  if (hostname) return { ok: true, sni: hostname };
  if (!protocolUsesSni(edge.proto)) return { ok: true, sni: null };
  const sni = pickSni(subscriberKey, edge.edgeId, edge.serverNames, edge.sniPick, where);
  return sni ? { ok: true, sni } : { ok: false };
}

/**
 * The backup's first name. On `hrw1` it is the best-ranked name the primary
 * does not already carry (falling back to the plain pick when every name is
 * taken); everywhere else it is exactly `sniFor`, so legacy output is unchanged.
 */
function backupSniFor(
  subscriberKey: string,
  edge: PublishedEdge,
  taken: ReadonlySet<string>,
  where?: CountryContext,
): { ok: true; sni: string | null } | { ok: false } {
  const plain = sniFor(subscriberKey, edge, where);
  if (!plain.ok || plain.sni === null) return plain;
  if (edge.sniPick !== 'hrw1' || edgeHostname(edge) || taken.size === 0) return plain;
  const fresh = preferUntaken(
    rankSniHrwTiered(subscriberKey, edge.edgeId, edge.serverNames, where),
    taken,
  )[0];
  return { ok: true, sni: fresh ?? plain.sni };
}

/**
 * Ranked names with the ones in `taken` after the others OF THE SAME TIER:
 * an endpoint spreads over names its sibling does not carry, but a name
 * proven where the member is still beats one nobody judged there (a member in
 * a country with three proven names on the primary keeps proven names on the
 * backup too). Without a country every name is in one tier, so this is plain
 * "untaken first". Stable: the rendezvous order holds inside each group.
 */
function preferUntaken(
  ranked: readonly { sni: string; tier: number }[],
  taken: ReadonlySet<string>,
): string[] {
  return [...ranked]
    .sort((a, b) => a.tier - b.tier || Number(taken.has(a.sni)) - Number(taken.has(b.sni)))
    .map((x) => x.sni);
}

/**
 * The Host header for (edge, selected name), from the shared tuple. Assignment
 * is address-family agnostic (the render expands one endpoint into a v4 and a
 * v6 entry), so an L4 edge with only a v6 literal feeds that literal in: the
 * tuple's `host` never depends on which literal was used.
 */
function hostHeaderFor(edge: PublishedEdge, sni: string | null): string | null {
  return (
    hostTargetFor(
      {
        layer: edgeLayer(edge),
        addresses: {
          v4: edge.addresses.v4 ?? edge.addresses.v6,
          hostname: edge.addresses.hostname,
        },
        edgePort: edge.edgePort,
      },
      edge.proto,
      sni,
    )?.host ?? null
  );
}

function endpointFor(
  role: 'primary' | 'backup',
  edge: PublishedEdge,
  sni: string | null,
  alternateNames: readonly string[] = [],
): AssignedEndpoint {
  const alternates = alternateNames.map((n) => ({ sni: n, hostHeader: hostHeaderFor(edge, n) }));
  return {
    role,
    edge,
    sni,
    hostHeader: hostHeaderFor(edge, sni),
    ...(alternates.length > 0 ? { alternates } : {}),
  };
}

/**
 * The names one endpoint carries: `[first, ...alternates]`, at most `want`.
 * More than one only for an L4, name-presenting listener on `hrw1`; `avoid`
 * (the primary's names) is honoured for the backup while enough names remain,
 * so a member's entries spread over as many distinct names as the list allows.
 */
function namesFor(
  subscriberKey: string,
  edge: PublishedEdge,
  first: string | null,
  want: number,
  avoid: ReadonlySet<string> = new Set(),
  where?: CountryContext,
): string[] {
  if (first === null || want <= 1) return [];
  if (edge.sniPick !== 'hrw1' || edgeHostname(edge) || !protocolUsesSni(edge.proto)) return [];
  const ranked = rankSniHrwTiered(subscriberKey, edge.edgeId, edge.serverNames, where).filter(
    (n) => n.sni !== first,
  );
  return preferUntaken(ranked, avoid).slice(0, want - 1);
}

export interface Assignment {
  primary: AssignedEndpoint | null;
  backup: AssignedEndpoint | null;
  /**
   * With an `edgeCountry`: the tier each endpoint was picked from in that
   * country (0 proven, 1 not known, 2 blocked). Absent without one.
   */
  primaryTier?: EdgeTier;
  backupTier?: EdgeTier;
  /**
   * With an `edgeCountry`: the endpoint's location is meant for that country
   * (`PublishedEdge.meantFor`). Absent when it is not, and without one.
   */
  primaryMeantFor?: true;
  backupMeantFor?: true;
  /**
   * With an `edgeCountry` and `pathMs`: the latency band each endpoint was
   * picked from (0 near, 1 medium, 2 far; lib/edges/latency.ts). Absent otherwise.
   */
  primaryBand?: LatencyBand;
  backupBand?: LatencyBand;
}

/**
 * 0 = proven in the country, 1 = nothing known (or blocked over IPv4 but served
 * over IPv6, `servedOverV6`), 2 = blocked there.
 */
export type EdgeTier = 0 | 1 | 2;

type TierInput = Pick<PublishedEdge, 'provenIn' | 'blockedIn'> &
  Partial<Pick<PublishedEdge, 'v6ProvenIn' | 'addresses' | 'layer'>>;

/**
 * An L4 edge blocked in `country` over IPv4 whose IPv6 is proven there, on a
 * render that can emit IPv6: a member there can still use it, IPv6 first.
 * Never on a render without IPv6 (the member would only hold the blocked IPv4)
 * and never for an L7 front (one hostname, no family of its own).
 */
export function servedOverV6(e: TierInput, country: string, canEmitV6: boolean): boolean {
  return (
    canEmitV6 &&
    (e.layer ?? (e.addresses?.hostname ? 'l7' : 'l4')) === 'l4' &&
    !!e.addresses?.v4 &&
    !!e.addresses?.v6 &&
    (e.blockedIn ?? []).includes(country) &&
    (e.v6ProvenIn ?? []).includes(country)
  );
}

/**
 * An edge's tier in one country (its effective per-country state). An edge
 * blocked there but served over IPv6 (`servedOverV6`, only when the caller
 * says the render can emit IPv6) is a working one, ranked with the ones
 * nothing is known about: it works for a member whose network has IPv6, and
 * many networks there have none, so it never outranks an address proven over
 * IPv4. Without `canEmitV6` the tier is the IPv4 one, as ever.
 */
export function edgeTier(
  e: TierInput,
  country: string,
  opts: { canEmitV6?: boolean } = {},
): EdgeTier {
  if ((e.blockedIn ?? []).includes(country))
    return servedOverV6(e, country, opts.canEmitV6 === true) ? 1 : 2;
  return (e.provenIn ?? []).includes(country) ? 0 : 1;
}

/** FNV-1a 32-bit (matches nodePinning's; small and synchronous). */
export function fnv1a32(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

/** First 8 hex chars of the subscriber key as a uint32 (the pool-index seed). */
export function poolSeed(subscriberKey: string): number {
  const n = parseInt(subscriberKey.slice(0, 8), 16);
  return Number.isFinite(n) ? n >>> 0 : fnv1a32(subscriberKey);
}

/**
 * The murmur3 finaliser. FNV-1a mixes its last input bytes into the high bits
 * through a single multiply, and edge ids share long prefixes, so the raw
 * hashes of one subscriber's edges are correlated; a rendezvous ranking
 * compares whole scores, so they are mixed first.
 */
export function mix32(h: number): number {
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}

/** `hrw1`: one edge's score for one subscriber (higher ranks first). */
export function edgeScore(subscriberKey: string, edgeId: string): number {
  return mix32(fnv1a32(`${subscriberKey}:edge:${edgeId}`));
}

/**
 * The positions of `pool` in the order the primary is looked for: legacy, from
 * the seeded index forward (wrapping); `hrw1`, best score first (ties on the
 * id, so the order is total).
 */
function primaryOrder(
  subscriberKey: string,
  pool: readonly PublishedEdge[],
  pick?: EdgePickVersion,
): number[] {
  if (pick === 'hrw1') return rankedPositions(subscriberKey, pool);
  const start = poolSeed(subscriberKey) % pool.length;
  return pool.map((_, step) => (start + step) % pool.length);
}

/**
 * The positions other than the primary's, in the order the backup is looked
 * for (its last tie-break): legacy, forward from the primary (wrapping);
 * `hrw1`, the ranking without the primary.
 */
function backupOrder(
  subscriberKey: string,
  pool: readonly PublishedEdge[],
  pIdx: number,
  pick?: EdgePickVersion,
): number[] {
  if (pick === 'hrw1') return rankedPositions(subscriberKey, pool).filter((i) => i !== pIdx);
  return pool.slice(1).map((_, k) => (pIdx + k + 1) % pool.length);
}

function rankedPositions(subscriberKey: string, pool: readonly PublishedEdge[]): number[] {
  const scored = pool.map((e, i) => ({ i, id: e.edgeId, s: edgeScore(subscriberKey, e.edgeId) }));
  scored.sort((a, b) => b.s - a.s || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return scored.map((x) => x.i);
}

/**
 * Pick one SNI for (subscriber, edge): the PRF index over the FULL list keeps
 * everyone else stable when a name is retired; a retired pick re-hashes over
 * the active set. Null when no name is active (the edge is then not
 * assignable — a retired name is never handed out, drain or not).
 */
export function pickSni(
  subscriberKey: string,
  edgeId: string,
  serverNames: readonly AssignableSni[],
  version?: SniPickVersion,
  where?: CountryContext,
): string | null {
  if (version === 'hrw1') return rankSniHrw(subscriberKey, edgeId, serverNames, where)[0] ?? null;
  if (serverNames.length === 0) return null;
  const pick = serverNames[fnv1a32(`${subscriberKey}:${edgeId}`) % serverNames.length];
  if (pick.status === 'active') return pick.sni;
  const active = serverNames.filter((s) => s.status === 'active');
  if (active.length === 0) return null;
  return active[fnv1a32(`${subscriberKey}:${edgeId}:active`) % active.length].sni;
}

/**
 * Where the member is, for name selection. `country` is the member's country,
 * or null when it is unknown or there is no request to infer it from (a
 * mirror). Names are judged per country only in a CURATED one (a place where
 * names are known to be blocked selectively, `nameCountry`): any other country
 * gets the universal pool, exactly as no country does. (A stored country off
 * the list exists only while latency ordering is on, lib/memberCountry.ts.)
 */
export interface CountryContext {
  country: string | null;
  curated: readonly string[];
}

/** The member's country as name selection sees it: a curated one, else none. */
export function nameCountry(where: CountryContext): string | null {
  return where.country && where.curated.includes(where.country) ? where.country : null;
}

/**
 * A name's tier where the member is: lower is offered first, null = never.
 *
 *  - in a curated country: a name blocked THERE is never offered; names proven
 *    there are 0, names on an allowlist there that prefers its names 1, names
 *    nobody has judged there 2 (a list is weaker than a judgement, so it never
 *    ranks with proven and never lifts a blocked name);
 *  - anywhere else, or with no country at all (a mirror too): the UNIVERSAL
 *    pool, names not blocked in ANY curated country (0). A name blocked
 *    somewhere is the last resort, by how many curated countries block it
 *    (the tier is that count), offered only on an edge with no universal name
 *    (`rankSniHrwTiered`): the member may be in none of those countries, so it
 *    beats handing out nothing, and it is never offered beside a universal one.
 */
export function countryTier(s: AssignableSni, where?: CountryContext): number | null {
  if (!where) return 0;
  const blocked = s.blockedIn ?? [];
  const country = nameCountry(where);
  if (country) {
    if (blocked.includes(country)) return null;
    if ((s.provenIn ?? []).includes(country)) return 0;
    return (s.listedIn ?? []).includes(country) ? 1 : 2;
  }
  return new Set(blocked.filter((c) => where.curated.includes(c))).size;
}

/**
 * Whether the edge has a name for the universal pool: true unless the member
 * has no country, the listener is on `hrw1` and presents names, and every
 * active name is blocked in some curated country. An edge without one is
 * handed to such a member only when no edge has one.
 */
function universalNameOn(e: PublishedEdge, where?: CountryContext): boolean {
  if (!where || nameCountry(where)) return true;
  if (e.sniPick !== 'hrw1' || edgeHostname(e) || !protocolUsesSni(e.proto)) return true;
  return e.serverNames.some((n) => n.status === 'active' && countryTier(n, where) === 0);
}

/**
 * `hrw1`: the ACTIVE names ranked for (subscriber, edge) by rendezvous hashing,
 * best first. Each name's score depends only on (subscriber, edge, that name),
 * never on the list's length or order, which is what makes it stable: a new
 * name changes a subscriber's ranking only where it outscores their current
 * names, and a retired name simply drops out of everyone's ranking. Ties (a
 * 32-bit score can collide) break on the name so the order is total.
 */
export function rankSniHrw(
  subscriberKey: string,
  edgeId: string,
  serverNames: readonly AssignableSni[],
  where?: CountryContext,
): string[] {
  return rankSniHrwTiered(subscriberKey, edgeId, serverNames, where).map((x) => x.sni);
}

/** Groups of unranked names start here, after every band of ranked ones. */
const UNRANKED_GROUP = 1_000_000;

/**
 * `rankSniHrw` with each name's GROUP: an operator's ranked names first, one
 * group per band (`band`), then the unranked ones by country tier
 * (`UNRANKED_GROUP + countryTier`). A sibling endpoint spreads over untaken
 * names inside a group (`preferUntaken`), never across one.
 */
export function rankSniHrwTiered(
  subscriberKey: string,
  edgeId: string,
  serverNames: readonly AssignableSni[],
  where?: CountryContext,
): { sni: string; tier: number }[] {
  const scored: { sni: string; score: number; tier: number; s: AssignableSni }[] = [];
  const seen = new Set<string>();
  for (const s of serverNames) {
    if (s.status !== 'active' || seen.has(s.sni)) continue;
    const tier = countryTier(s, where);
    if (tier === null) continue;
    seen.add(s.sni);
    scored.push({ sni: s.sni, score: fnv1a32(`${subscriberKey}:${edgeId}:${s.sni}`), tier, s });
  }
  // Without a country, a name blocked somewhere is the last resort: offered
  // only when the edge has no universal name at all, never beside one.
  const lastResort = !!where && !nameCountry(where) && scored.some((x) => x.tier === 0);
  const usable = scored.filter((x) => !lastResort || x.tier === 0);
  // The operator's order for this endpoint: the member's country's when it
  // ranks a name usable here, else Everywhere's (lib/edges/sni/preferences.ts).
  // Absent `where` (no country logic at all) there is none.
  const order = where
    ? orderFor(
        usable.map((x) => x.s),
        nameCountry(where),
      )
    : null;
  const ranked = usable.map((x) => {
    const mark = order ? markIn(x.s.preferredIn, order) : undefined;
    return { ...x, group: mark ? mark.band : UNRANKED_GROUP + x.tier };
  });
  // Lower groups first, each in its own rendezvous order: a member holds the
  // operator's best band while it has names here, then proven names while
  // enough exist, and the ranking inside a group is as stable as ever.
  ranked.sort(
    (a, b) =>
      a.group - b.group || b.score - a.score || (a.sni < b.sni ? -1 : a.sni > b.sni ? 1 : 0),
  );
  return ranked.map((x) => ({ sni: x.sni, tier: x.group }));
}

export interface AssignOptions {
  now: number;
  preferDistinctProviders: boolean;
  includeBackup: boolean;
  /** Whether the render can emit IPv6 (default true). An IPv6-only edge is skipped otherwise. */
  canEmitV6?: boolean;
  /** Server names on the primary endpoint (default 1). See `AssignedEndpoint.alternates`. */
  namesPerEndpoint?: number;
  /** Server names on the backup endpoint (default 1). */
  backupNames?: number;
  /** Where the member is, for listeners on `hrw1`. Absent = no country logic at all. */
  where?: CountryContext;
  /**
   * Delivery by country (docs/edges.md "Delivery by country"): the member's
   * STORED country when steering applies to them. Edges proven there come
   * first, edges blocked there only when nothing else is assignable. Absent or
   * null = exactly the assignment without it.
   */
  edgeCountry?: string | null;
  /**
   * Proven edges needed before tier 0 is exclusive (default 1): with fewer,
   * proven and not-known edges share the first tier.
   */
  minProvenForExclusive?: number;
  /**
   * Latency over the whole path (docs/edges.md "Latency over the whole path"),
   * read only with an `edgeCountry`: each edge's path from the member's country
   * through it to the node, in ms (lib/edges/latency.ts `pathFigure`). Inside
   * "not blocked there", the lane and meant for, nearer bands come before the
   * tier. An edge without an entry ranks with the nearest. Absent = no bands.
   */
  pathMs?: ReadonlyMap<string, number>;
  /**
   * Without an `edgeCountry`: edges blocked in ANY of these countries go last
   * (a mirror without the member's own choice: it exists for exactly the
   * people who are blocked, and no member data shapes it). Absent = none.
   */
  avoidBlockedIn?: readonly string[];
  /** How the origin walks its pool (`relays.edgePick`). Absent = the legacy modulus walk. */
  edgePick?: EdgePickVersion;
  /**
   * The member's lane, on a node with lanes on (docs/edges.md "Address
   * enumeration"). `open`: a trusted address is never handed out, whatever
   * else is left. `trusted`: trusted addresses first, an open one only where
   * every trusted one is blocked in the member's country or cannot be emitted
   * (and as the backup when no other trusted one is left). Absent = no lanes.
   */
  memberLane?: 'open' | 'trusted';
  /**
   * With an `edgeCountry`: that country is cut over to its own addresses on
   * this node (docs/edges.md "A country on its own addresses"). Inside "not
   * blocked there", an address made for it (`audience` names it) comes first,
   * for the primary and for the backup, before the lane; a shared one is
   * handed only where none of its own is left. Absent = no cutover.
   */
  ownPool?: boolean;
  /**
   * @deprecated No longer consulted: a retired server name is never selected,
   * whoever held it. Kept so existing callers type-check; remove at will.
   */
  subscriberLastContentAt?: number | null;
}

/**
 * Whether the edge is assignable for this member at all: its own rules
 * (`edgeAssignable`), and, for an `hrw1` name-presenting listener with a
 * country context, at least one name usable there.
 */
function assignableFor(
  subscriberKey: string,
  e: PublishedEdge,
  opts: Pick<AssignOptions, 'canEmitV6' | 'where'>,
): boolean {
  return (
    edgeAssignable(e, { canEmitV6: opts.canEmitV6 }) &&
    (!opts.where ||
      e.sniPick !== 'hrw1' ||
      !!edgeHostname(e) ||
      !protocolUsesSni(e.proto) ||
      rankSniHrw(subscriberKey, e.edgeId, e.serverNames, opts.where).length > 0)
  );
}

/**
 * Assign primary (+ backup) over the published edges. Legacy: the seed
 * indexes the FULL pool (assignable or not) and walks forward to the first
 * assignable edge, so a single edge turning ineligible moves only its own
 * subscribers; `hrw1` walks every edge best score first. The backup is the
 * next assignable edge after the primary in the walk, preferring a different
 * provider.
 *
 * With an `edgeCountry` the walk is by TIER (`edgeTier`): the primary is the
 * first assignable edge in the walk whose tier is the best any
 * assignable edge has (blocked only when nothing else is left), so a member
 * moves only when a tier changes and the modulus spread holds inside a tier;
 * the backup prefers, in order: not blocked, another provider, the better
 * tier, another location, the walk order, and is left out when every
 * candidate is blocked there while the primary is not. Inside "not blocked
 * there", an edge whose location is meant for the member's country
 * (`meantFor`) comes before the tier, for the primary and, after another
 * provider, for the backup.
 */
export function assignEndpoints(
  subscriberKey: string,
  published: readonly PublishedEdge[],
  opts: AssignOptions,
): Assignment {
  // An open member is never handed a trusted address, nor anyone an address
  // whose audience leaves out their country (fail closed: no country, none):
  // it stays in the walk (its position holds) but is not assignable for them.
  const country = opts.edgeCountry ?? null;
  const pool = [...published]
    .sort((a, b) => a.poolIndex - b.poolIndex)
    .map((e) =>
      (opts.memberLane === 'open' && e.lane === 'trusted') || !inAudience(e.audience, country)
        ? { ...e, eligible: false }
        : e,
    );
  if (pool.length === 0) return { primary: null, backup: null };
  // A trusted member walks the trusted lane first (`assignByTier`'s lane rank).
  const laneRank =
    opts.memberLane === 'trusted'
      ? (e: PublishedEdge): 0 | 1 => (e.lane === 'trusted' ? 0 : 1)
      : undefined;
  if (opts.edgeCountry) {
    // Where IPv4 is blocked but IPv6 works there, the edge still works for the
    // member on a render that can emit IPv6: IPv6 first, IPv4 behind it.
    const country = opts.edgeCountry;
    const canEmitV6 = opts.canEmitV6 !== false;
    return leadWithV6(
      assignByTier(subscriberKey, pool, opts, (e) => edgeTier(e, country, { canEmitV6 }), {
        dropBlockedBackup: true,
        laneRank,
      }),
      country,
      canEmitV6,
    );
  }
  if (opts.avoidBlockedIn && opts.avoidBlockedIn.length > 0) {
    const avoid = opts.avoidBlockedIn;
    return assignByTier(
      subscriberKey,
      pool,
      opts,
      (e) => ((e.blockedIn ?? []).some((c) => avoid.includes(c)) ? 2 : 1),
      { dropBlockedBackup: false, laneRank },
    );
  }
  if (laneRank)
    return assignByTier(subscriberKey, pool, opts, () => 1, {
      dropBlockedBackup: false,
      laneRank,
    });
  // An edge every one of whose names is excluded for this member's country is
  // not assignable FOR THEM: the walk moves on to the next edge. Without a
  // country, an edge with no universal name stays out while any edge has one,
  // the backup included, and is the last resort only when none has one
  // (`lastResortOnly`).
  const assignable = lastResortOnly(
    pool.map((e) => assignableFor(subscriberKey, e, opts)),
    pool,
    opts.where,
  );
  // The first assignable edge in the walk order (legacy: forward, wrapping,
  // from the seeded index; `hrw1`: best score first).
  const pIdx = primaryOrder(subscriberKey, pool, opts.edgePick).find((i) => assignable[i]) ?? -1;
  if (pIdx < 0) return { primary: null, backup: null };
  const primaryEdge = pool[pIdx];
  if (!opts.includeBackup) return endpointsFor(subscriberKey, primaryEdge, null, opts);
  // Backup: the next assignable edge after the primary in the walk, away from
  // the primary's failure domain: another provider first, then another
  // location (a missing key counts as unknown, never as "different").
  const ordered = backupOrder(subscriberKey, pool, pIdx, opts.edgePick)
    .filter((i) => assignable[i])
    .map((i) => pool[i]!);
  const backupEdge =
    ordered.length === 0
      ? null
      : ((opts.preferDistinctProviders
          ? (ordered.find((e) => e.provider !== primaryEdge.provider) ??
            ordered.find((e) => differentLocation(e, primaryEdge)))
          : undefined) ?? ordered[0]);
  return endpointsFor(subscriberKey, primaryEdge, backupEdge, opts);
}

/**
 * Mark each endpoint served over IPv6 in `country` (`servedOverV6`) as led by
 * its IPv6 (`v6Lead`). What the tiered walk does for a member with a country,
 * and what a REPLAY of a stored snapshot (account labels) does with the
 * snapshot's country, so the replay lists the entries in the body's order.
 */
export function leadWithV6<T extends Pick<Assignment, 'primary' | 'backup'>>(
  a: T,
  country: string | null,
  canEmitV6: boolean,
): T {
  if (!country) return a;
  const lead = (ep: AssignedEndpoint | null): AssignedEndpoint | null =>
    ep && servedOverV6(ep.edge, country, canEmitV6) ? { ...ep, v6Lead: true } : ep;
  return { ...a, primary: lead(a.primary), backup: lead(a.backup) };
}

/**
 * Which edges a member may be handed, from which are assignable at all: with
 * no country, only those with a universal name while any has one; every
 * assignable one (the last resort) when none has one. Unchanged otherwise.
 */
function lastResortOnly(
  assignable: readonly boolean[],
  pool: readonly PublishedEdge[],
  where?: CountryContext,
): boolean[] {
  const universal = assignable.map((ok, i) => ok && universalNameOn(pool[i]!, where));
  return universal.some(Boolean) ? universal : [...assignable];
}

/** Two known, different locations (a missing key counts as unknown, never as "different"). */
function differentLocation(a: PublishedEdge, b: PublishedEdge): boolean {
  return !!a.locationKey && !!b.locationKey && a.locationKey !== b.locationKey;
}

/**
 * The tiered walk of `assignEndpoints` (see there); `ownTier` is an edge's tier
 * where the member is. `dropBlockedBackup`: the member's own country is known,
 * so a backup blocked THERE behind a primary that is not adds nothing but an
 * address that fails; it is left out. A mirror without the member's choice
 * keeps it (its reader may be anywhere). `laneRank` (a trusted member on a
 * node with lanes): inside "not blocked there", trusted addresses (0) before
 * open ones (1), then the tier; the backup prefers the trusted lane before
 * another provider. Without it every edge ranks 0 and nothing changes.
 *
 * Meant for (`meantFor`, only with an `edgeCountry`): inside "not blocked
 * there" and the lane, an edge whose location is meant for the member's
 * country (0) before one that is not (1), then the tier. With no such edge
 * every edge ranks 1 and nothing changes, the exclusivity floor included.
 *
 * Latency (`pathMs`, only with an `edgeCountry`): after meant for, the band of
 * the edge's whole path (0 near, 1 medium, 2 far, against the best path among
 * the assignable edges not blocked there), then the tier. Without figures
 * every edge is near and nothing changes.
 */
function assignByTier(
  subscriberKey: string,
  pool: readonly PublishedEdge[],
  opts: AssignOptions,
  ownTier: (e: PublishedEdge) => EdgeTier,
  rule: { dropBlockedBackup: boolean; laneRank?: (e: PublishedEdge) => 0 | 1 },
): Assignment {
  const assignable = lastResortOnly(
    pool.map((e) => assignableFor(subscriberKey, e, opts)),
    pool,
    opts.where,
  );
  const country = opts.edgeCountry ?? null;
  const meant = pool.map((e) => (country && (e.meantFor ?? []).includes(country) ? 0 : 1));
  const open = pool.map((e, i) => assignable[i]! && ownTier(e) !== 2);
  const paths = country && opts.pathMs ? opts.pathMs : null;
  const bands: LatencyBand[] = paths
    ? bandsOf(
        pool.map((e) => paths.get(e.edgeId)),
        open,
      )
    : pool.map(() => 0);
  // Meant for and the band act only through an edge they would put first. The
  // floor counts the proven edges among those (across lanes, as the floor
  // always has): three proven edges elsewhere must not make one proven
  // meant-for (or near) edge exclusive. With no meant-for edge and no bands,
  // every open edge is in that group and the count is today's.
  const group = (i: number) => 4 * meant[i]! + bands[i]!;
  let top: number | null = null;
  for (let i = 0; i < pool.length; i++)
    if (open[i] && (top === null || group(i) < top)) top = group(i);
  const proven = pool.filter(
    (e, i) => assignable[i] && ownTier(e) === 0 && (top === null || group(i) === top),
  ).length;
  // Fewer proven edges than the exclusivity floor: proven and not-known share tier 1.
  const exclusive = proven >= Math.max(1, opts.minProvenForExclusive ?? 1);
  const tierOf = (e: PublishedEdge): EdgeTier => {
    const t = ownTier(e);
    return t === 0 && !exclusive ? 1 : t;
  };
  const tiers = pool.map(tierOf);
  const lanes = pool.map((e) => rule.laneRank?.(e) ?? 0);
  // A country on its own addresses: theirs (0) before shared ones (1). Without
  // a cutover every edge ranks 0 and nothing changes.
  const shared = pool.map((e) =>
    opts.ownPool && country && !(e.audience ?? []).includes(country) ? 1 : 0,
  );
  // Not blocked there first; inside that, their own, the lane, then meant for,
  // then the band, then the tier. With every edge their own (or none), every
  // lane 0, every edge equally meant and every band near this orders exactly
  // as the tier does.
  const rank = (i: number) =>
    tiers[i] === 2 ? 64 + lanes[i]! : 32 * shared[i]! + 16 * lanes[i]! + 2 * group(i) + tiers[i]!;
  let best: number | null = null;
  for (let i = 0; i < pool.length; i++)
    if (assignable[i] && (best === null || rank(i) < best)) best = rank(i);
  if (best === null) return { primary: null, backup: null };
  const pIdx = primaryOrder(subscriberKey, pool, opts.edgePick).find(
    (i) => assignable[i] && rank(i) === best,
  )!;
  const primaryEdge = pool[pIdx]!;
  const primaryTier = ownTier(primaryEdge);
  let backupEdge: PublishedEdge | null = null;
  if (opts.includeBackup) {
    const candidates: Array<{ e: PublishedEdge; key: number[] }> = [];
    const order = backupOrder(subscriberKey, pool, pIdx, opts.edgePick);
    for (let k = 0; k < order.length; k++) {
      const i = order[k]!;
      // The walk position is the last tie-break (legacy: the distance from the primary).
      const step = k + 1;
      if (!assignable[i]) continue;
      const e = pool[i]!;
      const distinct = opts.preferDistinctProviders;
      candidates.push({
        e,
        key: [
          tiers[i] === 2 ? 1 : 0,
          shared[i]!,
          lanes[i]!,
          distinct && e.provider === primaryEdge.provider ? 1 : 0,
          // Meant for and the band count only among the edges not blocked there.
          tiers[i] === 2 ? 1 : meant[i]!,
          tiers[i] === 2 ? 0 : bands[i]!,
          tiers[i]!,
          distinct && !differentLocation(e, primaryEdge) ? 1 : 0,
          step,
        ],
      });
    }
    candidates.sort((a, b) => {
      for (let k = 0; k < a.key.length; k++)
        if (a.key[k] !== b.key[k]) return a.key[k]! - b.key[k]!;
      return 0;
    });
    backupEdge = candidates[0]?.e ?? null;
    // Blocked ones sort last, so a blocked first candidate means every one is.
    if (backupEdge && rule.dropBlockedBackup && primaryTier < 2 && ownTier(backupEdge) === 2)
      backupEdge = null;
  }
  const out = endpointsFor(subscriberKey, primaryEdge, backupEdge, opts);
  const meantHere = (e: PublishedEdge) => !!country && (e.meantFor ?? []).includes(country);
  const bandHere = (e: PublishedEdge) => bands[pool.indexOf(e)] ?? 0;
  return {
    ...out,
    ...(out.primary ? { primaryTier } : {}),
    ...(out.backup ? { backupTier: ownTier(out.backup.edge) } : {}),
    ...(out.primary && meantHere(out.primary.edge) ? { primaryMeantFor: true as const } : {}),
    ...(out.backup && meantHere(out.backup.edge) ? { backupMeantFor: true as const } : {}),
    ...(paths && out.primary ? { primaryBand: bandHere(out.primary.edge) } : {}),
    ...(paths && out.backup ? { backupBand: bandHere(out.backup.edge) } : {}),
  };
}

/**
 * The endpoints for an already chosen primary (and backup): the names, the
 * alternates and the Host headers, exactly as the assignment makes them. Also
 * what a REPLAY of a stored snapshot uses (the account labels, report
 * attribution): the snapshot's roles are taken as they were, never re-derived
 * from a seed over the two edges.
 */
export function endpointsFor(
  subscriberKey: string,
  primaryEdge: PublishedEdge,
  backupEdge: PublishedEdge | null,
  opts: Pick<AssignOptions, 'where' | 'namesPerEndpoint' | 'backupNames'>,
): Assignment {
  const primarySni = sniFor(subscriberKey, primaryEdge, opts.where);
  if (!primarySni.ok) return { primary: null, backup: null };
  const primaryAlts = namesFor(
    subscriberKey,
    primaryEdge,
    primarySni.sni,
    opts.namesPerEndpoint ?? 1,
    undefined,
    opts.where,
  );
  const primary = endpointFor('primary', primaryEdge, primarySni.sni, primaryAlts);
  if (!backupEdge) return { primary, backup: null };
  // The backup's names avoid the primary's where the list allows it: two
  // edges sharing a blocked name would fail together.
  const taken = new Set([primarySni.sni, ...primaryAlts].filter((n): n is string => n !== null));
  const backupSni = backupSniFor(subscriberKey, backupEdge, taken, opts.where);
  if (!backupSni.ok) return { primary, backup: null };
  const backupAlts = namesFor(
    subscriberKey,
    backupEdge,
    backupSni.sni,
    opts.backupNames ?? 1,
    taken,
    opts.where,
  );
  return { primary, backup: endpointFor('backup', backupEdge, backupSni.sni, backupAlts) };
}

/** One way a member's body can be built: its format, and whether it may carry IPv6-only edges. */
export interface DeliveryPath {
  format: RenderFormat;
  canEmitV6: boolean;
  /**
   * The rule hands out the BACKUP first (`order: 'backup-first'`, backup on),
   * and with a cap maybe only the backup: the backup is then a member's first
   * address too, so it must not be the blocked edge either.
   */
  backupFirst?: boolean;
}

/**
 * Whether delivery by country PROVABLY keeps `chosen` off the primary of every
 * member in `country` (the detector's `country_scoped` veto, docs/edges.md):
 *
 *  1. the chosen edge is EFFECTIVELY blocked there (tier 2; not known is not
 *     enough: two not-known edges rank equally and some members would still
 *     get the suspected one);
 *  2. on every delivery path the chosen edge serves (its listener, each body
 *     format with a codec for it, each IPv6 allowance the render rules
 *     produce), a DISTINCT edge that is not blocked there is assignable on that
 *     same path: same listener, a codec for the format, an address the path
 *     can emit, and, for an `hrw1` name-presenting listener, a name usable in
 *     that country.
 *
 * The same rules `assignEndpoints` and the pipeline apply, so the two cannot
 * drift: with both true, tier 2 is never the best tier on any of those paths.
 * On a path that hands out the backup first, TWO such edges are needed (the
 * backup is the best one besides the primary, a blocked one last), so the
 * chosen edge is not the backup either. With `universal` (mirrors without the
 * member's choice avoid edges blocked in ANY listed country), the same holds
 * for edges not blocked in any listed country that also carry a universal
 * name: a mirror reader walks those first (`universalNameOn`), so an edge
 * whose names are all blocked somewhere is no way around the chosen one. An
 * edge that serves no path proves nothing (false: no veto).
 *
 * Served over IPv6 (`servedOverV6`): on a path that can emit IPv6, a chosen
 * edge whose IPv6 is proven there is a WORKING address for members there (they
 * are handed its IPv6 first), so that path needs no way around it: it is
 * covered for them (a mirror without the member's choice is not led by IPv6,
 * so the universal clause still holds it to its ways around). The ways around
 * are judged with the same per-path tier, so an address served over IPv6
 * counts as one on a path that can emit IPv6 and never on one that cannot.
 * The global clause (blocked there at all) still reads the IPv4 state: an
 * edge not blocked there is never vetoed.
 */
export function steeringAvoids(
  chosen: PublishedEdge,
  published: readonly PublishedEdge[],
  country: string,
  paths: readonly DeliveryPath[],
  curated: readonly string[],
  opts: { universal?: boolean; lanes?: boolean; minWorking?: number } = {},
): boolean {
  if (edgeTier(chosen, country) !== 2) return false;
  // With lanes, an open member can only be steered onto another open address;
  // a trusted member may take either lane (a blocked trusted address ranks
  // below any open one that is not blocked there).
  const laneOk = (e: PublishedEdge) =>
    !opts.lanes || chosen.lane === 'trusted' || e.lane !== 'trusted';
  const where: CountryContext = { country, curated };
  const usableThere = (e: PublishedEdge) =>
    e.sniPick !== 'hrw1' ||
    !!edgeHostname(e) ||
    !protocolUsesSni(e.proto) ||
    e.serverNames.some((n) => n.status === 'active' && countryTier(n, where) !== null);
  // A way around is an address a member there may be handed (its audience, if any, holds the country).
  const on = (e: PublishedEdge, p: DeliveryPath) =>
    edgeAssignable(e, { canEmitV6: p.canEmitV6 }) &&
    e.listenerKey === chosen.listenerKey &&
    formatSupported(e.proto, p.format) &&
    usableThere(e) &&
    inAudience(e.audience, country);
  const served = paths.filter((p) => on(chosen, p));
  if (served.length === 0) return false;
  const blockedAnywhere = (e: PublishedEdge) =>
    (e.blockedIn ?? []).some((c) => curated.includes(c));
  const nowhere: CountryContext = { country: null, curated };
  return served.every((p) => {
    const need = p.backupFirst ? 2 : 1;
    const others = published.filter((e) => e.edgeId !== chosen.edgeId && on(e, p) && laneOk(e));
    // Members there are handed its working IPv6 first on this path: no way
    // around it is needed for them (a mirror without a choice still is).
    const steeredOk =
      servedOverV6(chosen, country, p.canEmitV6) ||
      others.filter((e) => edgeTier(e, country, { canEmitV6: p.canEmitV6 }) < 2).length >=
        Math.max(need, opts.minWorking ?? 1);
    if (!steeredOk) return false;
    // Mirrors without a choice never carry a contained address: for one, the
    // universal clause has nothing to prove, and none is ever a way around.
    return (
      !opts.universal ||
      !!chosen.audience?.length ||
      others.filter(
        (e) => !e.audience?.length && !blockedAnywhere(e) && universalNameOn(e, nowhere),
      ).length >= need
    );
  });
}
