/**
 * The egress block FCP owns in an Xray config (docs/servers.md "Egress
 * routes"): a freedom outbound that dials through the node's local WARP
 * proxy (`sockopt.dialerProxy` to a socks outbound), a blackhole, a leastPing
 * balancer that falls back to the profile's own freedom outbound, a burst
 * observatory watching WARP, and three routing rules scoped to the Freedom
 * transports. Pure: the merge is done on a copy and NEVER touches anything it
 * does not own.
 *
 * Why a freedom outbound in front of the socks one: freedom resolves a
 * hostname target ON THE NODE and refuses a private or loopback result (Xray's
 * default), so a routed name that resolves to 127.0.0.1 can never reach the
 * node's own services through the proxy. The `ip` rule alone only sees
 * targets a client gave as an address (routing resolves nothing under AsIs).
 *
 * Xray matches balancer and observatory selectors by tag PREFIX, so no owned
 * outbound tag starts with another (`fcpwarp`, `fcpsocks`, `fcpdrop`), and a
 * profile carrying any other tag those selectors would catch is refused. A
 * profile that already has a piece under one of our names, while FCP has no
 * record of writing the block there (`owned: false`), is refused too: FCP
 * never adopts, replaces or deletes an operator's own outbound.
 *
 * What the fallback guarantees: Xray runs a burst-observatory cycle every
 * `interval x sampling` (20 s here) and marks an outbound failed after one or
 * two failed cycles, so NEW connections take the freedom outbound within
 * about a minute of WARP failing. An open session, or a dial that fails before
 * then, does not move. Under leastPing WARP is chosen only after a healthy
 * observation, so a node without WARP never sends a site to it at all.
 */
import { canonicalJson } from './digest';
import { orderOwnedBlocks } from './ownedBlocks';

/**
 * The per-name cover-site routers' outbounds (lib/backend/sniRouter.ts): never
 * a fallback for routed sites, and never counted as the profile's own freedom.
 */
const ROUTER_OUT_PREFIX = 'fcpsni-';

export const EGRESS_OUT_WARP = 'fcpwarp';
export const EGRESS_OUT_SOCKS = 'fcpsocks';
export const EGRESS_OUT_DROP = 'fcpdrop';
const OWNED_OUTBOUNDS = [EGRESS_OUT_WARP, EGRESS_OUT_SOCKS, EGRESS_OUT_DROP];
export const EGRESS_BALANCER = 'fcp-egress';
export const EGRESS_RULE_PRIVATE = 'fcp-egress-private';
export const EGRESS_RULE_QUIC = 'fcp-egress-quic';
export const EGRESS_RULE_ROUTE = 'fcp-egress';
const OWNED_RULE_TAGS = [EGRESS_RULE_PRIVATE, EGRESS_RULE_QUIC, EGRESS_RULE_ROUTE];
const RULE_TAG_PREFIX = 'fcp-egress';

/**
 * Destinations a routed site may never be dialed at through WARP: the proxy
 * runs on the node, so a client naming a routed site with a private address
 * must not reach the node's own loopback services through it.
 */
export const EGRESS_PRIVATE_CIDRS: readonly string[] = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '::/128',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
];

/**
 * How often the observatory looks at WARP, and how long one look may take. A
 * cycle runs every `interval x sampling` = 20 s; a failure is marked after one
 * or two cycles, so new connections fall back within about a minute.
 */
export const EGRESS_PROBE = { interval: '10s', timeout: '5s', sampling: 2 } as const;

export interface EgressDesired {
  /** The Freedom transports' tags (their encrypted twins included). */
  inboundTags: string[];
  /** `domain:` / `full:` rules (lib/egressConfig.ts). */
  rules: string[];
  dropQuic: boolean;
  probeUrl: string;
  port: number;
}

export type EgressRefusal =
  | 'not_a_config'
  | 'tag_collision'
  | 'foreign_observatory'
  | 'scripted_routing'
  | 'no_freedom_outbound';

/** What a profile write asks of the egress block: the desired state, and whether FCP owns it. */
export interface EgressRequest {
  desired: EgressDesired | null;
  owned: boolean;
}

export interface EgressOptions {
  /**
   * FCP's durable record (`egressProfiles`) says it may have written the block
   * to this profile. Only then are pieces under our names ours to replace or
   * strip; otherwise they are an operator's, and the profile is refused.
   */
  owned: boolean;
}

export interface EgressMergeResult {
  config: Record<string, unknown>;
  changed: boolean;
  /** Set when the profile cannot carry the block: `config` is the input, unchanged. */
  refused?: EgressRefusal;
  /** The block was asked for but no Freedom transport is on the profile: only stripped. */
  noTransports?: boolean;
  /** Freedom transports that do not sniff TLS and HTTP: domain rules cannot match their traffic. */
  unsniffed: string[];
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const tagOf = (o: unknown): string | undefined =>
  isObj(o) && typeof o.tag === 'string' ? o.tag : undefined;
const ruleTagOf = (r: unknown): string | undefined =>
  isObj(r) && typeof r.ruleTag === 'string' ? r.ruleTag : undefined;

const ownsObservatory = (o: unknown): boolean =>
  isObj(o) &&
  Array.isArray(o.subjectSelector) &&
  o.subjectSelector.length === 1 &&
  o.subjectSelector[0] === EGRESS_OUT_WARP;

/** Whether a selector entry (matched by prefix) would catch one of our outbounds. */
const catches = (selector: unknown): boolean =>
  typeof selector === 'string' &&
  selector.length > 0 &&
  OWNED_OUTBOUNDS.some((t) => t.startsWith(selector));

/** Why a profile cannot carry the block (checked on the config WITHOUT our own pieces). */
function refusalOf(c: Obj): EgressRefusal | undefined {
  const outbounds = Array.isArray(c.outbounds) ? c.outbounds : [];
  for (const o of outbounds) {
    const t = tagOf(o);
    if (t && OWNED_OUTBOUNDS.some((own) => t.startsWith(own))) return 'tag_collision';
  }
  const routing = isObj(c.routing) ? c.routing : {};
  // A routing script takes over outbound selection: the rules might never run.
  if (routing.script !== undefined && routing.script !== null && routing.script !== '')
    return 'scripted_routing';
  for (const r of Array.isArray(routing.rules) ? routing.rules : []) {
    const t = ruleTagOf(r);
    if (t && t.startsWith(RULE_TAG_PREFIX)) return 'tag_collision';
  }
  for (const b of Array.isArray(routing.balancers) ? routing.balancers : []) {
    if (tagOf(b) === EGRESS_BALANCER) return 'tag_collision';
    const sel = isObj(b) && Array.isArray(b.selector) ? b.selector : [];
    if (sel.some(catches)) return 'tag_collision';
  }
  if (c.observatory !== undefined || c.burstObservatory !== undefined) return 'foreign_observatory';
  if (!fallbackTagOf(c)) return 'no_freedom_outbound';
  return undefined;
}

/** The profile's own freedom outbound: where routed sites go while WARP is down. */
function fallbackTagOf(c: Obj): string | undefined {
  const outbounds = Array.isArray(c.outbounds) ? c.outbounds : [];
  for (const o of outbounds)
    if (
      isObj(o) &&
      o.protocol === 'freedom' &&
      typeof o.tag === 'string' &&
      o.tag &&
      !o.tag.startsWith(ROUTER_OUT_PREFIX)
    )
      return o.tag;
  return undefined;
}

/**
 * The config without anything FCP's egress owns. Empty containers are removed
 * only when this strip emptied them, so a profile that never carried the
 * block reads back byte-for-byte (no needless write, no node restart).
 */
export function stripEgress(config: Obj): { config: Obj; removed: boolean } {
  const c: Obj = { ...config };
  let removed = false;
  if (Array.isArray(c.outbounds)) {
    const kept = c.outbounds.filter((o) => !OWNED_OUTBOUNDS.includes(tagOf(o) ?? ''));
    if (kept.length !== c.outbounds.length) {
      removed = true;
      c.outbounds = kept;
    }
  }
  if (isObj(c.routing)) {
    const routing: Obj = { ...c.routing };
    if (Array.isArray(routing.rules)) {
      const kept = routing.rules.filter((r) => !OWNED_RULE_TAGS.includes(ruleTagOf(r) ?? ''));
      if (kept.length !== routing.rules.length) {
        removed = true;
        if (kept.length) routing.rules = kept;
        else delete routing.rules;
      }
    }
    if (Array.isArray(routing.balancers)) {
      const kept = routing.balancers.filter((b) => tagOf(b) !== EGRESS_BALANCER);
      if (kept.length !== routing.balancers.length) {
        removed = true;
        if (kept.length) routing.balancers = kept;
        else delete routing.balancers;
      }
    }
    if (removed && Object.keys(routing).length === 0) delete c.routing;
    else c.routing = routing;
  }
  if (ownsObservatory(c.burstObservatory)) {
    removed = true;
    delete c.burstObservatory;
  }
  return { config: c, removed };
}

/**
 * Whether a transport's sniffing recognizes the sites: on, reading both TLS and
 * HTTP (`destOverride`), and not metadata-only (which reads no payload).
 */
export function sniffsSites(inbound: unknown): boolean {
  const s = isObj(inbound) && isObj(inbound.sniffing) ? inbound.sniffing : null;
  if (!s || s.enabled !== true || s.metadataOnly === true) return false;
  const over = Array.isArray(s.destOverride) ? s.destOverride : [];
  return over.includes('tls') && over.includes('http');
}

/** The Freedom transports actually on the profile, and the ones that do not sniff. */
function transportsOf(c: Obj, wanted: readonly string[]) {
  const inbounds = Array.isArray(c.inbounds) ? c.inbounds : [];
  const present: string[] = [];
  const unsniffed: string[] = [];
  for (const i of inbounds) {
    const t = tagOf(i);
    // A cover-site router (lib/backend/sniRouter.ts) is never a transport:
    // its traffic is cover traffic and never goes through WARP.
    if (!t || !wanted.includes(t) || present.includes(t) || t.startsWith('fcp-sni-')) continue;
    present.push(t);
    if (!sniffsSites(i)) unsniffed.push(t);
  }
  return { present, unsniffed };
}

/** The owned block for one profile (pure; `fallback` = the profile's freedom tag). */
export function egressBlock(desired: EgressDesired, inboundTags: string[], fallback: string) {
  const domain = [...desired.rules];
  const rules: Obj[] = [
    {
      ruleTag: EGRESS_RULE_PRIVATE,
      inboundTag: inboundTags,
      domain,
      ip: [...EGRESS_PRIVATE_CIDRS],
      outboundTag: EGRESS_OUT_DROP,
    },
  ];
  if (desired.dropQuic)
    rules.push({
      ruleTag: EGRESS_RULE_QUIC,
      inboundTag: inboundTags,
      domain,
      network: 'udp',
      outboundTag: EGRESS_OUT_DROP,
    });
  rules.push({
    ruleTag: EGRESS_RULE_ROUTE,
    inboundTag: inboundTags,
    domain,
    network: 'tcp',
    balancerTag: EGRESS_BALANCER,
  });
  return {
    outbounds: [
      // Resolves on the node and refuses private results (Xray's freedom
      // default), then dials through the WARP proxy.
      {
        tag: EGRESS_OUT_WARP,
        protocol: 'freedom',
        settings: { domainStrategy: 'UseIPv4v6' },
        streamSettings: { sockopt: { dialerProxy: EGRESS_OUT_SOCKS } },
      },
      {
        tag: EGRESS_OUT_SOCKS,
        protocol: 'socks',
        // Flat: Xray 26.12.22 refuses the whole config over a nested `servers`
        // list, which FCP wrote before. A profile that still has the old form
        // reads as changed, so the next egress run replaces it.
        settings: { address: '127.0.0.1', port: desired.port },
      },
      { tag: EGRESS_OUT_DROP, protocol: 'blackhole' },
    ],
    balancer: {
      tag: EGRESS_BALANCER,
      selector: [EGRESS_OUT_WARP],
      strategy: { type: 'leastPing' },
      fallbackTag: fallback,
    },
    burstObservatory: {
      subjectSelector: [EGRESS_OUT_WARP],
      pingConfig: {
        destination: desired.probeUrl,
        interval: EGRESS_PROBE.interval,
        timeout: EGRESS_PROBE.timeout,
        sampling: EGRESS_PROBE.sampling,
      },
    },
    rules,
  };
}

/** Where the block's rules go: right after the profile's last rule to a blackhole. */
function insertAt(c: Obj, rules: unknown[]): number {
  const outbounds = Array.isArray(c.outbounds) ? c.outbounds : [];
  const blackholes = new Set(
    outbounds
      .filter((o) => isObj(o) && o.protocol === 'blackhole')
      .map(tagOf)
      .filter((t): t is string => !!t),
  );
  let at = 0;
  rules.forEach((r, i) => {
    if (isObj(r) && typeof r.outboundTag === 'string' && blackholes.has(r.outboundTag)) at = i + 1;
  });
  return at;
}

/**
 * Put the profile in the desired egress state. `desired = null` only strips.
 * Refuses (returns the input unchanged) on a tag collision (including pieces
 * under our names that FCP has no record of writing), a foreign observatory, a
 * routing script, or no freedom outbound to fall back to. A strip needs only
 * an `inbounds` list, empty or not, so a profile that lost its transports can
 * still be cleaned. `changed` compares canonically (object keys sorted, array
 * order kept), so a key-reordered read-back of the same block is no change.
 */
export function applyEgressRoute(
  config: unknown,
  desired: EgressDesired | null,
  opts: EgressOptions,
): EgressMergeResult {
  const notAConfig = (): EgressMergeResult => ({
    config: isObj(config) ? config : {},
    changed: false,
    refused: 'not_a_config',
    unsniffed: [],
  });
  if (!isObj(config) || !Array.isArray(config.inbounds)) return notAConfig();
  if (desired && config.inbounds.length === 0) return notAConfig();
  // Pieces under our names FCP never wrote are an operator's: never touched.
  if (!opts.owned && carriesEgress(config))
    return desired
      ? { config, changed: false, refused: 'tag_collision', unsniffed: [] }
      : { config, changed: false, unsniffed: [] };
  const before = canonicalJson(config);
  const { config: stripped } = stripEgress(config);
  // Owned blocks in their one order (ownedBlocks.ts): the same config
  // whether egress or a router was written first.
  const finish = (raw: Obj, extra: Partial<EgressMergeResult> = {}): EgressMergeResult => {
    const out = orderOwnedBlocks(raw);
    return { config: out, changed: canonicalJson(out) !== before, unsniffed: [], ...extra };
  };
  if (!desired) return finish(stripped);
  const refused = refusalOf(stripped);
  if (refused) return { config, changed: false, refused, unsniffed: [] };
  const { present, unsniffed } = transportsOf(stripped, desired.inboundTags);
  if (present.length === 0 || desired.rules.length === 0)
    return finish(stripped, { noTransports: present.length === 0 });
  const block = egressBlock(desired, present, fallbackTagOf(stripped)!);
  const out: Obj = { ...stripped };
  out.outbounds = [...(stripped.outbounds as unknown[]), ...block.outbounds];
  const routing: Obj = isObj(stripped.routing) ? { ...stripped.routing } : {};
  const rules = Array.isArray(routing.rules) ? [...routing.rules] : [];
  rules.splice(insertAt(stripped, rules), 0, ...block.rules);
  routing.rules = rules;
  routing.balancers = [
    ...(Array.isArray(routing.balancers) ? routing.balancers : []),
    block.balancer,
  ];
  out.routing = routing;
  out.burstObservatory = block.burstObservatory;
  return finish(out, { unsniffed });
}

/** Which outbound tags a selector list resolves to (Xray's prefix match). Exported for tests. */
export function resolveSelector(config: unknown, selector: readonly string[]): string[] {
  const outbounds = isObj(config) && Array.isArray(config.outbounds) ? config.outbounds : [];
  return outbounds
    .map(tagOf)
    .filter((t): t is string => !!t && selector.some((s) => t.startsWith(s)));
}

/** Whether a config carries FCP's egress block (any owned piece). */
export function carriesEgress(config: unknown): boolean {
  return isObj(config) && stripEgress(config).removed;
}
