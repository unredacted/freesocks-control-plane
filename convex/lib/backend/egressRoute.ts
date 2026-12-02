/**
 * The egress block FCP owns in an Xray config (docs/servers.md "Egress
 * routes"): a socks outbound to the node's local WARP proxy, a blackhole, a
 * leastPing balancer that falls back to the profile's own freedom outbound, a
 * burst observatory watching WARP, and three routing rules scoped to the
 * Freedom transports. Pure: the merge is done on a copy and NEVER touches
 * anything it does not own.
 *
 * Xray matches balancer and observatory selectors by tag PREFIX, so the two
 * outbound tags must never start with one another (`fcpwarp`, `fcpdrop`), and
 * a profile carrying any other tag those selectors would catch is refused.
 *
 * What the fallback guarantees: once the observatory sees WARP fail, NEW
 * connections take the freedom outbound (within about one probe interval). An
 * open session, or a dial that fails between two probes, does not move.
 */
import { canonicalJson } from './digest';

export const EGRESS_OUT_WARP = 'fcpwarp';
export const EGRESS_OUT_DROP = 'fcpdrop';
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

/** How often the observatory looks at WARP, and how long one look may take. */
export const EGRESS_PROBE = { interval: '30s', timeout: '5s', sampling: 2 } as const;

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
  'not_a_config' | 'tag_collision' | 'foreign_observatory' | 'no_freedom_outbound';

export interface EgressMergeResult {
  config: Record<string, unknown>;
  changed: boolean;
  /** Set when the profile cannot carry the block: `config` is the input, unchanged. */
  refused?: EgressRefusal;
  /** The block was asked for but no Freedom transport is on the profile: only stripped. */
  noTransports?: boolean;
  /** Freedom transports without sniffing: domain rules cannot match their traffic. */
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
  (EGRESS_OUT_WARP.startsWith(selector) || EGRESS_OUT_DROP.startsWith(selector));

/** Why a profile cannot carry the block (checked on the config WITHOUT our own pieces). */
function refusalOf(c: Obj): EgressRefusal | undefined {
  const outbounds = Array.isArray(c.outbounds) ? c.outbounds : [];
  for (const o of outbounds) {
    const t = tagOf(o);
    if (t && (t.startsWith(EGRESS_OUT_WARP) || t.startsWith(EGRESS_OUT_DROP)))
      return 'tag_collision';
  }
  const routing = isObj(c.routing) ? c.routing : {};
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
    if (isObj(o) && o.protocol === 'freedom' && typeof o.tag === 'string' && o.tag) return o.tag;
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
    const kept = c.outbounds.filter((o) => {
      const t = tagOf(o);
      return t !== EGRESS_OUT_WARP && t !== EGRESS_OUT_DROP;
    });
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

/** The Freedom transports actually on the profile, and the ones that do not sniff. */
function transportsOf(c: Obj, wanted: readonly string[]) {
  const inbounds = Array.isArray(c.inbounds) ? c.inbounds : [];
  const present: string[] = [];
  const unsniffed: string[] = [];
  for (const i of inbounds) {
    const t = tagOf(i);
    if (!t || !wanted.includes(t) || present.includes(t)) continue;
    present.push(t);
    const sniffing = isObj(i) && isObj(i.sniffing) ? i.sniffing : null;
    if (!sniffing || sniffing.enabled !== true) unsniffed.push(t);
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
      {
        tag: EGRESS_OUT_WARP,
        protocol: 'socks',
        settings: { servers: [{ address: '127.0.0.1', port: desired.port }] },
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
 * Refuses (returns the input unchanged) on a tag collision, a foreign
 * observatory, or no freedom outbound to fall back to. `changed` compares
 * canonically (object keys sorted, array order kept), so a key-reordered
 * read-back of the same block is no change.
 */
export function applyEgressRoute(
  config: unknown,
  desired: EgressDesired | null,
): EgressMergeResult {
  if (!isObj(config) || !Array.isArray(config.inbounds) || config.inbounds.length === 0)
    return {
      config: isObj(config) ? config : {},
      changed: false,
      refused: 'not_a_config',
      unsniffed: [],
    };
  const before = canonicalJson(config);
  const { config: stripped } = stripEgress(config);
  const finish = (out: Obj, extra: Partial<EgressMergeResult> = {}): EgressMergeResult => ({
    config: out,
    changed: canonicalJson(out) !== before,
    unsniffed: [],
    ...extra,
  });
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
