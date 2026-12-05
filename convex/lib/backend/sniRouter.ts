/**
 * The per-name cover-site router FCP owns in an Xray config (docs/edges.md
 * "Server-name families", "A list with a site per name"). Pure: the merge is
 * done on a copy and NEVER touches anything it does not own.
 *
 * A REALITY transport forwards every handshake it does not authenticate to
 * ONE `target`. With a router, that target is a loopback `dokodemo-door`
 * inbound on the node, which sniffs the presented name and dials that name's
 * own site; a name off the list goes to the default cover site. One router
 * per bound REALITY transport `T`:
 *
 *   inbound  `fcp-sni-T`         dokodemo-door on 127.0.0.1:N, TLS sniffing
 *                                that rewrites the destination (`routeOnly:
 *                                false`), upstream port EXPLICIT (443): TLS
 *                                sniffing replaces only the address, and an
 *                                unset dokodemo port inherits the loopback
 *                                listener's own port.
 *   outbound `fcpsni-T-direct`   freedom, AsIs: the presented name, port 443.
 *   outbound `fcpsni-T-default`  freedom with `redirect` to the default site.
 *   rules    `fcpsni-T-names`    `full:<name>` for every listed name -> direct;
 *            `fcpsni-T-default`  anything else from the router -> default.
 *            Both are scoped to the router inbound, and sit at the TOP of the
 *            rules, so they can never see other traffic and no profile rule
 *            sees theirs.
 *
 * The guard: BOTH outbounds carry explicit `finalRules` that block the private
 * and loopback ranges (IPv4 and IPv6) and every public address of every node
 * on the profile, then allow the rest. A dokodemo inbound gets no default
 * final rule from freedom (Xray v26.7.28 `getDefaultFinalRule` blocks private
 * results only for vless / vmess / trojan / hysteria / wireguard /
 * shadowsocks), so without these a listed name resolving to 127.0.0.1 would
 * reach the node's own services. With a leading block rule freedom resolves a
 * name ON THE NODE before dialing even under `AsIs`, checks the address it is
 * about to dial, and dials that address; `redirect` replaces the destination
 * before that, so the fallback is covered too. A routing `ip` rule is NOT the
 * guard: under `AsIs` routing sees only the name.
 *
 * Outbounds are appended after the profile's own (Xray sends unmatched
 * traffic to the FIRST outbound, which must stay the profile's), in the order
 * `ownedBlocks.ts` keeps. Pieces under our names count as FCP's only where the
 * binding records a router write (`owned`); otherwise the profile is refused
 * and a strip leaves them alone.
 */
import { EGRESS_PRIVATE_CIDRS } from './egressRoute';
import { canonicalJson } from './digest';
import { orderOwnedBlocks } from './ownedBlocks';
import { bracketIfV6, isIpv4Literal, isIpv6Literal } from '../edges/ip';

export const ROUTER_INBOUND_PREFIX = 'fcp-sni-';
export const ROUTER_OUT_PREFIX = 'fcpsni-';
export const ROUTER_RULE_PREFIX = 'fcpsni-';
export const ROUTER_LISTEN = '127.0.0.1';
/** The port a listed name's own site is dialed on. */
export const ROUTER_UPSTREAM_PORT = 443;
/**
 * Loopback ports a router may take: below the ephemeral range, and clear of
 * the WARP proxy (40000), the ingress routes (8443/8444) and the node API (2222).
 */
export const ROUTER_PORT_RANGE = { min: 10400, max: 10499 } as const;
/** Xray takes this many names on a transport (lib/edges/sni/family.ts `PANEL_ALLOWLIST_MAX`). */
export const ROUTER_MAX_NAMES = 512;
/** What a router piece's `T` may be: a transport tag as FCP and the role write one. */
export const ROUTER_TAG_RE = /^[A-Za-z0-9_-]{1,40}$/;

/**
 * What the guard blocks besides the node addresses: the egress list
 * (lib/backend/egressRoute.ts) plus benchmark, multicast and reserved ranges,
 * none of which a public site lives on. NOT `::ffff:0:0/96`: Xray v26.7.28
 * reads it as an IPv4 rule and refuses the whole config ("CIDR prefix length
 * 96 exceeds max 32", measured on a node: Xray does not start). An
 * IPv4-mapped answer is matched by the IPv4 ranges anyway.
 */
export const ROUTER_BLOCKED_CIDRS: readonly string[] = [
  ...EGRESS_PRIVATE_CIDRS,
  '192.0.0.0/24',
  '198.18.0.0/15',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '255.255.255.255/32',
  '64:ff9b:1::/48',
  'ff00::/8',
];

export const routerInboundTag = (t: string) => `${ROUTER_INBOUND_PREFIX}${t}`;
export const routerDirectTag = (t: string) => `${ROUTER_OUT_PREFIX}${t}-direct`;
export const routerDefaultTag = (t: string) => `${ROUTER_OUT_PREFIX}${t}-default`;
export const routerNamesRule = (t: string) => `${ROUTER_RULE_PREFIX}${t}-names`;
export const routerDefaultRule = (t: string) => `${ROUTER_RULE_PREFIX}${t}-default`;

/** The REALITY `target` a transport has while its router is on. */
export const routerTarget = (port: number) => `${ROUTER_LISTEN}:${port}`;

/** Whether a REALITY target string is a router's (loopback, a port of the reserved range). */
export function routerPortOf(target: string | null | undefined): number | null {
  const m = /^127\.0\.0\.1:(\d{1,5})$/.exec((target ?? '').trim());
  if (!m) return null;
  const port = Number(m[1]);
  return port >= ROUTER_PORT_RANGE.min && port <= ROUTER_PORT_RANGE.max ? port : null;
}

export interface RouterDesired {
  /** The loopback port the router listens on (`ROUTER_PORT_RANGE`). */
  port: number;
  /** Where a listed name is dialed: 443, always written out. */
  upstreamPort: number;
  /** The default cover site, for a name off the list or no name at all. */
  defaultHost: string;
  defaultPort: number;
  /** The allowlist: the transport's `serverNames`, written in the same patch. */
  names: string[];
  /** Every public address (IPv4 and IPv6 literals) of every node on the profile. */
  guardAddresses: string[];
}

export type RouterRefusal =
  | 'not_a_config'
  | 'bad_tag'
  | 'bad_desired'
  | 'tag_collision'
  | 'scripted_routing'
  | 'port_taken'
  | 'no_own_outbound';

export interface RouterOptions {
  /**
   * The binding records a router write for this transport: only then are
   * pieces under its router names FCP's to replace or strip.
   */
  owned: boolean;
}

export interface RouterMergeResult {
  config: Record<string, unknown>;
  changed: boolean;
  /** Set when the profile cannot carry the router: `config` is the input, unchanged. */
  refused?: RouterRefusal;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const tagOf = (o: unknown): string | undefined =>
  isObj(o) && typeof o.tag === 'string' ? o.tag : undefined;
const ruleTagOf = (r: unknown): string | undefined =>
  isObj(r) && typeof r.ruleTag === 'string' ? r.ruleTag : undefined;

/** Every tag one router owns. */
function ownedTags(t: string) {
  return {
    inbound: routerInboundTag(t),
    outbounds: [routerDirectTag(t), routerDefaultTag(t)],
    rules: [routerNamesRule(t), routerDefaultRule(t)],
  };
}

/** Whether a selector entry (Xray matches selectors by prefix) would catch this router's outbounds. */
const catches = (selector: unknown, t: string): boolean =>
  typeof selector === 'string' &&
  selector.length > 0 &&
  ownedTags(t).outbounds.some((o) => o.startsWith(selector));

/** The final rules both outbounds carry (exported for tests and the harness). */
export function routerFinalRules(guardAddresses: readonly string[]): Obj[] {
  return [
    { action: 'block', ip: [...ROUTER_BLOCKED_CIDRS] },
    ...(guardAddresses.length ? [{ action: 'block', ip: [...guardAddresses] }] : []),
    { action: 'allow' },
  ];
}

/** Why a desired router is not writable as given (null: it is). */
export function checkRouterDesired(d: RouterDesired): string | null {
  const port = (p: unknown) => typeof p === 'number' && Number.isInteger(p) && p > 0 && p < 65536;
  if (!port(d.port) || d.port < ROUTER_PORT_RANGE.min || d.port > ROUTER_PORT_RANGE.max)
    return 'port';
  if (!port(d.upstreamPort) || !port(d.defaultPort)) return 'upstream_port';
  if (typeof d.defaultHost !== 'string' || !/^[A-Za-z0-9.:-]{1,253}$/.test(d.defaultHost))
    return 'default_host';
  if (!Array.isArray(d.names) || d.names.length === 0 || d.names.length > ROUTER_MAX_NAMES)
    return 'names';
  if (d.names.some((n) => typeof n !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(n))) return 'names';
  if (d.guardAddresses.some((a) => !isIpv4Literal(a) && !isIpv6Literal(a))) return 'guard';
  return null;
}

/** One router's pieces (pure). */
export function routerBlock(t: string, d: RouterDesired) {
  const tags = ownedTags(t);
  const finalRules = routerFinalRules(d.guardAddresses);
  return {
    inbound: {
      tag: tags.inbound,
      protocol: 'dokodemo-door',
      listen: ROUTER_LISTEN,
      port: d.port,
      settings: { address: d.defaultHost, port: d.upstreamPort, network: 'tcp' },
      sniffing: { enabled: true, destOverride: ['tls'], routeOnly: false },
    } as Obj,
    outbounds: [
      {
        tag: routerDirectTag(t),
        protocol: 'freedom',
        settings: { domainStrategy: 'AsIs', finalRules },
      },
      {
        tag: routerDefaultTag(t),
        protocol: 'freedom',
        settings: {
          domainStrategy: 'AsIs',
          redirect: `${bracketIfV6(d.defaultHost)}:${d.defaultPort}`,
          finalRules,
        },
      },
    ] as Obj[],
    rules: [
      {
        ruleTag: routerNamesRule(t),
        inboundTag: [tags.inbound],
        domain: d.names.map((n) => `full:${n}`),
        outboundTag: routerDirectTag(t),
      },
      {
        ruleTag: routerDefaultRule(t),
        inboundTag: [tags.inbound],
        outboundTag: routerDefaultTag(t),
      },
    ] as Obj[],
  };
}

/**
 * The config without one router's pieces (`t`), or without every router
 * (`t` absent). Containers are removed only when this strip emptied them, so
 * a profile that never carried a router reads back byte-for-byte.
 */
export function stripSniRouter(config: Obj, t?: string): { config: Obj; removed: boolean } {
  const c: Obj = { ...config };
  let removed = false;
  const inb = (tag: string | undefined) =>
    !!tag && (t ? tag === routerInboundTag(t) : tag.startsWith(ROUTER_INBOUND_PREFIX));
  const out = (tag: string | undefined) =>
    !!tag && (t ? ownedTags(t).outbounds.includes(tag) : tag.startsWith(ROUTER_OUT_PREFIX));
  const rule = (tag: string | undefined) =>
    !!tag && (t ? ownedTags(t).rules.includes(tag) : tag.startsWith(ROUTER_RULE_PREFIX));
  if (Array.isArray(c.inbounds)) {
    const kept = c.inbounds.filter((i) => !inb(tagOf(i)));
    if (kept.length !== c.inbounds.length) {
      removed = true;
      c.inbounds = kept;
    }
  }
  if (Array.isArray(c.outbounds)) {
    const kept = c.outbounds.filter((o) => !out(tagOf(o)));
    if (kept.length !== c.outbounds.length) {
      removed = true;
      c.outbounds = kept;
    }
  }
  if (isObj(c.routing) && Array.isArray(c.routing.rules)) {
    const kept = c.routing.rules.filter((r) => !rule(ruleTagOf(r)));
    if (kept.length !== c.routing.rules.length) {
      removed = true;
      const routing: Obj = { ...c.routing };
      if (kept.length) routing.rules = kept;
      else delete routing.rules;
      if (Object.keys(routing).length === 0) delete c.routing;
      else c.routing = routing;
    }
  }
  return { config: c, removed };
}

/** Whether a config carries any piece of transport `t`'s router (or of any router). */
export function carriesSniRouter(config: unknown, t?: string): boolean {
  return isObj(config) && stripSniRouter(config, t).removed;
}

/** Why a profile cannot carry router `t` (checked on the config WITHOUT its own pieces). */
function refusalOf(c: Obj, t: string, d: RouterDesired): RouterRefusal | undefined {
  const tags = ownedTags(t);
  const inbounds = Array.isArray(c.inbounds) ? c.inbounds : [];
  for (const i of inbounds) {
    if (tagOf(i) === tags.inbound) return 'tag_collision';
    // Another inbound on the router's port (any listen address) would fail the bind.
    if (isObj(i) && Number(i.port) === d.port) return 'port_taken';
  }
  const outbounds = Array.isArray(c.outbounds) ? c.outbounds : [];
  for (const o of outbounds) if (tags.outbounds.includes(tagOf(o) ?? '')) return 'tag_collision';
  // Unmatched traffic goes to the FIRST outbound: it must stay the profile's.
  const first = tagOf(outbounds[0]) ?? '';
  if (!first || first.startsWith(ROUTER_OUT_PREFIX) || /^fcp(warp|socks|drop)$/.test(first))
    return 'no_own_outbound';
  const routing = isObj(c.routing) ? c.routing : {};
  if (routing.script !== undefined && routing.script !== null && routing.script !== '')
    return 'scripted_routing';
  for (const r of Array.isArray(routing.rules) ? routing.rules : [])
    if (tags.rules.includes(ruleTagOf(r) ?? '')) return 'tag_collision';
  for (const b of Array.isArray(routing.balancers) ? routing.balancers : []) {
    const sel = isObj(b) && Array.isArray(b.selector) ? b.selector : [];
    if (sel.some((s) => catches(s, t))) return 'tag_collision';
  }
  for (const k of ['observatory', 'burstObservatory'] as const) {
    const o = c[k];
    const sel = isObj(o) && Array.isArray(o.subjectSelector) ? o.subjectSelector : [];
    if (sel.some((s) => catches(s, t))) return 'tag_collision';
  }
  return undefined;
}

/**
 * Put transport `t`'s router in the desired state; `desired = null` only
 * strips it. Every other router, FCP's egress block and the operator's own
 * pieces are left as they are, then the owned blocks are put in their one
 * canonical order (`ownedBlocks.ts`), so the result is the same whichever
 * block was written first, and writing it again is no change. `changed`
 * compares canonically.
 */
export function applySniRouter(
  config: unknown,
  t: string,
  desired: RouterDesired | null,
  opts: RouterOptions,
): RouterMergeResult {
  if (!isObj(config) || !Array.isArray(config.inbounds))
    return { config: isObj(config) ? config : {}, changed: false, refused: 'not_a_config' };
  if (!ROUTER_TAG_RE.test(t)) return { config, changed: false, refused: 'bad_tag' };
  if (desired && checkRouterDesired(desired))
    return { config, changed: false, refused: 'bad_desired' };
  // Pieces under this router's names that FCP never wrote are an operator's.
  if (!opts.owned && carriesSniRouter(config, t))
    return desired
      ? { config, changed: false, refused: 'tag_collision' }
      : { config, changed: false };
  const before = canonicalJson(config);
  const { config: stripped } = stripSniRouter(config, t);
  if (!desired) {
    const out = orderOwnedBlocks(stripped);
    return { config: out, changed: canonicalJson(out) !== before };
  }
  const refused = refusalOf(stripped, t, desired);
  if (refused) return { config, changed: false, refused };
  const block = routerBlock(t, desired);
  const out: Obj = { ...stripped };
  out.inbounds = [...(stripped.inbounds as unknown[]), block.inbound];
  out.outbounds = [
    ...(Array.isArray(stripped.outbounds) ? stripped.outbounds : []),
    ...block.outbounds,
  ];
  const routing: Obj = isObj(stripped.routing) ? { ...stripped.routing } : {};
  routing.rules = [...block.rules, ...(Array.isArray(routing.rules) ? routing.rules : [])];
  out.routing = routing;
  const ordered = orderOwnedBlocks(out);
  return { config: ordered, changed: canonicalJson(ordered) !== before };
}

/** What a written router says, read back from a config (null: none, or not one FCP could have written). */
export function readSniRouter(config: unknown, t: string): RouterDesired | null {
  if (!isObj(config)) return null;
  const inbound = (Array.isArray(config.inbounds) ? config.inbounds : []).find(
    (i) => tagOf(i) === routerInboundTag(t),
  );
  if (!isObj(inbound) || !isObj(inbound.settings)) return null;
  const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
  const def = outbounds.find((o) => tagOf(o) === routerDefaultTag(t));
  const rules =
    isObj(config.routing) && Array.isArray(config.routing.rules) ? config.routing.rules : [];
  const names = rules.find((r) => ruleTagOf(r) === routerNamesRule(t));
  const redirect =
    isObj(def) && isObj(def.settings) && typeof def.settings.redirect === 'string'
      ? def.settings.redirect
      : '';
  const m = /^\[?([^\]]+?)\]?:(\d+)$/.exec(redirect);
  const direct = outbounds.find((o) => tagOf(o) === routerDirectTag(t));
  const fr = isObj(direct) && isObj(direct.settings) ? direct.settings.finalRules : undefined;
  const guard =
    Array.isArray(fr) && isObj(fr[1]) && fr[1].action === 'block' && Array.isArray(fr[1].ip)
      ? (fr[1].ip as string[])
      : [];
  return {
    port: Number(inbound.port),
    upstreamPort: Number(inbound.settings.port),
    defaultHost: m?.[1] ?? '',
    defaultPort: Number(m?.[2] ?? 0),
    names:
      isObj(names) && Array.isArray(names.domain)
        ? (names.domain as string[]).map((d) => d.replace(/^full:/, ''))
        : [],
    guardAddresses: guard,
  };
}

/**
 * What one bound transport looks like to a receipt: its own entry (REALITY
 * settings included) and its router's pieces, nothing else of the profile.
 * Canonical, so an egress or logging write elsewhere on the profile, or a
 * reorder, leaves it as it was (sniRollouts.ts "receipts survive unrelated
 * writes"). Keyed by the caller (`changeToken` of this projection): it holds
 * the transport's private key.
 */
export function inboundScope(config: unknown, inboundTag: string): unknown {
  if (!isObj(config)) return null;
  const inbound =
    (Array.isArray(config.inbounds) ? config.inbounds : []).find((i) => tagOf(i) === inboundTag) ??
    null;
  // The router a transport points at, if its REALITY target is one.
  const rs =
    isObj(inbound) && isObj(inbound.streamSettings) && isObj(inbound.streamSettings.realitySettings)
      ? inbound.streamSettings.realitySettings
      : null;
  const target = rs ? String(rs.target ?? rs.dest ?? '') : '';
  const routed = routerPortOf(target) !== null && ROUTER_TAG_RE.test(inboundTag);
  // `inbounds` (one entry): the backend's write-time normalisation
  // (digest.ts `normalizeForToken`) applies to it exactly as to the profile.
  if (!routed) return { inbounds: [inbound], router: null };
  const tags = ownedTags(inboundTag);
  const pick = (list: unknown, want: readonly string[], key: 'tag' | 'ruleTag') =>
    (Array.isArray(list) ? list : [])
      .filter((x) => isObj(x) && want.includes(String(x[key])))
      .sort((a, b) => String((a as Obj)[key]).localeCompare(String((b as Obj)[key])));
  return {
    inbounds: [inbound],
    router: {
      inbound: pick(config.inbounds, [tags.inbound], 'tag'),
      outbounds: pick(config.outbounds, tags.outbounds, 'tag'),
      rules: pick(isObj(config.routing) ? config.routing.rules : [], tags.rules, 'ruleTag'),
    },
  };
}
