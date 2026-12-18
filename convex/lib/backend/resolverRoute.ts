/**
 * The node-resolver block FCP owns in an Xray config (docs/servers.md "The
 * node-local DNS resolver"): members' DNS and Freedom's own lookups are
 * answered by the resolver the node role runs on the node's loopback
 * (unbound on 127.0.0.1:53), never by a resolver the member or FCP picked.
 * Three pieces, all FCP's own:
 *
 *   outbound `fcpdns`   a DNS outbound that sends every query to
 *                       127.0.0.1:53 whole (`rules: [{action: direct}]`;
 *                       without it Xray answers A/AAAA itself and returns an
 *                       empty answer for every other type)
 *   rule `fcp-dns`      port 53, TCP and UDP, to `fcpdns`: whatever address a
 *                       member's app asked, the query ends at the node's
 *                       resolver. FIRST among the profile's rules (after the
 *                       cover-site routers' own, which only see their
 *                       inbounds), so no rule of the profile (a private-address
 *                       block, say) catches it before
 *   `dns`               Xray's built-in DNS on 127.0.0.1:53, so Freedom's
 *                       `UseIPv4v6` lookups ask the same resolver
 *
 * DNS over TLS (853) or HTTPS (443) is not DNS to Xray: it passes as any
 * other traffic. Pure: the merge is done on a copy and NEVER touches anything
 * it does not own. A `dns` section is FCP's only while it is exactly the one
 * FCP writes (compared canonically); any other is an operator's, and the
 * profile is refused. So is a piece under one of our names FCP has no record
 * of writing (`owned: false`).
 */
import { canonicalJson } from './digest';
import { orderOwnedBlocks } from './ownedBlocks';

export const RESOLVER_OUT = 'fcpdns';
export const RESOLVER_RULE = 'fcp-dns';
/** Where the node role's resolver listens on every node (the role's unbound). */
export const RESOLVER_ADDRESS = '127.0.0.1';
export const RESOLVER_PORT = 53;

export type ResolverRefusal =
  'not_a_config' | 'tag_collision' | 'foreign_dns' | 'scripted_routing' | 'no_outbounds';

/** What a profile write asks of the resolver block: on (`true`) or stripped (`false`), and whether FCP owns it. */
export interface ResolverRequest {
  desired: boolean;
  owned: boolean;
}

export interface ResolverMergeResult {
  config: Record<string, unknown>;
  changed: boolean;
  /** Set when the profile cannot carry the block: `config` is the input, unchanged. */
  refused?: ResolverRefusal;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const tagOf = (o: unknown): string | undefined =>
  isObj(o) && typeof o.tag === 'string' ? o.tag : undefined;
const ruleTagOf = (r: unknown): string | undefined =>
  isObj(r) && typeof r.ruleTag === 'string' ? r.ruleTag : undefined;

/** The block's pieces (pure; the same objects every time). */
export function resolverBlock(): { outbound: Obj; rule: Obj; dns: Obj } {
  return {
    outbound: {
      tag: RESOLVER_OUT,
      protocol: 'dns',
      settings: {
        address: RESOLVER_ADDRESS,
        port: RESOLVER_PORT,
        rules: [{ action: 'direct' }],
      },
    },
    rule: {
      ruleTag: RESOLVER_RULE,
      port: String(RESOLVER_PORT),
      network: 'tcp,udp',
      outboundTag: RESOLVER_OUT,
    },
    dns: { servers: [{ address: RESOLVER_ADDRESS, port: RESOLVER_PORT }] },
  };
}

const OUR_DNS = canonicalJson(resolverBlock().dns);
const isOurDns = (dns: unknown): boolean => dns !== undefined && canonicalJson(dns) === OUR_DNS;

/**
 * The config without anything the resolver block owns. The `dns` section goes
 * only when it is exactly FCP's. Empty containers are removed only when this
 * strip emptied them, so a profile that never carried the block reads back
 * byte-for-byte (no needless write, no node restart).
 */
export function stripResolver(config: Obj): { config: Obj; removed: boolean } {
  const c: Obj = { ...config };
  let removed = false;
  if (Array.isArray(c.outbounds)) {
    const kept = c.outbounds.filter((o) => tagOf(o) !== RESOLVER_OUT);
    if (kept.length !== c.outbounds.length) {
      removed = true;
      c.outbounds = kept;
    }
  }
  if (isObj(c.routing) && Array.isArray(c.routing.rules)) {
    const routing: Obj = { ...c.routing };
    const rules = routing.rules as unknown[];
    const kept = rules.filter((r) => ruleTagOf(r) !== RESOLVER_RULE);
    if (kept.length !== rules.length) {
      removed = true;
      if (kept.length) routing.rules = kept;
      else delete routing.rules;
      if (Object.keys(routing).length === 0) delete c.routing;
      else c.routing = routing;
    }
  }
  if (isOurDns(c.dns)) {
    removed = true;
    delete c.dns;
  }
  return { config: c, removed };
}

/** Why a profile cannot carry the block (checked on the config WITHOUT our own pieces). */
function refusalOf(c: Obj): ResolverRefusal | undefined {
  const outbounds = Array.isArray(c.outbounds) ? c.outbounds : [];
  if (outbounds.length === 0) return 'no_outbounds';
  if (outbounds.some((o) => tagOf(o) === RESOLVER_OUT)) return 'tag_collision';
  const routing = isObj(c.routing) ? c.routing : {};
  // A routing script takes over outbound selection: the rule might never run.
  if (routing.script !== undefined && routing.script !== null && routing.script !== '')
    return 'scripted_routing';
  for (const r of Array.isArray(routing.rules) ? routing.rules : [])
    if (ruleTagOf(r) === RESOLVER_RULE) return 'tag_collision';
  if (c.dns !== undefined && c.dns !== null) return 'foreign_dns';
  return undefined;
}

/** Whether a config carries any piece of the resolver block. */
export function carriesResolver(config: unknown): boolean {
  return isObj(config) && stripResolver(config).removed;
}

/**
 * Put the profile in the desired resolver state. `desired = false` only
 * strips. Refuses (returns the input unchanged) on a tag collision (including
 * pieces under our names FCP has no record of writing), a `dns` section that
 * is not FCP's, a routing script, or no outbound at all (the DNS outbound
 * would become the first one, which Xray sends unmatched traffic to). A strip
 * needs only an `inbounds` list. `changed` compares canonically.
 */
export function applyResolverRoute(
  config: unknown,
  desired: boolean,
  opts: { owned: boolean },
): ResolverMergeResult {
  if (!isObj(config) || !Array.isArray(config.inbounds))
    return { config: isObj(config) ? config : {}, changed: false, refused: 'not_a_config' };
  // Pieces under our names FCP never wrote are an operator's: never touched.
  if (!opts.owned && carriesResolver(config))
    return desired
      ? { config, changed: false, refused: 'tag_collision' }
      : { config, changed: false };
  const before = canonicalJson(config);
  const { config: stripped } = stripResolver(config);
  const finish = (raw: Obj): ResolverMergeResult => {
    const out = orderOwnedBlocks(raw);
    return { config: out, changed: canonicalJson(out) !== before };
  };
  if (!desired) return finish(stripped);
  const refused = refusalOf(stripped);
  if (refused) return { config, changed: false, refused };
  const block = resolverBlock();
  const out: Obj = { ...stripped };
  out.outbounds = [...(stripped.outbounds as unknown[]), block.outbound];
  const routing: Obj = isObj(stripped.routing) ? { ...stripped.routing } : {};
  routing.rules = [block.rule, ...(Array.isArray(routing.rules) ? routing.rules : [])];
  out.routing = routing;
  out.dns = block.dns;
  return finish(out);
}
