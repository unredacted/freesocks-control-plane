/**
 * The ONE order FCP's owned blocks take in an Xray config, whichever block was
 * written first: the egress block (lib/backend/egressRoute.ts), the node
 * resolver (lib/backend/resolverRoute.ts) and the per-name cover-site routers
 * (lib/backend/sniRouter.ts). Both merges end
 * here, so writing egress then a router gives the same config as a router
 * then egress, and writing either again is no change (no needless write, no
 * node restart).
 *
 *   inbounds   the profile's own (order kept), then routers sorted by tag
 *   outbounds  the profile's own (order kept), then egress (`fcpwarp`,
 *              `fcpsocks`, `fcpdrop`), then routers sorted by tag. Never first:
 *              Xray sends unmatched traffic to the FIRST outbound
 *   rules      routers first, by transport (its names rule, then its
 *              catch-all), then the resolver's port-53 rule (`fcp-dns`: no
 *              rule of the profile or of egress may catch a DNS query before
 *              it), then everything else in the order it has; egress
 *              keeps the place its own merge gave it (after the profile's last
 *              rule to a blackhole)
 *
 * Only exact owned tags move. A config whose FIRST outbound is an owned tag
 * (never one FCP wrote: its pieces are appended) keeps its outbound order.
 */
const EGRESS_OUTBOUNDS = ['fcpwarp', 'fcpsocks', 'fcpdrop'];
const ROUTER_INBOUND = 'fcp-sni-';
const ROUTER_OUT = 'fcpsni-';
const ROUTER_RULE = 'fcpsni-';
const RESOLVER_RULE = 'fcp-dns';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const tagOf = (o: unknown): string => (isObj(o) && typeof o.tag === 'string' ? o.tag : '');
const ruleTagOf = (r: unknown): string =>
  isObj(r) && typeof r.ruleTag === 'string' ? r.ruleTag : '';

const isRouterRule = (r: unknown) => {
  const t = ruleTagOf(r);
  return t.startsWith(ROUTER_RULE) && (t.endsWith('-names') || t.endsWith('-default'));
};

/** A router rule's sort key: its transport, then names (0) before the catch-all (1). */
function ruleKey(r: unknown): [string, number] {
  const t = ruleTagOf(r).slice(ROUTER_RULE.length);
  return t.endsWith('-names') ? [t.slice(0, -6), 0] : [t.slice(0, -8), 1];
}

const byTag = (a: unknown, b: unknown) => (tagOf(a) < tagOf(b) ? -1 : tagOf(a) > tagOf(b) ? 1 : 0);

/** The config with every owned block in its canonical place (a new top-level object). */
export function orderOwnedBlocks(config: Obj): Obj {
  const out: Obj = { ...config };
  if (Array.isArray(config.inbounds)) {
    const own = config.inbounds.filter((i) => !tagOf(i).startsWith(ROUTER_INBOUND));
    const routers = config.inbounds.filter((i) => tagOf(i).startsWith(ROUTER_INBOUND)).sort(byTag);
    out.inbounds = [...own, ...routers];
  }
  if (Array.isArray(config.outbounds) && config.outbounds.length > 0) {
    const first = tagOf(config.outbounds[0]);
    const owned = (t: string) => EGRESS_OUTBOUNDS.includes(t) || t.startsWith(ROUTER_OUT);
    if (!owned(first)) {
      const own = config.outbounds.filter((o) => !owned(tagOf(o)));
      const egress = EGRESS_OUTBOUNDS.flatMap((t) =>
        (config.outbounds as unknown[]).filter((o) => tagOf(o) === t),
      );
      const routers = config.outbounds.filter((o) => tagOf(o).startsWith(ROUTER_OUT)).sort(byTag);
      out.outbounds = [...own, ...egress, ...routers];
    }
  }
  if (isObj(config.routing) && Array.isArray(config.routing.rules)) {
    const rules = config.routing.rules;
    const routers = rules.filter(isRouterRule).sort((a, b) => {
      const [ta, ka] = ruleKey(a);
      const [tb, kb] = ruleKey(b);
      return ta < tb ? -1 : ta > tb ? 1 : ka - kb;
    });
    const resolver = rules.filter((r) => ruleTagOf(r) === RESOLVER_RULE);
    out.routing = {
      ...config.routing,
      rules: [
        ...routers,
        ...resolver,
        ...rules.filter((r) => !isRouterRule(r) && ruleTagOf(r) !== RESOLVER_RULE),
      ],
    };
  }
  return out;
}
