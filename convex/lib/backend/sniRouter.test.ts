import { describe, expect, it } from 'vitest';
import { canonicalJson } from './digest';
import { applyEgressRoute, type EgressDesired } from './egressRoute';
import { orderOwnedBlocks } from './ownedBlocks';
import {
  ROUTER_BLOCKED_CIDRS,
  ROUTER_UPSTREAM_PORT,
  applySniRouter,
  carriesSniRouter,
  inboundScope,
  readSniRouter,
  routerDefaultRule,
  routerDefaultTag,
  routerDirectTag,
  routerInboundTag,
  routerNamesRule,
  routerPortOf,
  routerTarget,
  stripSniRouter,
  type RouterDesired,
} from './sniRouter';

const sniff = { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true };
const reality = (target: string) => ({
  network: 'raw',
  security: 'reality',
  realitySettings: { target, serverNames: ['a.example'], privateKey: 'k', shortIds: [''] },
});

function profile(extra: Record<string, unknown> = {}) {
  return {
    log: { loglevel: 'none' },
    inbounds: [
      {
        tag: 'FREEDOM_REALITY',
        protocol: 'vless',
        port: 443,
        sniffing: sniff,
        streamSettings: reality('cover.example:443'),
      },
      {
        tag: 'PRIVACY_REALITY',
        protocol: 'vless',
        port: 8443,
        sniffing: sniff,
        streamSettings: reality('other.example:443'),
      },
    ],
    outbounds: [
      { protocol: 'freedom', tag: 'DIRECT' },
      { protocol: 'blackhole', tag: 'BLOCK' },
    ],
    routing: { rules: [{ ruleTag: 'own', ip: ['geoip:private'], outboundTag: 'BLOCK' }] },
    ...extra,
  };
}

const desired = (over: Partial<RouterDesired> = {}): RouterDesired => ({
  port: 10400,
  upstreamPort: ROUTER_UPSTREAM_PORT,
  defaultHost: 'cover.example',
  defaultPort: 443,
  names: ['a.example', 'b.example'],
  guardAddresses: ['203.0.113.7', '2001:db8::7'],
  ...over,
});

const egress: EgressDesired = {
  inboundTags: ['FREEDOM_REALITY'],
  rules: ['domain:video.example'],
  dropQuic: true,
  probeUrl: 'https://probe.example/generate_204',
  port: 40000,
};

const T = 'FREEDOM_REALITY';
const tags = (list: unknown) =>
  (list as { tag?: string; ruleTag?: string }[]).map((x) => x.tag ?? x.ruleTag);
type Rule = { ruleTag?: string; inboundTag?: string[]; domain?: string[]; outboundTag?: string };
const rulesOf = (c: Record<string, unknown>) => (c.routing as { rules: Rule[] }).rules;

describe('applySniRouter', () => {
  it('adds a loopback dokodemo inbound with an explicit upstream port and TLS sniffing', () => {
    const out = applySniRouter(profile(), T, desired(), { owned: false });
    expect(out.refused).toBeUndefined();
    expect(out.changed).toBe(true);
    const inbound = (out.config.inbounds as Record<string, unknown>[]).at(-1);
    expect(inbound).toEqual({
      tag: routerInboundTag(T),
      protocol: 'dokodemo-door',
      listen: '127.0.0.1',
      port: 10400,
      // The upstream port is written out: an unset one would inherit 10400.
      settings: { address: 'cover.example', port: 443, network: 'tcp' },
      sniffing: { enabled: true, destOverride: ['tls'], routeOnly: false },
    });
  });

  it('appends both outbounds after the profile own ones, each with explicit final rules', () => {
    const out = applySniRouter(profile(), T, desired(), { owned: false }).config;
    const outbounds = out.outbounds as Record<string, any>[];
    expect(tags(outbounds)).toEqual(['DIRECT', 'BLOCK', routerDefaultTag(T), routerDirectTag(T)]);
    for (const o of outbounds.slice(2)) {
      expect(o.protocol).toBe('freedom');
      expect(o.settings.domainStrategy).toBe('AsIs');
      const fr = o.settings.finalRules;
      // A leading block rule: freedom resolves a name on the node and checks the address.
      expect(fr[0]).toEqual({ action: 'block', ip: [...ROUTER_BLOCKED_CIDRS] });
      expect(fr[1]).toEqual({ action: 'block', ip: ['203.0.113.7', '2001:db8::7'] });
      expect(fr[2]).toEqual({ action: 'allow' });
    }
    expect(outbounds[2]!.settings.redirect).toBe('cover.example:443');
    expect(outbounds[3]!.settings.redirect).toBeUndefined();
    // Loopback and private ranges, both families.
    for (const cidr of ['127.0.0.0/8', '10.0.0.0/8', '::1/128', 'fc00::/7'])
      expect(ROUTER_BLOCKED_CIDRS).toContain(cidr);
    // Xray v26.7.28 refuses an IPv4-mapped /96 in an ip rule: the node would not start.
    expect(ROUTER_BLOCKED_CIDRS).not.toContain('::ffff:0:0/96');
    for (const cidr of ROUTER_BLOCKED_CIDRS)
      if (cidr.includes('::ffff')) throw new Error(`${cidr} breaks Xray`);
  });

  it('brackets an IPv6 default site in the redirect', () => {
    const out = applySniRouter(profile(), T, desired({ defaultHost: '2001:db8::1' }), {
      owned: false,
    }).config;
    const def = (out.outbounds as any[]).find((o) => o.tag === routerDefaultTag(T));
    expect(def.settings.redirect).toBe('[2001:db8::1]:443');
  });

  it('puts its rules at the top, scoped to the router inbound, names before the catch-all', () => {
    const rules = rulesOf(applySniRouter(profile(), T, desired(), { owned: false }).config);
    expect(rules.map((r) => r.ruleTag)).toEqual([routerNamesRule(T), routerDefaultRule(T), 'own']);
    expect(rules[0]).toEqual({
      ruleTag: routerNamesRule(T),
      inboundTag: [routerInboundTag(T)],
      domain: ['full:a.example', 'full:b.example'],
      outboundTag: routerDirectTag(T),
    });
    expect(rules[1]).toEqual({
      ruleTag: routerDefaultRule(T),
      inboundTag: [routerInboundTag(T)],
      outboundTag: routerDefaultTag(T),
    });
  });

  it('never makes a router outbound the first one', () => {
    // Unmatched traffic goes to the first outbound: a profile with none of its own is refused.
    expect(applySniRouter(profile({ outbounds: [] }), T, desired(), { owned: false }).refused).toBe(
      'no_own_outbound',
    );
    const own = applySniRouter(profile(), T, desired(), { owned: false }).config;
    expect(tags(own.outbounds)[0]).toBe('DIRECT');
  });

  it('is a no-op when reapplied, and replaces its own block when the names change', () => {
    const first = applySniRouter(profile(), T, desired(), { owned: false }).config;
    const again = applySniRouter(first, T, desired(), { owned: true });
    expect(again.changed).toBe(false);
    const grown = applySniRouter(first, T, desired({ names: ['a.example', 'c.example'] }), {
      owned: true,
    });
    expect(grown.changed).toBe(true);
    expect(rulesOf(grown.config)[0]!.domain).toEqual(['full:a.example', 'full:c.example']);
    expect((grown.config.inbounds as unknown[]).length).toBe(3);
  });

  it('refuses pieces under its names that FCP has no record of writing, and strips nothing then', () => {
    const first = applySniRouter(profile(), T, desired(), { owned: false }).config;
    expect(applySniRouter(first, T, desired(), { owned: false }).refused).toBe('tag_collision');
    const strip = applySniRouter(first, T, null, { owned: false });
    expect(strip.changed).toBe(false);
    expect(carriesSniRouter(strip.config, T)).toBe(true);
  });

  it('strips only its own router', () => {
    const one = applySniRouter(profile(), T, desired(), { owned: false }).config;
    const two = applySniRouter(one, 'PRIVACY_REALITY', desired({ port: 10401 }), {
      owned: false,
    }).config;
    const out = applySniRouter(two, T, null, { owned: true });
    expect(out.changed).toBe(true);
    expect(carriesSniRouter(out.config, T)).toBe(false);
    expect(carriesSniRouter(out.config, 'PRIVACY_REALITY')).toBe(true);
    // Stripping the last one gives the profile back byte-for-byte.
    const back = applySniRouter(out.config, 'PRIVACY_REALITY', null, { owned: true }).config;
    expect(canonicalJson(back)).toBe(canonicalJson(profile()));
  });

  it('refuses a port another inbound already listens on', () => {
    const p = profile();
    (p.inbounds as Record<string, unknown>[]).push({ tag: 'X', protocol: 'socks', port: 10400 });
    expect(applySniRouter(p, T, desired(), { owned: false }).refused).toBe('port_taken');
  });

  it('refuses a routing script, a balancer that would catch its outbounds, and a bad tag', () => {
    expect(
      applySniRouter(profile({ routing: { script: 'x' } }), T, desired(), { owned: false }).refused,
    ).toBe('scripted_routing');
    const balanced = profile({
      routing: { balancers: [{ tag: 'b', selector: ['fcpsni-'] }] },
    });
    expect(applySniRouter(balanced, T, desired(), { owned: false }).refused).toBe('tag_collision');
    expect(applySniRouter(profile(), 'bad tag', desired(), { owned: false }).refused).toBe(
      'bad_tag',
    );
  });

  it('refuses a desired router out of range or with a bad guard address', () => {
    for (const d of [
      desired({ port: 40000 }),
      desired({ port: 10500 }),
      desired({ names: [] }),
      desired({ guardAddresses: ['node.example'] }),
      desired({ defaultHost: 'bad host' }),
    ])
      expect(applySniRouter(profile(), T, d, { owned: false }).refused).toBe('bad_desired');
  });

  it('reads back what it wrote', () => {
    const out = applySniRouter(profile(), T, desired(), { owned: false }).config;
    expect(readSniRouter(out, T)).toEqual(desired());
  });
});

describe('routerPortOf', () => {
  it('knows a router target only on loopback in the reserved range', () => {
    expect(routerPortOf(routerTarget(10400))).toBe(10400);
    expect(routerPortOf('127.0.0.1:40000')).toBeNull();
    expect(routerPortOf('cover.example:443')).toBeNull();
    expect(routerPortOf(null)).toBeNull();
  });
});

describe('owned blocks with egress', () => {
  const withRouter = (c: unknown, owned = false) =>
    applySniRouter(c, T, desired(), { owned }).config;
  const withEgress = (c: unknown, owned = false) => applyEgressRoute(c, egress, { owned }).config;

  it('gives an identical config in either write order', () => {
    const a = withEgress(withRouter(profile()));
    const b = withRouter(withEgress(profile()));
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(tags(a.outbounds)).toEqual([
      'DIRECT',
      'BLOCK',
      'fcpwarp',
      'fcpsocks',
      'fcpdrop',
      routerDefaultTag(T),
      routerDirectTag(T),
    ]);
    // Router rules first; egress after the profile's last blackhole rule.
    expect(rulesOf(a).map((r) => r.ruleTag)).toEqual([
      routerNamesRule(T),
      routerDefaultRule(T),
      'own',
      'fcp-egress-private',
      'fcp-egress-quic',
      'fcp-egress',
    ]);
  });

  it('gives the same order with no blackhole rule in the profile', () => {
    const bare = profile({ routing: {} });
    const a = withEgress(withRouter(bare));
    const b = withRouter(withEgress(bare));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(rulesOf(a)[0]!.ruleTag).toBe(routerNamesRule(T));
  });

  it('reapplying either block is no change', () => {
    const both = withEgress(withRouter(profile()));
    expect(applySniRouter(both, T, desired(), { owned: true }).changed).toBe(false);
    expect(applyEgressRoute(both, egress, { owned: true }).changed).toBe(false);
    expect(canonicalJson(orderOwnedBlocks(both))).toBe(canonicalJson(both));
  });

  it('egress never falls back to a router outbound', () => {
    const routed = withRouter(profile({ outbounds: [{ protocol: 'blackhole', tag: 'BLOCK' }] }));
    // No freedom of the profile's own: refused, though the routers are freedom.
    expect(applyEgressRoute(routed, egress, { owned: false }).refused).toBe('no_freedom_outbound');
    const ok = withEgress(withRouter(profile()));
    const balancer = ((ok.routing as any).balancers as any[]).find((b) => b.tag === 'fcp-egress');
    expect(balancer.fallbackTag).toBe('DIRECT');
  });

  it('cover traffic never goes through WARP: egress rules never name the router inbound', () => {
    const both = withEgress(withRouter(profile()));
    for (const r of rulesOf(both).filter((r) => r.ruleTag?.startsWith('fcp-egress')))
      expect(r.inboundTag).not.toContain(routerInboundTag(T));
    // Even when asked to: the router inbound is not a Freedom transport.
    const asked = applyEgressRoute(
      withRouter(profile()),
      { ...egress, inboundTags: ['FREEDOM_REALITY', routerInboundTag(T)] },
      { owned: false },
    ).config;
    for (const r of rulesOf(asked).filter((r) => r.ruleTag?.startsWith('fcp-egress')))
      expect(r.inboundTag).toEqual(
        ['FREEDOM_REALITY', routerInboundTag(T)].filter((t) => t === 'FREEDOM_REALITY'),
      );
  });

  it('stripping the router keeps egress where it was', () => {
    const both = withEgress(withRouter(profile()));
    const out = applySniRouter(both, T, null, { owned: true }).config;
    expect(canonicalJson(out)).toBe(canonicalJson(withEgress(profile())));
    expect(stripSniRouter(both).removed).toBe(true);
  });
});

describe('inboundScope', () => {
  const routed = () => {
    const p = profile();
    (p.inbounds[0]!.streamSettings.realitySettings as any).target = routerTarget(10400);
    return applySniRouter(p, T, desired(), { owned: false }).config;
  };

  it('moves with the transport and its router, not with egress or logging', () => {
    const base = canonicalJson(inboundScope(routed(), T));
    const withEgress = applyEgressRoute(routed(), egress, { owned: false }).config;
    expect(canonicalJson(inboundScope(withEgress, T))).toBe(base);
    const logged = { ...routed(), log: { loglevel: 'warning' } };
    expect(canonicalJson(inboundScope(logged, T))).toBe(base);
    const renamed = applySniRouter(routed(), T, desired({ names: ['a.example'] }), {
      owned: true,
    }).config;
    expect(canonicalJson(inboundScope(renamed, T))).not.toBe(base);
  });

  it('without a router target, is the transport entry alone', () => {
    const s = inboundScope(profile(), T) as { router: unknown };
    expect(s.router).toBeNull();
  });
});
