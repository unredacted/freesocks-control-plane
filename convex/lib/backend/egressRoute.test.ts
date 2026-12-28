import { describe, expect, it } from 'vitest';
import {
  EGRESS_BALANCER,
  EGRESS_OUT_DROP,
  EGRESS_OUT_WARP,
  EGRESS_RULE_PRIVATE,
  EGRESS_RULE_QUIC,
  EGRESS_RULE_ROUTE,
  applyEgressRoute,
  EGRESS_OUT_SOCKS,
  carriesEgress,
  resolveSelector,
  type EgressDesired,
} from './egressRoute';
import { canonicalJson } from './digest';

/** FCP's record says the block may be its own (the usual case once a row exists). */
const apply = (c: unknown, d: EgressDesired | null, owned = true) =>
  applyEgressRoute(c, d, { owned });

const sniff = { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true };

function profile(extra: Record<string, unknown> = {}) {
  return {
    log: { loglevel: 'none' },
    inbounds: [
      { tag: 'FREEDOM_REALITY', protocol: 'vless', sniffing: sniff },
      { tag: 'FREEDOM_WS', protocol: 'vless', sniffing: sniff },
      { tag: 'FREEDOM_WS_ENC', protocol: 'vless', sniffing: sniff },
      { tag: 'PRIVACY_REALITY', protocol: 'vless', sniffing: sniff },
      { tag: 'HYSTERIA', protocol: 'hysteria', sniffing: sniff },
    ],
    outbounds: [
      { protocol: 'freedom', tag: 'DIRECT', settings: { domainStrategy: 'UseIPv4v6' } },
      { protocol: 'blackhole', tag: 'BLOCK' },
    ],
    ...extra,
  };
}

const desired: EgressDesired = {
  inboundTags: ['FREEDOM_REALITY', 'FREEDOM_WS', 'FREEDOM_WS_ENC'],
  rules: ['domain:google.com', 'domain:youtube.com'],
  dropQuic: true,
  probeUrl: 'https://www.gstatic.com/generate_204',
  port: 40000,
};

type Rule = {
  ruleTag?: string;
  outboundTag?: string;
  balancerTag?: string;
  network?: string;
  inboundTag?: string[];
  ip?: string[];
};
const rulesOf = (c: Record<string, unknown>) => (c.routing as { rules: Rule[] }).rules;

describe('applyEgressRoute', () => {
  it('adds the block to a profile with no routing', () => {
    const out = apply(profile(), desired);
    expect(out.changed).toBe(true);
    expect(out.refused).toBeUndefined();
    const c = out.config;
    expect((c.outbounds as { tag: string }[]).map((o) => o.tag)).toEqual([
      'DIRECT',
      'BLOCK',
      EGRESS_OUT_WARP,
      EGRESS_OUT_SOCKS,
      EGRESS_OUT_DROP,
    ]);
    // WARP is reached through a freedom outbound: it resolves on the node and
    // refuses private results before dialing through the socks proxy.
    const [warp, socks] = (c.outbounds as Record<string, unknown>[]).slice(2);
    expect(warp).toMatchObject({
      protocol: 'freedom',
      streamSettings: { sockopt: { dialerProxy: EGRESS_OUT_SOCKS } },
    });
    // Flat, exactly: Xray 26.12.22 refuses a config with a nested `servers`.
    expect(socks).toEqual({
      tag: EGRESS_OUT_SOCKS,
      protocol: 'socks',
      settings: { address: '127.0.0.1', port: 40000 },
    });
    expect(rulesOf(c).map((r) => r.ruleTag)).toEqual([
      EGRESS_RULE_PRIVATE,
      EGRESS_RULE_QUIC,
      EGRESS_RULE_ROUTE,
    ]);
    const balancer = (c.routing as { balancers: Record<string, unknown>[] }).balancers[0]!;
    expect(balancer).toMatchObject({
      tag: EGRESS_BALANCER,
      selector: [EGRESS_OUT_WARP],
      strategy: { type: 'leastPing' },
      fallbackTag: 'DIRECT',
    });
    expect(c.burstObservatory).toMatchObject({
      subjectSelector: [EGRESS_OUT_WARP],
      pingConfig: { destination: desired.probeUrl, interval: '10s', timeout: '5s', sampling: 2 },
    });
  });

  it('resolves both selectors to exactly the WARP outbound', () => {
    const c = apply(profile(), desired).config;
    expect(resolveSelector(c, [EGRESS_OUT_WARP])).toEqual([EGRESS_OUT_WARP]);
    const obs = c.burstObservatory as { subjectSelector: string[] };
    expect(resolveSelector(c, obs.subjectSelector)).toEqual([EGRESS_OUT_WARP]);
  });

  it('routes only TCP to WARP and only from Freedom transports', () => {
    const rules = rulesOf(apply(profile(), desired).config);
    const route = rules.find((r) => r.ruleTag === EGRESS_RULE_ROUTE)!;
    expect(route.network).toBe('tcp');
    expect(route.balancerTag).toBe(EGRESS_BALANCER);
    for (const r of rules) {
      expect(r.inboundTag).toEqual(['FREEDOM_REALITY', 'FREEDOM_WS', 'FREEDOM_WS_ENC']);
      expect(r.inboundTag).not.toContain('PRIVACY_REALITY');
      expect(r.inboundTag).not.toContain('HYSTERIA');
    }
    const quic = rules.find((r) => r.ruleTag === EGRESS_RULE_QUIC)!;
    expect(quic).toMatchObject({ network: 'udp', outboundTag: EGRESS_OUT_DROP });
    const priv = rules[0]!;
    expect(priv.ruleTag).toBe(EGRESS_RULE_PRIVATE);
    expect(priv.ip).toContain('127.0.0.0/8');
    expect(priv.ip).toContain('::1/128');
    expect(priv.outboundTag).toBe(EGRESS_OUT_DROP);
  });

  it('leaves QUIC alone when dropQuic is off', () => {
    const rules = rulesOf(apply(profile(), { ...desired, dropQuic: false }).config);
    expect(rules.map((r) => r.ruleTag)).toEqual([EGRESS_RULE_PRIVATE, EGRESS_RULE_ROUTE]);
  });

  it('is idempotent, also on a key-reordered read-back', () => {
    const once = apply(profile(), desired).config;
    expect(apply(once, desired).changed).toBe(false);
    // Postgres jsonb reorders object keys on the way back.
    const reordered = JSON.parse(canonicalJson(once)) as Record<string, unknown>;
    expect(apply(reordered, desired).changed).toBe(false);
  });

  it('treats a change of array order as a change', () => {
    const once = apply(profile(), desired).config;
    const swapped = apply(once, {
      ...desired,
      rules: ['domain:youtube.com', 'domain:google.com'],
    });
    expect(swapped.changed).toBe(true);
  });

  it('strips back to the original profile exactly', () => {
    const original = profile();
    const added = apply(original, desired).config;
    expect(carriesEgress(added)).toBe(true);
    const stripped = apply(added, null);
    expect(stripped.changed).toBe(true);
    expect(canonicalJson(stripped.config)).toBe(canonicalJson(original));
    expect(carriesEgress(stripped.config)).toBe(false);
  });

  it('a strip of a profile that never carried the block changes nothing', () => {
    const withEmptyRouting = profile({ routing: {} });
    expect(apply(withEmptyRouting, null).changed).toBe(false);
    expect(apply(profile(), null).changed).toBe(false);
  });

  it("keeps the operator's rules and puts ours after the last deny rule", () => {
    const own = profile({
      routing: {
        domainStrategy: 'IPIfNonMatch',
        rules: [
          { ruleTag: 'ops-ads', domain: ['domain:ads.example'], outboundTag: 'BLOCK' },
          { ruleTag: 'ops-direct', domain: ['domain:example.org'], outboundTag: 'DIRECT' },
          { ruleTag: 'ops-torrent', protocol: ['bittorrent'], outboundTag: 'BLOCK' },
          { ruleTag: 'ops-tail', network: 'tcp,udp', outboundTag: 'DIRECT' },
        ],
        balancers: [{ tag: 'ops-pool', selector: ['DIRECT'] }],
      },
    });
    const out = apply(own, desired).config;
    const routing = out.routing as {
      domainStrategy: string;
      rules: Rule[];
      balancers: { tag: string }[];
    };
    expect(routing.domainStrategy).toBe('IPIfNonMatch');
    expect(routing.rules.map((r) => r.ruleTag)).toEqual([
      'ops-ads',
      'ops-direct',
      'ops-torrent',
      EGRESS_RULE_PRIVATE,
      EGRESS_RULE_QUIC,
      EGRESS_RULE_ROUTE,
      'ops-tail',
    ]);
    expect(routing.balancers.map((b) => b.tag)).toEqual(['ops-pool', EGRESS_BALANCER]);
    // And a strip gives the operator's routing back untouched.
    expect(canonicalJson(apply(out, null).config)).toBe(canonicalJson(own));
  });

  it('refuses a tag the selectors would also catch', () => {
    const c = profile();
    (c.outbounds as unknown[]).push({ tag: 'fcpwarp-backup', protocol: 'freedom' });
    const out = apply(c, desired);
    expect(out.refused).toBe('tag_collision');
    expect(out.changed).toBe(false);
    expect(out.config).toBe(c);
  });

  it('refuses a foreign balancer whose selector catches our outbounds', () => {
    const out = apply(
      profile({ routing: { balancers: [{ tag: 'ops', selector: ['fcp'] }] } }),
      desired,
    );
    expect(out.refused).toBe('tag_collision');
  });

  it('refuses a foreign rule tag in our namespace', () => {
    const out = apply(
      profile({ routing: { rules: [{ ruleTag: 'fcp-egress-mine', outboundTag: 'DIRECT' }] } }),
      desired,
    );
    expect(out.refused).toBe('tag_collision');
  });

  it('refuses a foreign observatory', () => {
    const a = apply(profile({ observatory: { subjectSelector: ['DIRECT'] } }), desired);
    expect(a.refused).toBe('foreign_observatory');
    const b = apply(profile({ burstObservatory: { subjectSelector: ['DIRECT', 'X'] } }), desired);
    expect(b.refused).toBe('foreign_observatory');
  });

  it('refuses a profile with no freedom outbound to fall back to', () => {
    const c = profile();
    c.outbounds = [{ protocol: 'blackhole', tag: 'BLOCK' }];
    expect(apply(c, desired).refused).toBe('no_freedom_outbound');
  });

  it('refuses something that is not a config', () => {
    expect(apply({ outbounds: [] }, desired).refused).toBe('not_a_config');
    expect(apply(null, desired).refused).toBe('not_a_config');
  });

  it('routes only the Freedom transports actually on the profile', () => {
    const out = apply(profile(), {
      ...desired,
      inboundTags: ['FREEDOM_WS', 'GONE_TWIN'],
    });
    expect(rulesOf(out.config)[0]!.inboundTag).toEqual(['FREEDOM_WS']);
  });

  it('with no Freedom transport on the profile, only strips', () => {
    const added = apply(profile(), desired).config;
    const out = apply(added, { ...desired, inboundTags: ['NOT_HERE'] });
    expect(out.noTransports).toBe(true);
    expect(carriesEgress(out.config)).toBe(false);
  });

  it('reports Freedom transports that do not sniff', () => {
    const c = profile();
    (c.inbounds as Record<string, unknown>[])[1] = { tag: 'FREEDOM_WS', protocol: 'vless' };
    expect(apply(c, desired).unsniffed).toEqual(['FREEDOM_WS']);
  });

  it('re-applies over its own earlier block (a probe URL change)', () => {
    const once = apply(profile(), desired).config;
    const next = apply(once, { ...desired, probeUrl: 'https://example.com/204' });
    expect(next.changed).toBe(true);
    expect((next.config.outbounds as unknown[]).length).toBe(5);
    expect(rulesOf(next.config).length).toBe(3);
  });

  describe('a block written before the flat form (nested `servers`)', () => {
    const nested = (c: Record<string, unknown>) => ({
      ...c,
      outbounds: (c.outbounds as { tag: string }[]).map((o) =>
        o.tag === EGRESS_OUT_SOCKS
          ? { ...o, settings: { servers: [{ address: '127.0.0.1', port: 40000 }] } }
          : o,
      ),
    });

    it('is replaced by the flat form, and only that outbound changes', () => {
      const flat = apply(profile(), desired).config;
      const out = apply(nested(flat), desired);
      expect(out.refused).toBeUndefined();
      expect(out.changed).toBe(true);
      expect(canonicalJson(out.config)).toBe(canonicalJson(flat));
      expect(apply(out.config, desired).changed).toBe(false);
    });

    it('is stripped whole', () => {
      const original = profile();
      const strip = apply(nested(apply(original, desired).config), null);
      expect(strip.changed).toBe(true);
      expect(canonicalJson(strip.config)).toBe(canonicalJson(original));
    });

    it('is still left alone where FCP has no record of writing it', () => {
      const c = nested(apply(profile(), desired).config);
      expect(apply(c, desired, false).refused).toBe('tag_collision');
      expect(apply(c, null, false).changed).toBe(false);
    });
  });

  it("never adopts an operator's outbound under one of our names", () => {
    const c = profile();
    (c.outbounds as unknown[]).push({ tag: EGRESS_OUT_WARP, protocol: 'freedom' });
    // No record of FCP writing here: refused, and a strip leaves it alone.
    const add = apply(c, desired, false);
    expect(add.refused).toBe('tag_collision');
    expect(add.config).toBe(c);
    const strip = apply(c, null, false);
    expect(strip.changed).toBe(false);
    expect(carriesEgress(strip.config)).toBe(true);
  });

  it('refuses a profile whose routing is a script', () => {
    const out = apply(profile({ routing: { script: 'return "DIRECT"' } }), desired);
    expect(out.refused).toBe('scripted_routing');
  });

  it('reports transports that sniff without TLS and HTTP, or metadata only', () => {
    const c = profile();
    const inbounds = c.inbounds as Record<string, unknown>[];
    inbounds[0] = { ...inbounds[0], sniffing: { enabled: true, destOverride: ['quic'] } };
    inbounds[1] = { ...inbounds[1], sniffing: { ...sniff, metadataOnly: true } };
    expect(apply(c, desired).unsniffed).toEqual(['FREEDOM_REALITY', 'FREEDOM_WS']);
  });

  it('strips a profile that lost every transport, but never adds to one', () => {
    const added = apply(profile(), desired).config;
    const emptied = { ...added, inbounds: [] };
    const strip = apply(emptied, null);
    expect(strip.refused).toBeUndefined();
    expect(strip.changed).toBe(true);
    expect(carriesEgress(strip.config)).toBe(false);
    expect(apply({ ...profile(), inbounds: [] }, desired).refused).toBe('not_a_config');
    // No inbounds list at all is not a config FCP writes.
    const { inbounds: _gone, ...noList } = added;
    expect(apply(noList, null).refused).toBe('not_a_config');
  });

  it('keeps the socks outbound out of every selector', () => {
    const c = apply(profile(), desired).config;
    expect(resolveSelector(c, [EGRESS_OUT_WARP])).not.toContain(EGRESS_OUT_SOCKS);
  });
});
