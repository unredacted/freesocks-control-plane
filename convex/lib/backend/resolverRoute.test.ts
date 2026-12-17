import { describe, expect, it } from 'vitest';
import {
  RESOLVER_OUT,
  RESOLVER_RULE,
  applyResolverRoute,
  carriesResolver,
  resolverBlock,
  stripResolver,
} from './resolverRoute';
import { applyEgressRoute, type EgressDesired } from './egressRoute';
import { canonicalJson } from './digest';

const apply = (c: unknown, desired: boolean, owned = true) =>
  applyResolverRoute(c, desired, { owned });

const sniff = { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true };

function profile(extra: Record<string, unknown> = {}) {
  return {
    log: { loglevel: 'none' },
    inbounds: [
      { tag: 'FREEDOM_REALITY', protocol: 'vless', sniffing: sniff },
      { tag: 'PRIVACY_REALITY', protocol: 'vless', sniffing: sniff },
    ],
    outbounds: [
      { protocol: 'freedom', tag: 'DIRECT', settings: { domainStrategy: 'UseIPv4v6' } },
      { protocol: 'blackhole', tag: 'BLOCK' },
    ],
    ...extra,
  };
}

type Rule = { ruleTag?: string; outboundTag?: string; port?: string; network?: string };
const rulesOf = (c: Record<string, unknown>) => (c.routing as { rules: Rule[] }).rules;
const outboundTags = (c: Record<string, unknown>) =>
  (c.outbounds as { tag: string }[]).map((o) => o.tag);

describe('applyResolverRoute', () => {
  it('adds the outbound, the port-53 rule and the dns section', () => {
    const r = apply(profile(), true);
    expect(r.refused).toBeUndefined();
    expect(r.changed).toBe(true);
    expect(outboundTags(r.config)).toEqual(['DIRECT', 'BLOCK', RESOLVER_OUT]);
    const out = (r.config.outbounds as Record<string, unknown>[])[2];
    expect(out).toEqual({
      tag: 'fcpdns',
      protocol: 'dns',
      settings: { address: '127.0.0.1', port: 53, rules: [{ action: 'direct' }] },
    });
    expect(rulesOf(r.config)).toEqual([
      { ruleTag: 'fcp-dns', port: '53', network: 'tcp,udp', outboundTag: 'fcpdns' },
    ]);
    expect(r.config.dns).toEqual({ servers: [{ address: '127.0.0.1', port: 53 }] });
  });

  it('puts the rule before every rule of the profile', () => {
    const r = apply(
      profile({
        routing: {
          domainStrategy: 'AsIs',
          rules: [
            { ip: ['geoip:private'], outboundTag: 'BLOCK' },
            { protocol: ['bittorrent'], outboundTag: 'BLOCK' },
          ],
        },
      }),
      true,
    );
    expect(rulesOf(r.config).map((x) => x.ruleTag ?? x.outboundTag)).toEqual([
      RESOLVER_RULE,
      'BLOCK',
      'BLOCK',
    ]);
    expect((r.config.routing as Record<string, unknown>).domainStrategy).toBe('AsIs');
  });

  it('is no change when written again, and on a key-reordered read-back', () => {
    const once = apply(profile(), true).config;
    expect(apply(once, true).changed).toBe(false);
    const reordered = JSON.parse(canonicalJson(once)) as Record<string, unknown>;
    expect(apply(reordered, true).changed).toBe(false);
  });

  it('strips exactly what it wrote, back to the original bytes', () => {
    const original = profile({
      routing: { rules: [{ ip: ['geoip:private'], outboundTag: 'BLOCK' }] },
    });
    const on = apply(original, true).config;
    const off = apply(on, false);
    expect(off.changed).toBe(true);
    expect(canonicalJson(off.config)).toBe(canonicalJson(original));
    expect(carriesResolver(off.config)).toBe(false);
  });

  it('a strip of a profile that never carried it changes nothing', () => {
    const r = apply(profile(), false);
    expect(r.changed).toBe(false);
    expect(r.refused).toBeUndefined();
  });

  it('a strip empties only the containers it emptied', () => {
    const on = apply(profile(), true).config;
    const off = apply(on, false).config;
    expect(off.routing).toBeUndefined();
    expect(off.dns).toBeUndefined();
  });

  it('refuses an operator dns section, and never strips it', () => {
    const operator = { servers: ['1.1.1.1'] };
    const r = apply(profile({ dns: operator }), true);
    expect(r.refused).toBe('foreign_dns');
    expect(r.changed).toBe(false);
    expect(r.config.dns).toEqual(operator);
    const s = stripResolver(profile({ dns: operator }) as Record<string, unknown>);
    expect(s.removed).toBe(false);
  });

  it('refuses pieces under our names FCP never wrote, and leaves them on a strip', () => {
    const foreign = profile({
      outbounds: [
        { protocol: 'freedom', tag: 'DIRECT' },
        { protocol: 'dns', tag: 'fcpdns' },
      ],
    });
    expect(apply(foreign, true, false).refused).toBe('tag_collision');
    const strip = apply(foreign, false, false);
    expect(strip.changed).toBe(false);
    expect(outboundTags(strip.config)).toEqual(['DIRECT', 'fcpdns']);
  });

  it('refuses a routing script, no outbounds, or not a config', () => {
    expect(apply(profile({ routing: { script: 'x' } }), true).refused).toBe('scripted_routing');
    expect(apply(profile({ outbounds: [] }), true).refused).toBe('no_outbounds');
    expect(apply({ outbounds: [] }, true).refused).toBe('not_a_config');
    expect(apply(null, true).refused).toBe('not_a_config');
  });

  it('a strip works on a profile with an empty inbounds list', () => {
    const on = apply(profile(), true).config;
    const r = apply({ ...on, inbounds: [] }, false);
    expect(r.refused).toBeUndefined();
    expect(carriesResolver(r.config)).toBe(false);
  });

  it('gives the same config whichever of egress and the resolver was written first', () => {
    const desired: EgressDesired = {
      inboundTags: ['FREEDOM_REALITY'],
      rules: ['domain:google.com'],
      dropQuic: true,
      probeUrl: 'https://www.gstatic.com/generate_204',
      port: 40000,
    };
    const egressFirst = applyResolverRoute(
      applyEgressRoute(profile(), desired, { owned: true }).config,
      true,
      { owned: true },
    ).config;
    const resolverFirst = applyEgressRoute(apply(profile(), true).config, desired, {
      owned: true,
    }).config;
    expect(canonicalJson(egressFirst)).toBe(canonicalJson(resolverFirst));
    // The resolver's rule stays first; the egress rules after the profile's blackhole rules.
    expect(rulesOf(egressFirst)[0]!.ruleTag).toBe(RESOLVER_RULE);
    // Writing either again is no change.
    expect(apply(egressFirst, true).changed).toBe(false);
    expect(applyEgressRoute(egressFirst, desired, { owned: true }).changed).toBe(false);
    // The first outbound stays the profile's own.
    expect(outboundTags(egressFirst)[0]).toBe('DIRECT');
  });

  it('a strip of the resolver leaves the egress block whole', () => {
    const desired: EgressDesired = {
      inboundTags: ['FREEDOM_REALITY'],
      rules: ['domain:google.com'],
      dropQuic: false,
      probeUrl: 'https://www.gstatic.com/generate_204',
      port: 40000,
    };
    const routed = applyEgressRoute(profile(), desired, { owned: true }).config;
    const both = apply(routed, true).config;
    expect(canonicalJson(apply(both, false).config)).toBe(canonicalJson(routed));
  });

  it('the block is the same objects every time', () => {
    expect(canonicalJson(resolverBlock())).toBe(canonicalJson(resolverBlock()));
  });
});
