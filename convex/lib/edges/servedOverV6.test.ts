/**
 * Served over IPv6 (docs/edges.md "Served over IPv6"): an address blocked in a
 * country over IPv4 whose own IPv6 is PROVEN there is a working address for a
 * steered member there on a render that can emit IPv6. The IPv6 track, the
 * tier, the IPv6-first order in every format (the IPv4 always kept behind it),
 * the steering proof's per-path consistency with the assignment, and what the
 * country view counts. Every value is RFC 5737 / RFC 3849 / `*.example` /
 * documentation ASNs.
 */
import { describe, expect, test } from 'vitest';
import YAML from 'yaml';
import { EDGE_DEFAULTS, defaultClientRule } from '../edgeConfig';
import {
  assignEndpoints,
  edgeTier,
  endpointsFor,
  fnv1a32,
  leadWithV6,
  servedOverV6,
  steeringAvoids,
  type AssignedEndpoint,
  type DeliveryPath,
  type PublishedEdge,
} from './assignment';
import { effectiveRule, renderEdgeEndpoints } from './render';
import type { RenderMatcher } from './render/types';
import type { ListenerProto } from './protocols';
import {
  EMPTY_ADDRESS_TRACK,
  EMPTY_HANDSHAKE_TRACK,
  expireV6Track,
  nextV6Track,
  roundVerdict,
  trackUntil,
  v6ServesIn,
  type RoundRun,
} from './country/verdict';
import {
  buildCountryView,
  type EdgeInput,
  type OriginInput,
  type ViewSettings,
} from './country/view';

const H = 3_600_000;
const NOW = 1_800_000_000_000;
const REALITY: ListenerProto = { protocol: 'vless', streamTransport: 'raw', security: 'reality' };

// --- the IPv6 track --------------------------------------------------------------------------

describe('the round and the IPv6 track', () => {
  const CFG = { minProbes: 3, minNetworks: 2, minControls: 2 };
  const run = (family: 4 | 6, ok: boolean): RoundRun => ({
    source: 'globalping',
    status: 'finished',
    family,
    port: 443,
    address: family === 4 ? '203.0.113.10' : '2001:db8::10',
    probeProtocol: 'tcp',
    results: [
      { country: 'IR', asn: 'AS64500', ok },
      { country: 'IR', asn: 'AS64501', ok },
      { country: 'IR', asn: 'AS64502', ok },
      { country: 'DE', ok: true, control: true },
      { country: 'US', ok: true, control: true },
    ],
  });

  test('IPv4 decides the result, the IPv6 path beside it is its own', () => {
    const v = roundVerdict([run(4, false), run(6, true)], 'IR', CFG, false);
    expect(v.result).toBe('blocked');
    expect(v.v6Result).toBe('proven');
  });

  test('the newest decided IPv6 result stands; an undecided round never overrides it', () => {
    const W = 14 * 24 * H;
    const proven = nextV6Track(undefined, { result: 'proven', at: NOW }, W)!;
    expect(proven).toEqual({ state: 'proven', decidedAt: NOW, until: NOW + W });
    // Thin IPv6 coverage (a source that never takes an IPv6 literal) proves nothing.
    expect(nextV6Track(undefined, { result: 'unknown', at: NOW }, W)).toBeUndefined();
    for (const result of ['unknown', 'down', undefined] as const)
      expect(nextV6Track(proven, { result, at: NOW + H }, W)).toBe(proven);
    expect(nextV6Track(proven, { result: 'blocked', at: NOW + H }, W)?.state).toBe('blocked');
    // Past its window it lapses to unknown.
    expect(expireV6Track(proven, NOW + W)).toEqual({ state: 'unknown', decidedAt: NOW });
    expect(expireV6Track(proven, NOW + W - 1)).toBe(proven);
  });

  test('the expiry clock wakes for the IPv6 track too', () => {
    const address = { ...EMPTY_ADDRESS_TRACK, state: 'blocked' as const, until: NOW + 10 * H };
    expect(trackUntil(address, EMPTY_HANDSHAKE_TRACK)).toBe(NOW + 10 * H);
    expect(
      trackUntil(address, EMPTY_HANDSHAKE_TRACK, { state: 'proven', until: NOW + 2 * H }),
    ).toBe(NOW + 2 * H);
    expect(trackUntil(address, EMPTY_HANDSHAKE_TRACK, { state: 'unknown' })).toBe(NOW + 10 * H);
  });

  test('served over IPv6: a checks block (own or its location) with the IPv6 proven', () => {
    const own = {
      handshake: { state: 'none' as const },
      v6: { state: 'proven' as const, until: NOW + H },
    };
    expect(v6ServesIn({ state: 'blocked', from: 'edge' }, own, NOW)).toEqual({ until: NOW + H });
    expect(v6ServesIn({ state: 'blocked', from: 'group' }, own, NOW)).toEqual({ until: NOW + H });
    // An operator's mark wins over every check.
    expect(v6ServesIn({ state: 'blocked', from: 'mark' }, own, NOW)).toBeNull();
    // Names stopped getting through the address: nothing good about the other family.
    expect(
      v6ServesIn(
        { state: 'blocked', from: 'edge' },
        { ...own, handshake: { state: 'blocked' } },
        NOW,
      ),
    ).toBeNull();
    // Not known over IPv6, lapsed, or not blocked at all.
    expect(
      v6ServesIn({ state: 'blocked', from: 'edge' }, { ...own, v6: undefined }, NOW),
    ).toBeNull();
    expect(v6ServesIn({ state: 'blocked', from: 'edge' }, own, NOW + H)).toBeNull();
    expect(v6ServesIn({ state: 'proven', from: 'edge' }, own, NOW)).toBeNull();
    expect(v6ServesIn({ state: 'blocked', from: 'edge' }, null, NOW)).toBeNull();
  });
});

// --- the assignment --------------------------------------------------------------------------

const keyOf = (i: number) =>
  (fnv1a32(`member:${i}`) >>> 0).toString(16).padStart(8, '0') + 'cd'.repeat(28);
const KEYS = Array.from({ length: 120 }, (_, i) => keyOf(i));

const pub = (
  over: Partial<PublishedEdge> & { edgeId: string; poolIndex: number },
): PublishedEdge => ({
  provider: 'p1',
  listenerId: 'l1',
  listenerKey: 'a1',
  matchRule: { kind: 'remark', remark: 'node-a-relay-a1' },
  proto: REALITY,
  edgePort: 443,
  layer: 'l4',
  addresses: { v4: `203.0.113.${over.poolIndex + 1}` },
  serverNames: [{ sni: 'a.example', status: 'active' }],
  ...over,
});

/** Blocked over IPv4 in IR, its IPv6 proven there. */
const v6Works = pub({
  edgeId: 'v6w',
  poolIndex: 0,
  addresses: { v4: '203.0.113.1', v6: '2001:db8::1' },
  blockedIn: ['IR'],
  v6ProvenIn: ['IR'],
});
/** Blocked in IR, nothing works there. */
const blocked = pub({ edgeId: 'blk', poolIndex: 1, provider: 'p2', blockedIn: ['IR'] });
const OPTS = { now: NOW, preferDistinctProviders: true, includeBackup: true };

describe('the tier', () => {
  test('a working tier only on a render that can emit IPv6', () => {
    expect(edgeTier(v6Works, 'IR')).toBe(2);
    expect(edgeTier(v6Works, 'IR', { canEmitV6: false })).toBe(2);
    expect(edgeTier(v6Works, 'IR', { canEmitV6: true })).toBe(1);
    expect(edgeTier(blocked, 'IR', { canEmitV6: true })).toBe(2);
    // Elsewhere nothing changes.
    expect(edgeTier(v6Works, 'RU', { canEmitV6: true })).toBe(1);
  });

  test('never an IPv6-only address, a CDN front or one without the IPv6 it was proven on', () => {
    expect(servedOverV6({ ...v6Works, addresses: { v6: '2001:db8::1' } }, 'IR', true)).toBe(false);
    expect(
      servedOverV6({ ...v6Works, layer: 'l7', addresses: { hostname: 'f.example' } }, 'IR', true),
    ).toBe(false);
    expect(servedOverV6({ ...v6Works, addresses: { v4: '203.0.113.1' } }, 'IR', true)).toBe(false);
    expect(servedOverV6({ ...v6Works, blockedIn: [] }, 'IR', true)).toBe(false);
  });
});

describe('the assignment', () => {
  const assign = (pool: PublishedEdge[], over: Partial<Parameters<typeof assignEndpoints>[2]>) =>
    KEYS.map((k) => assignEndpoints(k, pool, { ...OPTS, ...over }));

  test('a member there is handed it before a blocked one, led by its IPv6', () => {
    for (const a of assign([v6Works, blocked], { edgeCountry: 'IR', canEmitV6: true })) {
      expect(a.primary?.edge.edgeId).toBe('v6w');
      expect(a.primary?.v6Lead).toBe(true);
      expect(a.primaryTier).toBe(1);
      // A backup blocked there behind a working primary adds nothing.
      expect(a.backup).toBeNull();
    }
  });

  test('a render without IPv6, or no country: exactly the IPv4 walk, never led by IPv6', () => {
    for (const over of [
      { edgeCountry: 'IR', canEmitV6: false },
      { edgeCountry: null, canEmitV6: true },
      { edgeCountry: 'RU', canEmitV6: true },
    ]) {
      const got = assign([v6Works, blocked], over);
      expect(got.some((a) => a.primary?.v6Lead || a.backup?.v6Lead)).toBe(false);
    }
    // Both blocked there over IPv4: the walk spreads members over both, as today.
    const ids = new Set(
      assign([v6Works, blocked], { edgeCountry: 'IR', canEmitV6: false }).map(
        (a) => a.primary?.edge.edgeId,
      ),
    );
    expect(ids).toEqual(new Set(['v6w', 'blk']));
  });

  test('an address proven over IPv4 there still comes first; this one may be its backup', () => {
    const proven = pub({ edgeId: 'ok4', poolIndex: 2, provider: 'p3', provenIn: ['IR'] });
    for (const a of assign([v6Works, blocked, proven], { edgeCountry: 'IR', canEmitV6: true })) {
      expect(a.primary?.edge.edgeId).toBe('ok4');
      expect(a.primary?.v6Lead).toBeUndefined();
      expect(a.backup?.edge.edgeId).toBe('v6w');
      expect(a.backup?.v6Lead).toBe(true);
    }
  });

  test('it shares the not-known tier: members spread over both', () => {
    const notKnown = pub({ edgeId: 'nk', poolIndex: 2, provider: 'p3' });
    const got = assign([v6Works, notKnown], { edgeCountry: 'IR', canEmitV6: true });
    const firsts = new Set(got.map((a) => a.primary?.edge.edgeId));
    expect(firsts).toEqual(new Set(['v6w', 'nk']));
    for (const a of got)
      for (const ep of [a.primary, a.backup])
        if (ep) expect(ep.v6Lead === true).toBe(ep.edge.edgeId === 'v6w');
  });

  test('a replay of fixed roles leads the same way (the account labels)', () => {
    const replay = endpointsFor(KEYS[0]!, v6Works, blocked, {});
    expect(replay.primary?.v6Lead).toBeUndefined();
    const led = leadWithV6(replay, 'IR', true);
    expect(led.primary?.v6Lead).toBe(true);
    expect(led.backup?.v6Lead).toBeUndefined();
    expect(leadWithV6(replay, null, true)).toBe(replay);
    expect(leadWithV6(replay, 'IR', false).primary?.v6Lead).toBeUndefined();
  });
});

describe('the steering proof (`steeringAvoids`) per path', () => {
  const V6: DeliveryPath = { format: 'links', canEmitV6: true };
  const NO_V6: DeliveryPath = { format: 'links', canEmitV6: false };

  test('served over IPv6 on the path: members there are covered with no way around', () => {
    expect(steeringAvoids(v6Works, [v6Works], 'IR', [V6], ['IR'])).toBe(true);
    expect(steeringAvoids(v6Works, [v6Works], 'IR', [NO_V6], ['IR'])).toBe(false);
    expect(steeringAvoids(v6Works, [v6Works], 'IR', [V6, NO_V6], ['IR'])).toBe(false);
    // A mirror without the member's choice is never led by IPv6: it still needs a way around.
    expect(steeringAvoids(v6Works, [v6Works], 'IR', [V6], ['IR'], { universal: true })).toBe(false);
  });

  test('an address served over IPv6 is a way around only where the path emits IPv6', () => {
    expect(steeringAvoids(blocked, [v6Works, blocked], 'IR', [V6], ['IR'])).toBe(true);
    expect(steeringAvoids(blocked, [v6Works, blocked], 'IR', [NO_V6], ['IR'])).toBe(false);
  });

  test('cross-checked against the assignment on the same path', () => {
    for (const path of [V6, NO_V6]) {
      const proof = steeringAvoids(blocked, [v6Works, blocked], 'IR', [path], ['IR']);
      const handedBlocked = KEYS.some(
        (k) =>
          assignEndpoints(k, [v6Works, blocked], {
            ...OPTS,
            includeBackup: false,
            canEmitV6: path.canEmitV6,
            edgeCountry: 'IR',
          }).primary?.edge.edgeId === 'blk',
      );
      expect(proof).toBe(!handedBlocked);
    }
  });
});

// --- the render ------------------------------------------------------------------------------

describe('the render: IPv6 first, the IPv4 kept behind it', () => {
  const NODE = 'node-a';
  const TEMPLATE = `${NODE}-relay-a1`;
  const ORIGIN = '192.0.2.10';
  const UUID = '11111111-2222-3333-4444-555555555555';
  const QS =
    'security=reality&encryption=none&pbk=PUBKEY_BASE64&fp=chrome&sni=old.example&sid=abcd1234&type=tcp&flow=xtls-rprx-vision';
  const templateLink = `vless://${UUID}@${ORIGIN}:443?${QS}#${encodeURIComponent(TEMPLATE)}`;
  const NAME_A = 'shiny-orchestra.names.example';
  const matchers: RenderMatcher[] = [
    {
      listenerKey: 'a1',
      rule: { kind: 'remark', remark: TEMPLATE },
      proto: REALITY,
      originAddress: ORIGIN,
      originPort: 443,
    },
  ];
  const edgeA: PublishedEdge = {
    ...v6Works,
    edgeId: 'eA',
    matchRule: { kind: 'remark', remark: TEMPLATE },
    addresses: { v4: '203.0.113.10', v6: '2001:db8::10' },
    serverNames: [{ sni: 'cdn-a.example', status: 'active' }],
    memberPlace: { name: 'Example City', country: 'BR' },
  };
  const edgeB: PublishedEdge = {
    ...edgeA,
    edgeId: 'eB',
    poolIndex: 1,
    addresses: { v4: '203.0.113.20' },
    blockedIn: [],
    v6ProvenIn: [],
    memberPlace: { name: 'Example Town', country: 'NZ' },
  };
  const P = '🇧🇷 via Example City';
  const PD = `${P} · Domain`;
  const P4 = `${P} · IPv4`;
  const P6 = `${P} · IPv6`;
  const B = '🇳🇿 via Example Town';
  const cfg = { ...EDGE_DEFAULTS.render, enabled: true };
  const linksRule = effectiveRule(cfg, defaultClientRule('v2rayng'));
  const autoRule = effectiveRule(cfg, defaultClientRule('singbox'));
  const mihomoRule = effectiveRule(cfg, defaultClientRule('mihomo'));
  const ends = (
    primary: PublishedEdge,
    lead = true,
  ): { primary: AssignedEndpoint; backup: AssignedEndpoint } => ({
    primary: {
      role: 'primary',
      edge: primary,
      sni: 'cdn-a.example',
      hostHeader: null,
      ...(lead ? { v6Lead: true as const } : {}),
    },
    backup: { role: 'backup', edge: edgeB, sni: 'cdn-b.example', hostHeader: null },
  });
  const named = { ...edgeA, addressName: NAME_A };
  const render = (body: string, over: Partial<Parameters<typeof renderEdgeEndpoints>[0]> = {}) =>
    renderEdgeEndpoints({
      body,
      matchers,
      assigned: ends(edgeA),
      rule: linksRule,
      originAddress: ORIGIN,
      ...over,
    });
  const linesOf = (body: string) =>
    body
      .split('\n')
      .filter((l) => l.startsWith('vless://'))
      .map((l) => [
        decodeURIComponent(l.split('#')[1]!),
        l.slice(l.indexOf('@') + 1, l.lastIndexOf(':443?')),
      ]);
  const singbox = JSON.stringify({
    outbounds: [
      { tag: 'proxy', type: 'selector', outbounds: [TEMPLATE], default: TEMPLATE },
      {
        type: 'vless',
        tag: TEMPLATE,
        server: ORIGIN,
        server_port: 443,
        uuid: UUID,
        flow: 'xtls-rprx-vision',
        tls: {
          enabled: true,
          server_name: 'old.example',
          utls: { enabled: true, fingerprint: 'chrome' },
          reality: { enabled: true, public_key: 'PUBKEY', short_id: 'abcd1234' },
        },
      },
      { tag: 'direct', type: 'direct' },
    ],
  });
  const singboxEntries = (body: string) =>
    (JSON.parse(body) as { outbounds: Array<Record<string, unknown>> }).outbounds
      .filter((o) => o.type === 'vless' && /(^|\s)via\s/.test(String(o.tag)))
      .map((o) => [o.tag, o.server]);
  const mihomo = YAML.stringify({
    proxies: [
      {
        name: TEMPLATE,
        type: 'vless',
        server: ORIGIN,
        port: 443,
        uuid: UUID,
        network: 'tcp',
        tls: true,
        servername: 'old.example',
        flow: 'xtls-rprx-vision',
        'client-fingerprint': 'chrome',
        'reality-opts': { 'public-key': 'PUBKEY', 'short-id': 'abcd1234' },
      },
    ],
    'proxy-groups': [{ name: 'proxy', type: 'select', proxies: [TEMPLATE] }],
    rules: ['MATCH,proxy'],
  });
  const mihomoEntries = (body: string) =>
    (YAML.parse(body) as { proxies: Array<{ name: string; server: string }> }).proxies
      .filter((p) => /(^|\s)via\s/.test(p.name))
      .map((p) => [p.name, p.server]);

  test('a link list of raw IPs: the IPv6 first, the IPv4 after it', () => {
    expect(linesOf(render(templateLink, { assigned: ends(edgeA, false) }).body)).toEqual([
      [P4, '203.0.113.10'],
      [P6, '[2001:db8::10]'],
      [B, '203.0.113.20'],
    ]);
    expect(linesOf(render(templateLink).body)).toEqual([
      [P6, '[2001:db8::10]'],
      [P4, '203.0.113.10'],
      [B, '203.0.113.20'],
    ]);
  });

  test('a named address in a link list: IPv6, then the name, then the backup, then the IPv4', () => {
    expect(linesOf(render(templateLink, { assigned: ends(named) }).body)).toEqual([
      [P6, '[2001:db8::10]'],
      [PD, NAME_A],
      [B, '203.0.113.20'],
      [P4, '203.0.113.10'],
    ]);
  });

  test('sing-box and Mihomo (auto group): the IPv6 leads, the IPv4 is the fallback', () => {
    for (const [lead, want] of [
      [
        false,
        [
          [PD, NAME_A],
          [P6, '2001:db8::10'],
          [B, '203.0.113.20'],
          [P4, '203.0.113.10'],
        ],
      ],
      [
        true,
        [
          [P6, '2001:db8::10'],
          [PD, NAME_A],
          [B, '203.0.113.20'],
          [P4, '203.0.113.10'],
        ],
      ],
    ] as const) {
      const assigned = ends(named, lead);
      expect(singboxEntries(render(singbox, { assigned, rule: autoRule }).body)).toEqual(want);
      expect(mihomoEntries(render(mihomo, { assigned, rule: mihomoRule }).body)).toEqual(want);
    }
    // Raw IPs in an auto group: IPv6, then IPv4.
    expect(singboxEntries(render(singbox, { rule: autoRule }).body)).toEqual([
      [P6, '2001:db8::10'],
      [P4, '203.0.113.10'],
      [B, '203.0.113.20'],
    ]);
  });

  test('a rule that emits no IPv6 keeps the IPv4 order whatever the endpoint says', () => {
    const off = { ...linksRule, ipv6Mode: 'off' as const };
    expect(linesOf(render(templateLink, { rule: off }).body)).toEqual([
      [P, '203.0.113.10'],
      [B, '203.0.113.20'],
    ]);
  });

  test('the backup first: the IPv6 still leads its own endpoint', () => {
    const backupFirst = { ...linksRule, order: 'backup-first' as const };
    expect(linesOf(render(templateLink, { rule: backupFirst }).body)).toEqual([
      [B, '203.0.113.20'],
      [P6, '[2001:db8::10]'],
      [P4, '203.0.113.10'],
    ]);
  });
});

// --- the country view ------------------------------------------------------------------------

describe('the country view', () => {
  const edge = (over: Partial<EdgeInput> = {}): EdgeInput => ({
    edgeId: 'a',
    listenerId: 'L',
    layer: 'l4',
    provider: 'p1',
    location: 'Loc 1',
    status: 'active',
    publication: 'published',
    poolIndex: 0,
    addresses: { v4: '198.51.100.1', v6: '2001:db8::1' },
    countryState: [
      {
        country: 'IR',
        state: 'blocked',
        from: 'edge',
        until: NOW + 24 * H,
        v6Works: { until: NOW + 24 * H },
      },
    ],
    reachability: [],
    evidence: {
      address: { state: 'blocked', decidedAt: NOW - H, until: NOW + 24 * H, blockedRounds: 2 },
      handshake: { state: 'none', pathBatches: [] },
      lastRound: {
        at: NOW - H,
        result: 'blocked',
        ok: 0,
        fail: 3,
        networks: 2,
        controlsOk: 2,
        v6Result: 'proven',
      },
      combined: 'blocked',
    },
    mark: null,
    locationMark: null,
    grade: null,
    ...over,
  });
  const origin = (e: EdgeInput, published: PublishedEdge): OriginInput => ({
    relayId: 'r1',
    slug: 'node-one',
    label: null,
    kind: 'panel-node',
    nodeName: 'node-one',
    enabled: true,
    direct: null,
    listeners: [
      {
        listenerId: 'L',
        key: 'a',
        protocol: 'vless',
        streamTransport: 'raw',
        security: 'reality',
        usable: true,
        sniPick: null,
        names: [{ name: 'n1.example', status: 'active', blockedIn: [], provenIn: [] }],
      },
    ],
    edges: [e],
    published: [published],
  });
  const PUB = pub({
    edgeId: 'a',
    poolIndex: 0,
    listenerId: 'L',
    listenerKey: 'a',
    addresses: { v4: '198.51.100.1', v6: '2001:db8::1' },
    blockedIn: ['IR'],
    v6ProvenIn: ['IR'],
  });
  const S: ViewSettings = {
    now: NOW,
    country: 'IR',
    curated: ['IR', 'RU'],
    steering: true,
    render: true,
    rule: { includeBackup: true, canEmitV6: true, namesPerEndpoint: 1, backupNames: 1 },
    preferDistinctProviders: true,
    minProvenForExclusive: 1,
    sample: 60,
  };

  test('served over IPv6: a working address, members start on its IPv6', () => {
    const v = buildCountryView([origin(edge(), PUB)], () => null, S);
    const o = v.origins[0]!;
    const a = o.listeners[0]!.addresses[0]!;
    expect(a.state).toBe('blocked');
    expect(a.v6).toEqual({ address: '2001:db8::1', state: 'proven', serves: true });
    expect(o.atRisk).toBe(false);
    expect(v.totals).toMatchObject({
      addresses: { proven: 1, blocked: 0, unknown: 0 },
      servedOverV6: 1,
      originsAtRisk: 0,
    });
    const m = o.listeners[0]!.members;
    expect(m.onBlockedFirst).toBe(0);
    expect(m.onBlockedAddress).toBe(0);
    expect(m.onV6First).toBe(1);
  });

  test('steering off: still a working address in the body, but members start on its IPv4', () => {
    const v = buildCountryView([origin(edge(), PUB)], () => null, { ...S, steering: false });
    const o = v.origins[0]!;
    expect(o.atRisk).toBe(false);
    expect(o.listeners[0]!.members.onBlockedFirst).toBe(1);
    expect(o.listeners[0]!.members.onV6First).toBe(0);
  });

  test('no IPv6 in the body, or the IPv6 proof lapsed: blocked as before', () => {
    const noV6 = buildCountryView([origin(edge(), PUB)], () => null, {
      ...S,
      rule: { ...S.rule, canEmitV6: false },
    });
    expect(noV6.origins[0]!.atRisk).toBe(true);
    expect(noV6.origins[0]!.listeners[0]!.addresses[0]!.v6?.serves).toBe(false);
    expect(noV6.origins[0]!.listeners[0]!.members.onBlockedFirst).toBe(1);
    const lapsed = edge({
      countryState: [
        {
          country: 'IR',
          state: 'blocked',
          from: 'edge',
          until: NOW + 24 * H,
          v6Works: { until: NOW - 1 },
        },
      ],
    });
    const v = buildCountryView([origin(lapsed, { ...PUB, v6ProvenIn: undefined })], () => null, S);
    expect(v.origins[0]!.atRisk).toBe(true);
    expect(v.totals.servedOverV6).toBe(0);
  });
});
