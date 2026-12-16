/**
 * Drift guard between the origin capability record and the adapters. Every flag
 * with an observable adapter counterpart is cross-checked here: async flags
 * against the optional methods, `needsPrivateNetwork` against the settings
 * schema, `ipv6`/`idleTimeoutConfigurable` against the template fields,
 * `memberHealth` against what describe() reports for a healthy balancer,
 * `discoverySettleMs` against a first-look absence, `udp` against the
 * transport refusal. Plus: every planned step is discoverable and uniquely
 * named; template schemas default a fully valid params object.
 */
import { afterEach, describe, expect, test, vi } from 'vitest';
import { EDGE_PROVIDER_IDS } from '../../edgeProviderIds';
import { EDGE_PLACEMENT_SCHEMAS, EDGE_SETTINGS_SCHEMAS } from '../accountSettings';
import { jsonRes, mockFetch } from '../testing/mockFetch';
import {
  EDGE_PROVIDER_CAPABILITIES,
  discoveryMaySettle,
  dnsZoneOfPlace,
  edgeRoleOf,
  originPortDialable,
  frontsAllowed,
  isDnsOnly,
  originPortCarriedBy,
  protocolCarriedBy,
  provisionTimeoutMsOf,
  takesDnsAccount,
  unsupportedTransport,
} from './capabilities';
import { EDGE_PROVIDERS } from './registry';
import { EDGE_PROVIDER_META } from '../../../../src/client/lib/edgeProviderMeta';
import { __setScalewayApiFactory } from './scaleway';
import { __setSpectrumResolver } from './cloudflareSpectrum';
import { __resetOvhSkewCache } from './ovh';
import type { EdgeSpec, EdgeProviderConfig, Ledger } from './types';
import {
  LISTENER_COMBOS,
  LISTENER_STREAM_TRANSPORT_IDS,
  protocolIsHttpTransport,
  type ListenerProto,
} from '../protocols';

const proto = (
  protocol: ListenerProto['protocol'],
  streamTransport: ListenerProto['streamTransport'],
  security: ListenerProto['security'],
): ListenerProto => ({ protocol, streamTransport, security });
const REALITY = proto('vless', 'raw', 'reality');
const PLAIN = proto('shadowsocks', 'raw', 'none');
const UDP = proto('hysteria2', 'udp', 'tls');

afterEach(() => {
  vi.unstubAllGlobals();
  __setScalewayApiFactory(null);
  __resetOvhSkewCache();
  __setSpectrumResolver(null);
});

const spec: EdgeSpec = {
  name: 'fcp-relay-test-0123abcd',
  listeners: [{ edgePort: 443, members: [{ address: '198.51.100.7', port: 443 }] }],
};

const CONFIGS: Record<(typeof EDGE_PROVIDER_IDS)[number], EdgeProviderConfig> = {
  gcore: { type: 'gcore', apiKey: 'k', projectId: 1, regionId: 2 },
  upcloud: { type: 'upcloud', token: 't', zone: 'de-fra1' },
  scaleway: {
    type: 'scaleway',
    accessKey: 'SCW1',
    secretKey: 's',
    projectId: 'p',
    zone: 'fr-par-1',
  },
  ovh: {
    type: 'ovh',
    applicationKey: 'ak',
    applicationSecret: 'as',
    consumerKey: 'ck',
    endpoint: 'ovh-eu',
    serviceName: 'svc',
    regionName: 'GRA9',
    networkId: 'n',
    subnetId: 's',
    gatewayId: 'g',
  },
  cloudflare: {
    type: 'cloudflare',
    apiToken: 'SECRET_CF',
    zoneId: '0123456789abcdef0123456789abcdef',
    zoneName: 'example.org',
  },
  cloudflareSpectrum: {
    type: 'cloudflareSpectrum',
    apiToken: 'SECRET_SPECTRUM',
    zoneId: '0123456789abcdef0123456789abcdef',
    zoneName: 'example.org',
  },
  fastly: {
    type: 'fastly',
    apiToken: 'SECRET_FASTLY',
    certificateAuthority: 'certainly',
    dns: {
      apiToken: 'SECRET_CF',
      zoneId: '0123456789abcdef0123456789abcdef',
      zoneName: 'example.org',
      accountId: 'acct',
    },
  },
  cloudfront: {
    type: 'cloudfront',
    accessKeyId: 'AKIAEXAMPLEEXAMPLE00',
    secretAccessKey: 'SECRET_AWS',
    certificateScope: 'wildcard',
    dns: {
      apiToken: 'SECRET_CF',
      zoneId: '0123456789abcdef0123456789abcdef',
      zoneName: 'example.org',
      accountId: 'acct',
    },
  },
  gandi: {
    type: 'gandi',
    apiToken: 'SECRET_GANDI',
    zoneId: 'example.org',
    zoneName: 'example.org',
  },
  edgeone: {
    type: 'edgeone',
    secretId: 'AKIDfcptestkey01',
    secretKey: 'SECRET_TENCENT',
    zoneId: 'zone-2abcdef01234',
    zoneName: 'example.org',
  },
  projectShield: {
    type: 'projectShield',
    apiKey: 'SECRET_SHIELD',
    siteId: '1234567890123456',
    hostnames: ['one.example.org'],
    zoneId: '0123456789abcdef0123456789abcdef',
    zoneName: 'example.org',
    ipv4: '203.0.113.10',
  },
  localtonet: {
    type: 'localtonet',
    apiKey: 'SECRET_LOCALTONET',
    serverCode: 'DE',
    agentToken: { name: 'fcp-agent-node', token: 'SECRETAGENTTOKEN0123456789abcdefg' },
  },
};

/** L4 providers only (the balancer-shaped tests below); L7 fronts have their own checks. */
const L4_IDS = EDGE_PROVIDER_IDS.filter((id) => EDGE_PROVIDER_CAPABILITIES[id].layer === 'l4');
/** L7 providers that can front (a DNS-only provider carries nothing: its own test below). */
const L7_IDS = EDGE_PROVIDER_IDS.filter(
  (id) => EDGE_PROVIDER_CAPABILITIES[id].layer === 'l7' && !EDGE_PROVIDER_CAPABILITIES[id].dnsOnly,
);
const DNS_ONLY_IDS = EDGE_PROVIDER_IDS.filter((id) => EDGE_PROVIDER_CAPABILITIES[id].dnsOnly);

/** Valid settings per provider WITH a private network where the schema knows one. */
const SETTINGS_WITH_NETWORK: Record<(typeof EDGE_PROVIDER_IDS)[number], Record<string, unknown>> = {
  gcore: { projectId: 1, regionId: 2, networkId: 'n', subnetId: 's' },
  upcloud: { zone: 'de-fra1' },
  scaleway: { accessKey: 'SCWXXXXXXXXXXXXXXXXX', zone: 'fr-par-1' },
  ovh: {
    applicationKey: 'ak',
    endpoint: 'ovh-eu',
    serviceName: 'svc',
    regionName: 'GRA9',
    networkId: 'n',
    subnetId: 's',
  },
  cloudflare: { zoneId: '0123456789abcdef0123456789abcdef', zoneName: 'example.org' },
  cloudflareSpectrum: { zoneId: '0123456789abcdef0123456789abcdef', zoneName: 'example.org' },
  fastly: {
    dnsAccountId: 'acct',
    zoneId: '0123456789abcdef0123456789abcdef',
    zoneName: 'example.org',
  },
  cloudfront: {
    accessKeyId: 'AKIAEXAMPLEEXAMPLE00',
    dnsAccountId: 'acct',
    zoneId: '0123456789abcdef0123456789abcdef',
    zoneName: 'example.org',
  },
  gandi: { zoneId: 'example.org', zoneName: 'example.org' },
  edgeone: {
    secretId: 'AKIDfcptestkey01',
    zoneId: 'zone-2abcdef01234',
    zoneName: 'example.org',
  },
  projectShield: {
    siteId: '1234567890123456',
    dnsAccountId: 'acct',
    zoneId: '0123456789abcdef0123456789abcdef',
    zoneName: 'example.org',
    ipv4: '203.0.113.10',
  },
  localtonet: { serverCode: 'DE' },
};

const lbLedger: Ledger = {
  steps: [],
  resources: [
    { stepId: 'lb', kind: 'lb', resourceId: 'lb-1', ownership: 'created', deleteState: 'present' },
  ],
};

/** One JSON object that reads as a healthy, active balancer under every adapter's field names. */
const HEALTHY_LB = {
  id: 'lb-1',
  uuid: 'lb-1',
  name: spec.name,
  provisioning_status: 'ACTIVE',
  operating_status: 'ONLINE',
  provisioningStatus: 'ACTIVE',
  operatingStatus: 'ONLINE',
  operational_state: 'running',
  nodes: [{ operational_state: 'running' }],
  vip_address: '203.0.113.5',
  floatingIp: { id: 'fip', ip: '203.0.113.5' },
};

/** A Spectrum application as Cloudflare's envelope carries it (its addresses come from DNS). */
const HEALTHY_SPECTRUM_APP = {
  success: true,
  errors: [],
  messages: [],
  result: { id: 'lb-1', dns: { type: 'CNAME', name: 'abc.example.org' }, protocol: 'tcp/443' },
};

/** A started LocalToNet tunnel whose agent is connected, on a kept public port. */
const HEALTHY_TUNNEL = {
  id: 1,
  title: spec.name,
  status: 1,
  connectionStatus: true,
  serverIp: '203.0.113.5',
  serverPort: 30443,
  isReserved: true,
};

/** The application's name resolves (Spectrum reads its addresses over DNS). */
function healthySpectrumDns() {
  __setSpectrumResolver(() => ({
    resolveCname: async () => ['0123456789abcdef0123456789abcdef.pacloudflare.com'],
    resolve4: async () => ['203.0.113.5'],
    resolve6: async () => ['2001:db8::5'],
  }));
}

function healthyScalewayApi() {
  const list = (items: unknown[]) => Object.assign(Promise.resolve({}), { all: async () => items });
  __setScalewayApiFactory(
    () =>
      ({
        getLb: async () => ({
          id: 'lb-1',
          status: 'ready',
          ip: [{ id: 'ip', ipAddress: '203.0.113.5' }],
        }),
        getLbStats: async () => ({
          backendServersStats: [{ ip: '198.51.100.7', lastHealthCheckStatus: 'passed' }],
        }),
        listLbs: () => list([]),
        listIPs: () => list([]),
      }) as never,
  );
}

describe('origin capability record ⇔ adapters', () => {
  test('every provider id has a capability row and an adapter', () => {
    for (const id of EDGE_PROVIDER_IDS) {
      expect(EDGE_PROVIDER_CAPABILITIES[id]).toBeDefined();
      expect(EDGE_PROVIDERS[id].id).toBe(id);
    }
  });

  test.each([...EDGE_PROVIDER_IDS])('%s: async flags mirror optional methods', (id) => {
    const caps = EDGE_PROVIDER_CAPABILITIES[id];
    const p = EDGE_PROVIDERS[id];
    expect(caps.asyncOps).toBe(!!p.pollStep);
    expect(caps.asyncDelete).toBe(!!p.confirmDestroyed);
    // A provider whose fronts can share one certificate reports it to the account.
    expect(caps.sharedCertificates).toBe(!!p.sharedCertificate);
    // DDoS protection: the edge page's card and the template option need the methods.
    expect(caps.ddosProtection === true).toBe(!!p.ddos);
  });

  test.each([...EDGE_PROVIDER_IDS])(
    '%s: needsPrivateNetwork mirrors the placement schema requiring network + subnet',
    (id) => {
      const { networkId: _n, subnetId: _s, ...without } = SETTINGS_WITH_NETWORK[id];
      expect(
        EDGE_PLACEMENT_SCHEMAS[id].safeParse({ ...SETTINGS_WITH_NETWORK[id], type: id }).success,
      ).toBe(true);
      const okWithout = EDGE_PLACEMENT_SCHEMAS[id].safeParse({ ...without, type: id }).success;
      expect(okWithout).toBe(!EDGE_PROVIDER_CAPABILITIES[id].needsPrivateNetwork);
    },
  );

  test.each([...L7_IDS])('%s: L7 flags are coherent', (id) => {
    const caps = EDGE_PROVIDER_CAPABILITIES[id];
    expect(caps.addressKind).toBe('hostname');
    expect(caps.l7Transports.length).toBeGreaterThan(0);
    // l7Transports names STREAM transports from the catalogue, HTTP-carried ones only.
    for (const t of caps.l7Transports) {
      expect(LISTENER_STREAM_TRANSPORT_IDS).toContain(t);
      expect(protocolIsHttpTransport(proto('vless', t, 'tls'))).toBe(true);
      expect(protocolCarriedBy(id, proto('vless', t, 'tls'))).toBe(true);
    }
    // Every catalogued combination: carried iff its stream transport is declared.
    for (const c of LISTENER_COMBOS) {
      expect(protocolCarriedBy(id, c), `${id} ${c.key}`).toBe(
        c.isHttpTransport && caps.l7Transports.includes(c.streamTransport),
      );
    }
    expect(protocolCarriedBy(id, REALITY)).toBe(false);
    expect(protocolCarriedBy(id, PLAIN)).toBe(false);
    expect(protocolCarriedBy(id, UDP)).toBe(false);
    // gRPC behind a CDN rides HTTP/2 to an origin on 443 only; the other
    // transports take whatever port the origin-port mode reaches.
    const grpc = proto('vless', 'grpc', 'tls');
    expect(originPortCarriedBy(id, grpc, 443)).toBe(true);
    expect(originPortCarriedBy(id, grpc, 2083)).toBe(false);
    expect(originPortCarriedBy(id, grpc)).toBe(true);
    expect(originPortCarriedBy(id, proto('vless', 'ws', 'tls'), 2083)).toBe(true);
    if (caps.l7Transports.includes('grpc')) {
      expect(protocolCarriedBy(id, grpc, 443)).toBe(true);
      expect(protocolCarriedBy(id, grpc, 8443)).toBe(false);
    }
    expect(caps.originPortMode).not.toBe('any');
    // DNS is provided by exactly the providers others can reference.
    expect(caps.needsDnsAccount && caps.providesDns).toBe(false);
    // The template exposes the hostname label settings, unless the front's
    // name is not FCP's to make up (it comes from the account's pool).
    const keys = EDGE_PROVIDERS[id].templateFields.map((f) => f.key);
    expect(keys.includes('labelLength')).toBe(caps.hostnameSource !== 'pool');
  });

  test.each([...L4_IDS])(
    '%s: L4 flags are coherent and carry any TCP listener; UDP only when declared',
    (id) => {
      const caps = EDGE_PROVIDER_CAPABILITIES[id];
      expect(caps.addressKind).toBe('ip');
      expect(caps.l7Transports).toEqual([]);
      expect(caps.originPortMode).toBe('any');
      expect(caps.needsDnsAccount).toBe(false);
      for (const c of LISTENER_COMBOS) {
        expect(protocolCarriedBy(id, c), `${id} ${c.key}`).toBe(c.transport === 'tcp' || caps.udp);
      }
      expect(protocolCarriedBy(id, REALITY)).toBe(true);
      expect(protocolCarriedBy(id, PLAIN)).toBe(true);
      expect(protocolCarriedBy(id, proto('vless', 'ws', 'tls'))).toBe(true);
      expect(protocolCarriedBy(id, proto('vless', 'grpc', 'tls'))).toBe(true);
      // A forwarder carries gRPC bytes on any port: the 443 rule is a CDN's.
      expect(protocolCarriedBy(id, proto('vless', 'grpc', 'tls'), 8446)).toBe(true);
      expect(protocolCarriedBy(id, UDP)).toBe(caps.udp);
    },
  );

  test.each([...DNS_ONLY_IDS])(
    '%s: a DNS-only provider is a DNS account that carries nothing and builds nothing',
    async (id) => {
      const caps = EDGE_PROVIDER_CAPABILITIES[id];
      expect(caps.role).toBe('dns');
      expect(caps.providesDns).toBe(true);
      expect(caps.needsDnsAccount).toBe(false);
      expect(caps.l7Transports).toEqual([]);
      for (const c of LISTENER_COMBOS) expect(protocolCarriedBy(id, c), c.key).toBe(false);
      expect(isDnsOnly(id)).toBe(true);
      const p = EDGE_PROVIDERS[id];
      expect(() => p.planProvision(CONFIGS[id] as never, spec, {} as never)).toThrow();
      expect(p.planDestroy(CONFIGS[id] as never, lbLedger)).toEqual([]);
      expect(await p.inventory(CONFIGS[id] as never)).toEqual({
        loadBalancers: [],
        ips: [],
        flavors: [],
      });
    },
  );

  test('a DNS provider (role dns) hosts DNS and fronts only when its account is set to front', () => {
    for (const id of EDGE_PROVIDER_IDS) {
      const caps = EDGE_PROVIDER_CAPABILITIES[id];
      if (caps.role === 'dns') {
        expect(caps.providesDns).toBe(true);
        expect(frontsAllowed({ provider: id })).toBe(false);
        expect(frontsAllowed({ provider: id, frontsTraffic: false })).toBe(false);
        // A DNS-only provider never fronts, even on a row that says it does.
        expect(frontsAllowed({ provider: id, frontsTraffic: true })).toBe(!caps.dnsOnly);
      } else {
        // An edge provider's account always fronts, whatever the row says.
        expect(frontsAllowed({ provider: id })).toBe(true);
        expect(frontsAllowed({ provider: id, frontsTraffic: false })).toBe(true);
      }
      // A provider that needs a DNS account is itself an edge provider.
      if (caps.needsDnsAccount) expect(caps.role).toBe('edge');
    }
    expect(edgeRoleOf('cloudflare')).toBe('dns');
    expect(edgeRoleOf('unknown-provider')).toBe('edge');
  });

  test('a DNS account is required (Fastly, CloudFront), optional (EdgeOne) or never taken', () => {
    expect(takesDnsAccount('fastly')).toBe(true);
    expect(takesDnsAccount('cloudfront')).toBe(true);
    expect(takesDnsAccount('edgeone')).toBe(true);
    expect(takesDnsAccount('cloudflare')).toBe(false);
    expect(takesDnsAccount('gcore')).toBe(false);
    for (const id of EDGE_PROVIDER_IDS) {
      const caps = EDGE_PROVIDER_CAPABILITIES[id];
      // Never both, and never a DNS provider itself.
      expect(caps.needsDnsAccount && caps.optionalDnsAccount === true).toBe(false);
      if (caps.optionalDnsAccount) expect(caps.providesDns).toBe(false);
    }
    const place = {
      dnsAccountId: 'acct',
      zoneId: 'zone-2abcdef01234',
      zoneName: 'example.org',
      dnsZoneId: 'f'.repeat(32),
    };
    // EdgeOne's zone is its own; the DNS account writes into its own zone of the same name.
    expect(dnsZoneOfPlace('edgeone', place)).toEqual({
      zoneId: 'f'.repeat(32),
      zoneName: 'example.org',
    });
    expect(dnsZoneOfPlace('fastly', place)).toEqual({
      zoneId: 'zone-2abcdef01234',
      zoneName: 'example.org',
    });
    expect(dnsZoneOfPlace('edgeone', { ...place, dnsAccountId: undefined })).toEqual({});
  });

  test('the provision timeout is the floor, or three times a slow provider’s typical build', () => {
    const MIN = 60_000;
    // EdgeOne typically takes 15 min, and can take past the 20-minute floor.
    expect(provisionTimeoutMsOf('edgeone', 20 * MIN)).toBe(45 * MIN);
    // A fast provider keeps the floor.
    expect(provisionTimeoutMsOf('gcore', 20 * MIN)).toBe(20 * MIN);
    // An unknown id or none keeps the floor.
    expect(provisionTimeoutMsOf('nope', 20 * MIN)).toBe(20 * MIN);
    expect(provisionTimeoutMsOf(undefined, 20 * MIN)).toBe(20 * MIN);
    for (const id of EDGE_PROVIDER_IDS)
      expect(provisionTimeoutMsOf(id, 20 * MIN)).toBe(
        Math.max(20 * MIN, 3 * EDGE_PROVIDER_CAPABILITIES[id].typicalProvisionMs),
      );
  });

  test('origin ports: EdgeOne dials 1-65535, CloudFront 80, 443 and 1024 up', () => {
    expect(originPortDialable('edgeone', 808)).toBe(true);
    expect(originPortDialable('edgeone', 1)).toBe(true);
    expect(originPortDialable('edgeone', 0)).toBe(false);
    expect(originPortDialable('edgeone', 65536)).toBe(false);
    expect(originPortDialable('cloudfront', 808)).toBe(false);
    expect(originPortDialable('cloudfront', 8443)).toBe(true);
  });

  test('a DNS account reference always points at a providesDns provider', () => {
    const dnsProviders = EDGE_PROVIDER_IDS.filter(
      (id) => EDGE_PROVIDER_CAPABILITIES[id].providesDns,
    );
    expect(dnsProviders.length).toBeGreaterThan(0);
    for (const id of EDGE_PROVIDER_IDS)
      if (EDGE_PROVIDER_CAPABILITIES[id].needsDnsAccount)
        expect(
          EDGE_SETTINGS_SCHEMAS[id].safeParse({ ...SETTINGS_WITH_NETWORK[id], type: id }).success,
        ).toBe(true);
  });

  test.each([...EDGE_PROVIDER_IDS])(
    '%s: ipv6 + idleTimeoutConfigurable mirror the template fields',
    (id) => {
      const keys = EDGE_PROVIDERS[id].templateFields.map((f) => f.key);
      // The PUBLIC side's family (an option preferring IPv6 toward the node is not one).
      expect(keys.some((k) => /^(ipv6|ipFamily)$/.test(k))).toBe(
        EDGE_PROVIDER_CAPABILITIES[id].ipv6,
      );
      expect(keys.some((k) => /timeoutClient/i.test(k))).toBe(
        EDGE_PROVIDER_CAPABILITIES[id].idleTimeoutConfigurable,
      );
    },
  );

  test.each([...L4_IDS])(
    '%s: memberHealth mirrors whether describe() reports a healthy balancer as online',
    async (id) => {
      mockFetch((c) =>
        c.path.endsWith('/auth/time')
          ? jsonRes(1_700_000_000)
          : c.path.includes('/spectrum/apps/')
            ? jsonRes(HEALTHY_SPECTRUM_APP)
            : c.path.startsWith('/api/v2/tunnels/')
              ? jsonRes(HEALTHY_TUNNEL)
              : jsonRes(HEALTHY_LB),
      );
      healthyScalewayApi();
      healthySpectrumDns();
      const d = await EDGE_PROVIDERS[id].describe(CONFIGS[id], lbLedger);
      expect(d.state).toBe('active');
      expect(d.health === 'online').toBe(EDGE_PROVIDER_CAPABILITIES[id].memberHealth);
    },
  );

  test.each([...L4_IDS])(
    '%s: a first quiet look is unresolved (a lost create may not be listed yet)',
    async (id) => {
      // Empty listings under every shape: gcore `{results}`, others arrays.
      mockFetch((c) =>
        c.path.endsWith('/auth/time')
          ? jsonRes(1_700_000_000)
          : c.path.startsWith('/cloud/v1/')
            ? jsonRes({ results: [] })
            : c.path.includes('/ip_address')
              ? jsonRes({ ip_addresses: { ip_address: [] } })
              : jsonRes([]),
      );
      healthyScalewayApi();
      const p = EDGE_PROVIDERS[id];
      const caps = EDGE_PROVIDER_CAPABILITIES[id];
      const planTpl =
        id === 'ovh'
          ? { ...(p.defaultTemplate as Record<string, unknown>), flavorId: 'small' }
          : p.defaultTemplate;
      const lbStep = p
        .planProvision(CONFIGS[id], spec, planTpl)
        .find((s) => s.kind === 'create_lb')!;
      const first = await p.discover(
        CONFIGS[id],
        lbStep,
        spec,
        {
          steps: [
            {
              ...lbStep,
              stepId: lbStep.id,
              state: 'unresolved',
              attempt: 1,
              startedAt: Date.now(),
            },
          ],
          resources: [],
        },
        1,
      );
      expect(first.status).toBe('unresolved');
      expect(caps.discoverySettleMs).toBeLessThanOrEqual(caps.typicalProvisionMs);
    },
  );

  test.each([...EDGE_PROVIDER_IDS])('%s: udp mirrors the transport refusal', (id) => {
    const udpSpec: EdgeSpec = {
      ...spec,
      listeners: [{ ...spec.listeners[0], transport: 'udp' }],
    };
    expect(unsupportedTransport(id, udpSpec)).toBe(
      EDGE_PROVIDER_CAPABILITIES[id].udp ? null : 'udp',
    );
    expect(unsupportedTransport(id, spec)).toBeNull();
    expect(
      unsupportedTransport(id, {
        ...spec,
        listeners: [{ ...spec.listeners[0], transport: 'tcp' }],
      }),
    ).toBeNull();
  });

  test('discoveryMaySettle needs two looks and the settle floor; without a reference time the floor cannot be proven', () => {
    const now = 10_000_000;
    const settle = EDGE_PROVIDER_CAPABILITIES.gcore.discoverySettleMs;
    expect(discoveryMaySettle('gcore', 1, now - settle * 2, now)).toBe(false);
    expect(discoveryMaySettle('gcore', 2, now - settle + 1, now)).toBe(false);
    expect(discoveryMaySettle('gcore', 2, now - settle, now)).toBe(true);
    // A lost settle that never stamped startedAt must NOT let a 40-second-old
    // create be declared absent (review R1): the caller supplies a fallback time.
    expect(discoveryMaySettle('gcore', 2, undefined, now)).toBe(false);
    // A zero floor (authoritative listings) settles on the look count alone.
    expect(discoveryMaySettle('scaleway', 2, undefined, now)).toBe(true);
    expect(discoveryMaySettle('scaleway', 2, now, now)).toBe(true);
    expect(discoveryMaySettle('scaleway', 1, now - 60 * 60_000, now)).toBe(false);
  });

  test.each([...L4_IDS])('%s: default template validates and steps are well-formed', (id) => {
    const p = EDGE_PROVIDERS[id];
    const tpl = p.templateSchema.parse(p.defaultTemplate);
    expect(tpl).toEqual(p.defaultTemplate);
    // Field descriptors point at real template keys: present in the parsed
    // default, or an option added later (optional, its default declared).
    const shape = (p.templateSchema as unknown as { shape: Record<string, unknown> }).shape;
    for (const f of p.templateFields) {
      const head = f.key.split('.')[0]!;
      expect(Object.keys(shape)).toContain(head);
      // A key missing from the parsed default is an option added later: optional,
      // with the default it stands for declared on the field (or none sent).
      if (!(head in (tpl as Record<string, unknown>))) expect(f.hidden).not.toBe(true);
    }
    // OVH's default lacks the required flavor; give it one for planning.
    const planTpl = id === 'ovh' ? { ...(tpl as Record<string, unknown>), flavorId: 'small' } : tpl;
    const steps = p.planProvision(CONFIGS[id], spec, planTpl);
    expect(steps.length).toBeGreaterThan(0);
    expect(new Set(steps.map((s) => s.id)).size).toBe(steps.length);
    for (const s of steps) {
      expect(['by_name', 'by_tag', 'none']).toContain(s.discoverability);
      expect(s.resourceName.startsWith(spec.name)).toBe(true);
    }
    // At most one undiscoverable allocating step per plan (operator-resolved).
    expect(steps.filter((s) => s.discoverability === 'none').length).toBeLessThanOrEqual(1);
  });
});

describe('location checks in the admin', () => {
  test.each([...L4_IDS])(
    '%s: the Locations card offers "Check again" exactly when the adapter checks a location',
    (id) => {
      expect(EDGE_PROVIDER_META[id].checkedLocations === true).toBe(
        typeof EDGE_PROVIDERS[id].checkLocation === 'function',
      );
    },
  );
});
