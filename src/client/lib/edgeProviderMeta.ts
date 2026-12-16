/**
 * The provider facts the admin console needs to render an edge, mirrored from
 * `convex/lib/edges/providers/capabilities.ts` (the SPA cannot import convex/).
 * Presentation only: what to call a provider, whether its edges are addressed
 * by IP literal or by hostname, and which HTTP transports an L7 front carries.
 * Every decision that costs money or changes state is still the server's.
 *
 * `edgeProviderMeta.test.ts` pins the record against EDGE_PROVIDER_IDS so a new
 * provider id fails to compile until it has an entry here too.
 */
import {
  type EdgeLayer,
  type EdgeProviderId,
  type ListenerStreamTransport,
} from '../../shared/contracts/edges';

export type EdgeAddressKind = 'ip' | 'hostname';
/**
 * What an account of the provider is for (`role` in capabilities.ts): `edge`
 * fronts member traffic, `dns` holds the records FCP writes for L7 fronts and
 * fronts nothing unless the account is set to DNS and fronting.
 */
export type EdgeProviderRole = 'edge' | 'dns';

export interface EdgeProviderMeta {
  /** What an operator calls the provider (the id stays the wire value). */
  label: string;
  layer: EdgeLayer;
  role: EdgeProviderRole;
  addressKind: EdgeAddressKind;
  /** HTTP-carried protocols this front can carry; empty for an L4 forwarder. */
  l7Transports: readonly ListenerStreamTransport[];
  /** The account needs a DNS account of another provider (Fastly, CloudFront → Cloudflare). */
  needsDnsAccount: boolean;
  /**
   * A location may name a DNS account (EdgeOne: a zone connected by CNAME);
   * its own zones are listed from the account itself.
   */
  optionalDnsAccount?: true;
  /** The account can host DNS records for other providers' edges. */
  providesDns: boolean;
  /** A DNS provider that never fronts traffic (Gandi): no "DNS and fronting" choice. */
  dnsOnly?: true;
  /** The account's fronts can share one wildcard certificate (`certificateScope`). */
  sharedCertificates: boolean;
  /** Paid DDoS protection an edge's page can turn on and off (`ddosProtection`). */
  ddosProtection?: true;
  /**
   * The account may use the token of an account of this provider instead of
   * its own (Cloudflare Spectrum takes a Cloudflare CDN account's).
   */
  tokenFrom?: EdgeProviderId;
  /**
   * An L4 provider whose locations the provider itself checks (a Spectrum
   * zone), as every CDN's are: its Locations card offers "Check again".
   */
  checkedLocations?: true;
  /**
   * A front's hostname comes from a list the operator keeps on the account
   * (`hostnameSource: 'pool'`): the provider has no API to add one.
   */
  hostnamePool?: true;
  /**
   * The provider's edges are served by an agent on the node
   * (`nodeAgent`): an address's details show the command to run there.
   */
  nodeAgent?: true;
}

const L4 = {
  layer: 'l4',
  role: 'edge',
  addressKind: 'ip',
  l7Transports: [],
  needsDnsAccount: false,
  providesDns: false,
  sharedCertificates: false,
} as const satisfies Omit<EdgeProviderMeta, 'label'>;

export const EDGE_PROVIDER_META: Record<EdgeProviderId, EdgeProviderMeta> = {
  gcore: { ...L4, label: 'Gcore', ddosProtection: true },
  upcloud: { ...L4, label: 'UpCloud' },
  scaleway: { ...L4, label: 'Scaleway' },
  ovh: { ...L4, label: 'OVHcloud' },
  cloudflareSpectrum: {
    ...L4,
    label: 'Cloudflare Spectrum',
    tokenFrom: 'cloudflare',
    checkedLocations: true,
  },
  localtonet: { ...L4, label: 'LocalToNet', nodeAgent: true },
  cloudflare: {
    label: 'Cloudflare CDN',
    layer: 'l7',
    role: 'dns',
    addressKind: 'hostname',
    l7Transports: ['ws', 'httpupgrade', 'grpc', 'xhttp'],
    needsDnsAccount: false,
    providesDns: true,
    sharedCertificates: false,
  },
  fastly: {
    label: 'Fastly',
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: true,
    providesDns: false,
    sharedCertificates: true,
  },
  cloudfront: {
    label: 'Amazon CloudFront',
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: true,
    providesDns: false,
    sharedCertificates: true,
  },
  edgeone: {
    label: 'Tencent EdgeOne',
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: false,
    optionalDnsAccount: true,
    providesDns: false,
    sharedCertificates: false,
  },
  projectShield: {
    label: 'Google Project Shield',
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: true,
    providesDns: false,
    sharedCertificates: false,
    hostnamePool: true,
  },
  gandi: {
    label: 'Gandi',
    layer: 'l7',
    role: 'dns',
    addressKind: 'hostname',
    l7Transports: [],
    needsDnsAccount: false,
    providesDns: true,
    dnsOnly: true,
    sharedCertificates: false,
  },
};

/** What a DNS account does, in one sentence (picker, account form, badges). */
export const DNS_ACCOUNT_BLURB =
  'A DNS account holds the records FCP writes for L7 fronts (their certificate challenge and traffic name). It carries no member traffic unless it is set to DNS and fronting.';

/** The same, for a provider that can only hold DNS records (`dnsOnly`). */
export const DNS_ONLY_ACCOUNT_BLURB =
  'A DNS account holds the records FCP writes for L7 fronts (their certificate challenge and traffic name). This provider only does DNS, so it never carries member traffic.';

/** The two things a DNS account can be for, as the account form and page name them. */
export const DNS_ACCOUNT_USES = {
  dns: {
    label: 'DNS only',
    detail:
      'Holds the records FCP writes for other fronts. It never carries member traffic. The default.',
  },
  front: {
    label: 'DNS and fronting',
    detail:
      'Also a CDN front: nodes can be fronted through its zones, as with any L7 provider. Read its terms first: they may not allow proxy traffic.',
  },
} as const;

/**
 * Whether an account fronts member traffic: an edge provider's always does, a
 * DNS provider's only when set to DNS and fronting (`frontsTraffic`).
 */
export function accountFronts(a: { provider: string; frontsTraffic?: boolean }): boolean {
  const meta = EDGE_PROVIDER_META[a.provider as EdgeProviderId];
  if (meta?.dnsOnly) return false;
  return meta?.role !== 'dns' || a.frontsTraffic === true;
}

/** The provider picker's groups, in order: what each kind of account is for. */
export type ProviderGroupId = 'l4' | 'l7' | 'dns';

export interface ProviderGroup {
  id: ProviderGroupId;
  title: string;
  /** One sentence: what an account of this group does. */
  blurb: string;
  providers: EdgeProviderId[];
}

/** Which picker group a provider sits in: its role first, then its layer. */
export function providerGroupOf(id: EdgeProviderId): ProviderGroupId {
  const m = EDGE_PROVIDER_META[id];
  return m.role === 'dns' ? 'dns' : m.layer;
}

/**
 * L4 edge providers, L7 edge providers, DNS providers. A DNS provider is listed
 * ONLY as one (its own layer is what it would front with, if ever allowed).
 * More DNS-only providers are a future group member, not a new group.
 */
export function providerGroups(ids: readonly EdgeProviderId[]): ProviderGroup[] {
  const groups: ProviderGroup[] = [
    {
      id: 'l4',
      title: 'L4 edge providers',
      blurb: 'Load balancers that forward member connections to the node by address.',
      providers: [],
    },
    {
      id: 'l7',
      title: 'L7 edge providers',
      blurb:
        'CDN fronts that carry HTTP transports by hostname. They need a DNS account for their names.',
      providers: [],
    },
    {
      id: 'dns',
      title: 'DNS providers',
      blurb: DNS_ACCOUNT_BLURB,
      providers: [],
    },
  ];
  for (const id of ids) groups.find((g) => g.id === providerGroupOf(id))!.providers.push(id);
  return groups;
}

/**
 * The provider an add-account form opens on: the first EDGE provider whose
 * layer the caller can use (all layers when `layers` is absent). A DNS
 * provider is never the default: it is added on purpose, for a front that
 * needs one ("Add a DNS account first").
 */
export function defaultProviderFor(
  ids: readonly EdgeProviderId[],
  layers?: readonly EdgeLayer[],
): EdgeProviderId {
  const fits = (id: EdgeProviderId) =>
    EDGE_PROVIDER_META[id].role === 'edge' &&
    (layers === undefined || layers.includes(EDGE_PROVIDER_META[id].layer));
  return ids.find(fits) ?? ids.find((id) => EDGE_PROVIDER_META[id].role === 'edge') ?? ids[0]!;
}

/**
 * Whether a provider may give a node new addresses: a WebSocket node takes no
 * load balancer (members would send the node's own name; the server refuses
 * one with `l4_not_for_websocket`). An unknown provider id is left to the server.
 */
export function frontsNode(provider: string, websocketNode: boolean): boolean {
  return !websocketNode || EDGE_PROVIDER_META[provider as EdgeProviderId]?.layer !== 'l4';
}

/** The DNS providers FCP supports today, by name ("Cloudflare"). */
export function dnsProviderNames(ids: readonly EdgeProviderId[]): string[] {
  return ids
    .filter((id) => EDGE_PROVIDER_META[id].role === 'dns')
    .map((id) => EDGE_PROVIDER_META[id].label);
}

/**
 * One line for an edge's addresses: the fronted hostname when there is one,
 * otherwise the IP literals. `-` when the edge has no address yet.
 */
export function addressLine(
  addresses: { v4?: string | null; v6?: string | null; hostname?: string | null },
  separator = ' · ',
): string {
  if (addresses.hostname) return addresses.hostname;
  const parts = [addresses.v4, addresses.v6].filter((x): x is string => !!x);
  return parts.length > 0 ? parts.join(separator) : '-';
}
