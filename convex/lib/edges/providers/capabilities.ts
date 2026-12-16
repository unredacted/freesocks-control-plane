/**
 * Declarative per-provider capability record (the backends/capabilities.ts
 * pattern). Generic code branches on these, never on provider ids. Kept from
 * drifting against the adapters by capabilities.test.ts, which cross-checks
 * every flag that has an observable adapter counterpart.
 */
import type { EdgeProviderId } from '../../edgeProviderIds';
import {
  protocolIsHttpTransport,
  type ListenerProto,
  type ListenerStreamTransport,
} from '../protocols';
import type { EdgeSpec } from './types';

export type EdgeLayer = 'l4' | 'l7';
export type EdgeAddressKind = 'ip' | 'hostname';
/**
 * What an account of the provider is FOR. `edge`: it fronts member traffic.
 * `dns`: it holds the records FCP writes for L7 fronts (a front's certificate
 * challenge and traffic name, a front node's origin name) and fronts nothing
 * itself unless the account is set to DNS and fronting (`frontsTraffic`,
 * `frontsAllowed`).
 */
export type EdgeProviderRole = 'edge' | 'dns';
/**
 * How the provider reaches the origin port: `any` (an L4 forwarder dials
 * whatever the listener says), `fixed` (the port follows the origin scheme:
 * 443 for https, 80 for http), `default-or-override` (a default by the zone's
 * encryption mode, any other port through a destination-port override),
 * `web-or-high` (the front's origin setting names the port, which may be 80,
 * 443 or one of 1024-65535: CloudFront's `HTTPPort` / `HTTPSPort`),
 * `any-port` (the front's origin setting names any port 1-65535: EdgeOne's
 * `HttpOriginPort` / `HttpsOriginPort`).
 */
export type OriginPortMode = 'any' | 'fixed' | 'default-or-override' | 'web-or-high' | 'any-port';

export interface EdgeProviderCapabilities {
  /** L4 = a TCP forwarder in front of the node; L7 = a CDN front terminating TLS + HTTP. */
  layer: EdgeLayer;
  role: EdgeProviderRole;
  /** What members connect to: an IP literal (L4) or a hostname (L7). */
  addressKind: EdgeAddressKind;
  /** HTTP-carried stream transports an L7 front can carry (empty for L4: it carries any TCP listener). */
  l7Transports: readonly ListenerStreamTransport[];
  /** Fastly-style: the hostnames' DNS lives in a referenced Cloudflare account. */
  needsDnsAccount: boolean;
  /**
   * EdgeOne-style: a location MAY name a DNS account. A zone the provider
   * hosts gets its records from the provider itself; a zone connected to it
   * by CNAME writes the front's CNAME through a DNS account, whose zone is
   * the location's `dnsZoneId`. Absent = the account is required
   * (`needsDnsAccount`) or never taken.
   */
  optionalDnsAccount?: true;
  /** Cloudflare-style: can host DNS records for other providers' edges. */
  providesDns: boolean;
  /**
   * A DNS provider that can never front member traffic (Gandi LiveDNS: plain
   * DNS, no proxy): `frontsTraffic` is refused on its accounts and
   * `frontsAllowed` is always false. Absent = it can.
   */
  dnsOnly?: true;
  originPortMode: OriginPortMode;
  /** Mutations return a task/operation the adapter polls (`pollStep` present). */
  asyncOps: boolean;
  /** Async deletes: `confirmDestroyed` present. */
  asyncDelete: boolean;
  /** Settings must carry a private network/subnet (the settings schema requires them). */
  needsPrivateNetwork: boolean;
  /** The public side can carry an IPv6 address (the template exposes a family choice). */
  ipv6: boolean;
  /** UDP listeners are supported. `unsupportedTransport` refuses a udp spec otherwise. */
  udp: boolean;
  /** Client idle timeouts are template-configurable (a client-timeout template field exists). */
  idleTimeoutConfigurable: boolean;
  /**
   * `describe()` can report member/backend health (`online`). A provider without
   * it never answers `online`, only `unknown`/`degraded`/`offline`, so a health
   * gate must not wait for `online` from it.
   */
  memberHealth: boolean;
  /**
   * The account's edges can share ONE certificate (Fastly's `*.<zone>`
   * wildcard, `certificateScope`): the adapter reports it (`sharedCertificate`)
   * and the reconcile cron keeps its state on the account.
   */
  sharedCertificates: boolean;
  /**
   * Whether the front can send the origin its own name as Host. `origin` =
   * always, the provider decides it rather than a template option. CloudFront:
   * forwarding the member's Host would make the front check the origin's
   * certificate against the front name, which a node's certificate never
   * carries. `option` = when the template's `overrideHost` says `origin`, which
   * FCP sets on a new front for a node that answers only for its own names
   * (lib/edges/layers.ts `withOriginHost`). Absent = it sends the front name.
   */
  originHostHeader?: 'origin' | 'option';
  /**
   * Paid DDoS protection on an edge's address that FCP can turn on as the edge
   * is made (a template option) and on or off from the edge's page: the
   * adapter has `ddos`. Absent = none.
   */
  ddosProtection?: true;
  /**
   * At most this many of the provider's edges in one location, whatever the
   * location's own cap says (Spectrum: one Worker-origin application per
   * zone). Account picking skips a full location instead of meeting the
   * provider's refusal. Absent = no provider limit.
   */
  edgesPerLocation?: number;
  /**
   * Where a new front's hostname comes from. `pool`: the provider has no API to
   * add a hostname, so an operator adds names at the provider by hand and lists
   * them on the account; a new front takes the next one never taken before
   * (lib/edges/hostnamePool.ts), and a place with none left plans nothing
   * (`hostname_pool_empty`). Absent = FCP makes the name up (lib/edges/hostname.ts).
   */
  hostnameSource?: 'pool';
  /**
   * The edge forwards only once an agent runs ON the node and dials the
   * provider (LocalToNet): FCP makes the tunnel and the node's agent token, and
   * an operator starts the agent from the command FCP shows
   * (lib/edges/agentCommand.ts). Until it connects the edge waits in
   * provisioning (`agent_not_connected`), never published. One token serves
   * every tunnel of the origin on the account, so only the first needs a hand.
   */
  nodeAgent?: true;
  /** Typical wall clock from create to active (informational; bounds `discoverySettleMs`). */
  typicalProvisionMs: number;
  /**
   * Minimum wall clock since a step was first requested before a by-name
   * listing that shows nothing may be promoted to `confirmed_absent` (the
   * provider may still be registering the object). Listing adapters require
   * BOTH ≥2 quiet looks AND this floor.
   */
  discoverySettleMs: number;
}

const MIN = 60_000;

const L4 = {
  layer: 'l4',
  role: 'edge',
  addressKind: 'ip',
  l7Transports: [] as readonly ListenerStreamTransport[],
  needsDnsAccount: false,
  providesDns: false,
  originPortMode: 'any',
  sharedCertificates: false,
} as const satisfies Partial<EdgeProviderCapabilities>;

export const EDGE_PROVIDER_CAPABILITIES: Record<EdgeProviderId, EdgeProviderCapabilities> = {
  gcore: {
    ...L4,
    asyncOps: true,
    asyncDelete: true,
    needsPrivateNetwork: false,
    ipv6: true,
    udp: false,
    idleTimeoutConfigurable: true,
    memberHealth: true,
    ddosProtection: true,
    typicalProvisionMs: 2 * MIN,
    discoverySettleMs: 2 * MIN,
  },
  upcloud: {
    ...L4,
    asyncOps: false,
    asyncDelete: false,
    needsPrivateNetwork: false,
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: true,
    memberHealth: false,
    typicalProvisionMs: 5 * MIN,
    // The create is one synchronous call that can outlive the HTTP timeout and
    // still complete: its service may only be listed a little later.
    discoverySettleMs: MIN,
  },
  // Every change answers at once and is applied afterwards: the LB, backend
  // and frontend steps are polled until the LB is `ready` again (scaleway.ts).
  scaleway: {
    ...L4,
    asyncOps: true,
    asyncDelete: true,
    needsPrivateNetwork: false,
    ipv6: true,
    udp: false,
    idleTimeoutConfigurable: true,
    memberHealth: true,
    typicalProvisionMs: 3 * MIN,
    discoverySettleMs: 0,
  },
  ovh: {
    ...L4,
    asyncOps: true,
    asyncDelete: true,
    needsPrivateNetwork: true,
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: true,
    memberHealth: true,
    typicalProvisionMs: 10 * MIN,
    discoverySettleMs: 5 * MIN,
  },
  // A proxied DNS record in one zone; TLS terminates at the CDN. DNS existence is
  // not origin health, so `memberHealth` is false and publication waits for the
  // front qualification instead.
  cloudflare: {
    layer: 'l7',
    // A DNS account first: fronting member traffic through it is the
    // account's own choice, DNS only unless set otherwise (`frontsAllowed`).
    role: 'dns',
    addressKind: 'hostname',
    // XHTTP packet-up is plain GET + POST requests; the stream modes would need
    // the zone's gRPC switch, which the packet-up proof never depends on.
    l7Transports: ['ws', 'httpupgrade', 'grpc', 'xhttp'],
    // gRPC is proxied only to an origin listening on 443 (`originPortCarriedBy`),
    // and only while the zone's gRPC switch is on: dashboard only, there is no
    // API to read or set it. With it off the CDN answers 403, which the front
    // proof reports as `grpc_disabled`.
    // Source: developers.cloudflare.com/network/grpc-connections/, 2026-10-16.
    needsDnsAccount: false,
    providesDns: true,
    originPortMode: 'default-or-override',
    sharedCertificates: false,
    asyncOps: false,
    asyncDelete: false,
    needsPrivateNetwork: false,
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    typicalProvisionMs: 1 * MIN,
    discoverySettleMs: 0,
  },
  // A service + domain + backend + WebSockets product + TLS subscription, with
  // the DNS records written into a Cloudflare account. Certificate issuance is
  // asynchronous (minutes). The origin port is fixed to the scheme's own (443
  // over TLS, 80 without) and sent explicitly: Fastly's WebSockets guide lists
  // only name/address/use_ssl/override_host, yet dials the backend's `port`,
  // which defaults to 80.
  fastly: {
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: true,
    providesDns: false,
    originPortMode: 'fixed',
    // `overrideHost`: the front name, or the origin's own name.
    originHostHeader: 'option',
    // One `*.<zone>` subscription for every front of the account (`certificateScope`).
    sharedCertificates: true,
    asyncOps: true,
    asyncDelete: true,
    needsPrivateNetwork: false,
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    typicalProvisionMs: 10 * MIN,
    discoverySettleMs: 0,
  },
  // A distribution in front of one origin name, serving the zone's shared ACM
  // wildcard (`*.<zone>`, requested in us-east-1), with the DNS records written
  // into a Cloudflare account. Changes propagate asynchronously (`InProgress`
  // to `Deployed`, minutes), and a delete is disable, wait, delete. WebSocket
  // only: CloudFront proxies an RFC 6455 upgrade over HTTP/1.1 (it needs
  // `Sec-WebSocket-Key`); an HTTP Upgrade transport sends none, and gRPC needs
  // HTTP/2 to the origin, neither proven. The WebSocket idle timeout is fixed
  // at 10 minutes of no bytes from the origin (the node's heartbeat keeps a
  // quiet tunnel open). IPv6 on the viewer side is a distribution switch.
  // Sources: docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/
  // distribution-working-with.websockets.html and cloudfront-limits.html, 2026-10-22.
  cloudfront: {
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: true,
    providesDns: false,
    originPortMode: 'web-or-high',
    // Host is never forwarded: CloudFront sends the origin's own name.
    originHostHeader: 'origin',
    // One ACM `*.<zone>` certificate for every front of the account in a zone.
    sharedCertificates: true,
    asyncOps: true,
    asyncDelete: true,
    needsPrivateNetwork: false,
    ipv6: true,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    typicalProvisionMs: 10 * MIN,
    discoverySettleMs: 0,
  },
  // An acceleration domain in the operator's EdgeOne zone, in front of one
  // origin, with EdgeOne's free certificate for the front's own name. Its
  // record is EdgeOne's (a zone EdgeOne hosts) or written through a DNS
  // account (a zone connected by CNAME). WebSocket only (a zone setting
  // EdgeOne owns; gRPC is not proven through it). The origin's port is the
  // domain's own (`HttpOriginPort` / `HttpsOriginPort`), any of 1-65535 by
  // Tencent's data types (https://intl.cloud.tencent.com/document/product/1145/50547).
  // The Host the
  // node receives is the domain's `HostHeader`: the front name, or the node's
  // own (`overrideHost`). A domain goes `process` to `online` within minutes,
  // the free certificate after the name points at EdgeOne; deletes answer at
  // once. Sources: https://www.tencentcloud.com/document/api/1145/54134 and
  // https://cloud.tencent.com/document/product/1552/90437, 2026-11-15.
  edgeone: {
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: false,
    optionalDnsAccount: true,
    providesDns: false,
    originPortMode: 'any-port',
    originHostHeader: 'option',
    sharedCertificates: false,
    asyncOps: true,
    asyncDelete: false,
    needsPrivateNetwork: false,
    ipv6: true,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    typicalProvisionMs: 15 * MIN,
    discoverySettleMs: 0,
  },
  // A Spectrum application with a Worker origin in one zone: the relay Worker
  // pipes each TCP connection to the node untouched (TLS passes through: a
  // Pro or Business zone gets no TLS options). Cloudflare picks the anycast
  // IPv4 and IPv6 and may change them; they are read over DNS. TCP on one port
  // only, no member health on the wire, and ONE Worker-origin application per
  // zone (`edgesPerLocation`). Creates and deletes answer at once.
  // Sources: developers.cloudflare.com/spectrum/how-to/route-tcp-traffic-to-a-worker/,
  // /spectrum/reference/configuration-options/ and /workers/runtime-apis/handlers/connect/, 2026-11-21.
  cloudflareSpectrum: {
    ...L4,
    asyncOps: false,
    asyncDelete: false,
    needsPrivateNetwork: false,
    // Every application gets an IPv4 and an IPv6; there is no family to choose.
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    edgesPerLocation: 1,
    typicalProvisionMs: 1 * MIN,
    discoverySettleMs: 1 * MIN,
  },
  // A TCP tunnel whose public host and port forward to an agent on the node.
  // The API makes the tunnel at once; the edge serves when the node's agent is
  // connected. The typical build time covers the operator starting the agent
  // by hand on a node's first tunnel: three of it is the rotation's own wall
  // clock (`provisionTimeoutMsOf`). No member health on the wire; LocalToNet
  // offers no address family choice (an IPv4 server address).
  localtonet: {
    ...L4,
    asyncOps: false,
    asyncDelete: false,
    needsPrivateNetwork: false,
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    nodeAgent: true,
    typicalProvisionMs: 40 * MIN,
    // A create that outlived its timeout can still land: give it a minute.
    discoverySettleMs: 1 * MIN,
  },
  // A Project Shield site: Google's reverse proxy in front of ONE origin, made
  // by hand in its dashboard. Shield has no API for a site, its hostnames, its
  // origin or its certificates (the site API reads and sets only reCAPTCHA,
  // address lists, the cache and traffic figures), so FCP builds nothing at
  // Shield: a front is one of the hostnames the operator added to the site
  // (`hostnameSource: 'pool'`), and what FCP makes is its A and AAAA record,
  // through a DNS account, pointing at the site's fixed Shield addresses (a
  // CNAME is not accepted). Then it waits until Shield serves the name with a
  // valid certificate (Shield issues it once the operator's ownership record
  // verifies; about 15 minutes). The origin leg follows the scheme (443 over
  // TLS, 80 without: Shield documents no port setting). The Host the node
  // receives is the site's switch "Send Domain in Host Header": the front name
  // when on, the origin's own address when off; the template says which the
  // operator set (`overrideHost`), FCP cannot set it. WebSocket is not in
  // Shield's documentation: the front qualification (a real tunnel) decides.
  // Sources: support.google.com/project-shield/answer/16854205 (set up),
  // /16854104 (DNS records), /16851908 (host header), /16939254 (origin SSL),
  // /17049346 and /17026475 (site API), read 2026-12-10.
  projectShield: {
    layer: 'l7',
    role: 'edge',
    addressKind: 'hostname',
    l7Transports: ['ws'],
    needsDnsAccount: true,
    providesDns: false,
    originPortMode: 'fixed',
    originHostHeader: 'option',
    sharedCertificates: false,
    hostnameSource: 'pool',
    // The wait for Shield to serve the name is polled.
    asyncOps: true,
    asyncDelete: false,
    needsPrivateNetwork: false,
    // Every hostname gets the site's IPv4 and, where the site has one, its
    // IPv6: the location's, not a template choice.
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    typicalProvisionMs: 15 * MIN,
    discoverySettleMs: 0,
  },
  // LiveDNS: plain DNS, nothing proxied, so a DNS account and never a front
  // (`dnsOnly`). Carries no transport and builds no edge; the layer only says
  // its places are zones (one anycast place, like the CDNs).
  gandi: {
    layer: 'l7',
    role: 'dns',
    addressKind: 'hostname',
    l7Transports: [],
    needsDnsAccount: false,
    providesDns: true,
    dnsOnly: true,
    originPortMode: 'fixed',
    sharedCertificates: false,
    asyncOps: false,
    asyncDelete: false,
    needsPrivateNetwork: false,
    ipv6: false,
    udp: false,
    idleTimeoutConfigurable: false,
    memberHealth: false,
    typicalProvisionMs: 0,
    discoverySettleMs: 0,
  },
};

/**
 * A location's effective live-edge cap: its own, lowered to the provider's
 * `edgesPerLocation` when that is smaller. Null = no cap.
 */
export function locationEdgeCapOf(
  id: EdgeProviderId | string | null | undefined,
  locationCap: number | null | undefined,
): number | null {
  const provider =
    id && id in EDGE_PROVIDER_CAPABILITIES
      ? EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId].edgesPerLocation
      : undefined;
  if (provider === undefined) return locationCap ?? null;
  return locationCap == null ? provider : Math.min(locationCap, provider);
}

/**
 * How long a provider may take to build an edge before the run fails: the
 * shared floor, or three times its typical build time when that is longer.
 * A CDN that deploys a configuration in a quarter of an hour (EdgeOne,
 * CloudFront) can need well past the floor; the fast ones keep the floor.
 */
export function provisionTimeoutMsOf(
  id: EdgeProviderId | string | null | undefined,
  floorMs: number,
): number {
  const caps = id ? EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId] : undefined;
  return Math.max(floorMs, 3 * (caps?.typicalProvisionMs ?? 0));
}

export function edgeLayerOf(id: EdgeProviderId | string | null | undefined): EdgeLayer {
  return id && id in EDGE_PROVIDER_CAPABILITIES
    ? EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId].layer
    : 'l4';
}

export function edgeRoleOf(id: EdgeProviderId | string | null | undefined): EdgeProviderRole {
  return id && id in EDGE_PROVIDER_CAPABILITIES
    ? EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId].role
    : 'edge';
}

/** What `frontsAllowed` reads of an account row. */
export interface FrontingAccount {
  provider: EdgeProviderId | string;
  frontsTraffic?: boolean;
}

/**
 * Whether NEW edges may be placed on this account, and its spares go live. A
 * DNS provider's account fronts member traffic only when it is set to DNS and
 * fronting (`frontsTraffic`); an edge provider's account always does. No
 * account at all fronts nothing. Edges that already exist are never torn down
 * by it.
 */
export function frontsAllowed(account: FrontingAccount | null | undefined): boolean {
  if (!account) return false;
  if (isDnsOnly(account.provider)) return false;
  return edgeRoleOf(account.provider) !== 'dns' || account.frontsTraffic === true;
}

/**
 * Whether the provider's fronts can write their records through a DNS
 * account: always (`needsDnsAccount`), or when a location names one
 * (`optionalDnsAccount`).
 */
export function takesDnsAccount(id: EdgeProviderId | string | null | undefined): boolean {
  if (!id || !(id in EDGE_PROVIDER_CAPABILITIES)) return false;
  const caps = EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId];
  return caps.needsDnsAccount || caps.optionalDnsAccount === true;
}

/**
 * The DNS account's zone a front location (or a frozen intent) writes into:
 * the place's own zone for a provider that always takes a DNS account, the
 * place's `dnsZoneId` (same zone name) for one that only may. Empty when the
 * place writes nothing through a DNS account.
 */
export function dnsZoneOfPlace(
  id: EdgeProviderId | string | null | undefined,
  place: { dnsAccountId?: string; zoneId?: string; zoneName?: string; dnsZoneId?: string },
): { zoneId?: string; zoneName?: string } {
  if (!id || !(id in EDGE_PROVIDER_CAPABILITIES) || !place.dnsAccountId) return {};
  const caps = EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId];
  if (caps.needsDnsAccount) return { zoneId: place.zoneId, zoneName: place.zoneName };
  if (caps.optionalDnsAccount) return { zoneId: place.dnsZoneId, zoneName: place.zoneName };
  return {};
}

/** Whether the provider's edges are served by an agent on the node (`nodeAgent`). */
export function servedByNodeAgent(id: EdgeProviderId | string | null | undefined): boolean {
  return (
    !!id &&
    id in EDGE_PROVIDER_CAPABILITIES &&
    EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId].nodeAgent === true
  );
}

/** Whether a new front of the provider takes its hostname from the account's pool. */
export function hostnameFromPool(id: EdgeProviderId | string | null | undefined): boolean {
  return (
    !!id &&
    id in EDGE_PROVIDER_CAPABILITIES &&
    EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId].hostnameSource === 'pool'
  );
}

/** Whether the provider can never front member traffic (`dnsOnly`). */
export function isDnsOnly(id: EdgeProviderId | string | null | undefined): boolean {
  return (
    !!id &&
    id in EDGE_PROVIDER_CAPABILITIES &&
    EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId].dnsOnly === true
  );
}

export function edgeAddressKindOf(id: EdgeProviderId | string | null | undefined): EdgeAddressKind {
  return id && id in EDGE_PROVIDER_CAPABILITIES
    ? EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId].addressKind
    : 'ip';
}

/**
 * Whether the DNS zone's encryption mode decides how THIS provider's front
 * dials the origin.
 *
 * It does only when the CDN in front of the edge IS the zone's proxy, i.e. a
 * provider that hosts the zone itself (`providesDns`): the mode is that proxy's
 * own origin-leg setting. A front whose records merely live in someone else's
 * zone as unproxied CNAMEs dials the origin by its own service configuration,
 * so the zone's mode says nothing about it and must never refuse it (an
 * `ssl: strict` zone would otherwise block every plaintext origin behind an
 * unrelated CDN).
 */
export function zoneModeGovernsOrigin(id: EdgeProviderId | string | null | undefined): boolean {
  const caps =
    id && id in EDGE_PROVIDER_CAPABILITIES
      ? EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId]
      : undefined;
  return !!caps && caps.layer === 'l7' && caps.providesDns;
}

/**
 * Whether the provider's edges can carry a slot speaking `protocol`. An L4
 * forwarder carries any TCP protocol (the chain constraint on TLS-terminating
 * origins is layers.ts's job); an L7 front carries only the HTTP transports it
 * declares, and, given the listener's origin port, only on a port it dials for
 * that transport (`l7OriginPorts`).
 */
export function protocolCarriedBy(
  id: EdgeProviderId,
  proto: ListenerProto,
  originPort?: number,
): boolean {
  const caps = EDGE_PROVIDER_CAPABILITIES[id];
  if (caps.layer === 'l4') return proto.streamTransport !== 'udp' || caps.udp;
  if (!protocolIsHttpTransport(proto) || !caps.l7Transports.includes(proto.streamTransport))
    return false;
  return originPortCarriedBy(id, proto, originPort);
}

/**
 * Whether an L7 front dials the listener's origin port for its transport: gRPC
 * is carried end to end over HTTP/2 on 443 only (a destination-port override
 * breaks the h2 path; edgeProviderOps `checkOriginPort` refuses the same at
 * provision time). Unknown port = no opinion.
 */
export function originPortCarriedBy(
  id: EdgeProviderId,
  proto: ListenerProto,
  originPort?: number,
): boolean {
  if (EDGE_PROVIDER_CAPABILITIES[id].layer !== 'l7' || originPort === undefined) return true;
  return proto.streamTransport !== 'grpc' || originPort === 443;
}

/**
 * Whether an L7 front can dial this origin port at all, whatever the
 * transport: an `any-port` front 1-65535 (EdgeOne), a `web-or-high` front
 * only 80, 443 and 1024-65535 (CloudFront
 * refuses the other privileged ports). Unknown port = no opinion.
 */
export function originPortDialable(id: EdgeProviderId, port?: number): boolean {
  if (port === undefined) return true;
  const mode = EDGE_PROVIDER_CAPABILITIES[id].originPortMode;
  if (mode === 'any-port') return Number.isInteger(port) && port >= 1 && port <= 65535;
  if (mode !== 'web-or-high') return true;
  return port === 80 || port === 443 || (port >= 1024 && port <= 65535);
}

/**
 * The transport a spec asks for that the provider cannot carry, or null. Every
 * adapter forwards TCP; a `udp` listener is refused before any provider call
 * unless the capability says otherwise.
 */
export function unsupportedTransport(id: EdgeProviderId, spec: EdgeSpec): 'udp' | null {
  const caps = EDGE_PROVIDER_CAPABILITIES[id];
  for (const l of spec.listeners) {
    if ((l.transport ?? 'tcp') === 'udp' && !caps.udp) return 'udp';
  }
  return null;
}

/**
 * Whether a by-name listing that shows nothing may be promoted to
 * `confirmed_absent`: at least two quiet looks AND the provider's settle floor
 * elapsed since the step was first requested. `startedAt` is the step's first
 * request time, or (when a lost settle never stamped it) the claim time /
 * the edge's creation time the caller falls back to; with no reference time
 * at all the floor cannot be proven and the answer is NO.
 */
export function discoveryMaySettle(
  id: EdgeProviderId,
  attempt: number,
  startedAt: number | undefined,
  now = Date.now(),
): boolean {
  if (attempt < 2) return false;
  const floor = EDGE_PROVIDER_CAPABILITIES[id].discoverySettleMs;
  if (floor === 0) return true;
  if (startedAt === undefined) return false;
  return now - startedAt >= floor;
}

/**
 * Whether an edge's described health satisfies a "provider health" gate
 * (verify, publish, standby selection). `online` always does. A provider whose
 * `describe()` cannot see member health (`memberHealth: false`) never answers
 * `online`, so for it anything but `offline` passes — otherwise the gate would
 * wait forever. With the gate off (`requireHealth` false) everything passes.
 * An unknown provider (adopted rows) keeps the strict rule.
 */
export function providerHealthSatisfies(
  id: EdgeProviderId | string | null | undefined,
  health: string | null | undefined,
  requireHealth: boolean,
): boolean {
  if (!requireHealth) return true;
  if (health === 'online') return true;
  const caps =
    id && id in EDGE_PROVIDER_CAPABILITIES
      ? EDGE_PROVIDER_CAPABILITIES[id as EdgeProviderId]
      : undefined;
  return !!caps && !caps.memberHealth && health !== 'offline';
}
