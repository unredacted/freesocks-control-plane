/**
 * The WIRE CONTRACT: every HTTP endpoint FCP's edge adapters call, per provider.
 *
 * Why this exists. Four of the six adapters are hand-rolled and two drive
 * vendor SDKs, so the set of endpoints FCP depends on is otherwise spread over
 * six files and two node_modules trees. A provider's API change, an SDK upgrade
 * that moves a path, or a new call slipped into an adapter are all invisible in
 * review; here they are one diff. `wireContract.test.ts` drives each adapter's
 * FULL lifecycle against a recording HTTP transport and asserts both directions:
 * every recorded request matches exactly one entry below, and every entry below
 * is exercised by the lifecycle (so the table cannot list endpoints nothing
 * calls). "Exactly one" is what keeps an entry honest: a request that also
 * satisfied a sibling entry would count that sibling as exercised after its own
 * use was gone.
 * `docs/edges.md` carries the rendered table, pinned by the same test.
 *
 * Paths are RegExp SOURCES matched against the request path (no host, no query),
 * with `[^/]+` where an id, a name or a version number goes. Query and body keys
 * are the ones that must be PRESENT (extra keys are fine): they pin filters,
 * pagination and the fields an allocating call cannot lose. `withoutQuery`
 * names keys that must be ABSENT, to tell two uses of one path apart.
 *
 * Each entry's `source` is the vendor documentation the calls were read from,
 * with the date, so a reviewer can check a shape against the vendor rather than
 * against another hand-written mock.
 */
import type { EdgeProviderId } from '../../edgeProviderIds';

export interface WireCall {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  /** RegExp source matched against the URL path; `[^/]+` stands for an id. */
  path: string;
  /** What FCP uses the call for (one short clause, no provider-choice detail). */
  purpose: string;
  /** Query keys that must be present on every such call. */
  query?: string[];
  /** Query keys that must be absent: what sets this entry apart from one on the same path that requires them. */
  withoutQuery?: string[];
  /** Top-level body keys that must be present when the call sends a body. */
  body?: string[];
  /**
   * AWS JSON protocol (ACM): every call is `POST /` and names its operation
   * in the `X-Amz-Target` header, which must equal this.
   */
  target?: string;
  /**
   * Tencent Cloud API 3.0 (EdgeOne): every call is `POST /` and names its
   * action in the `X-TC-Action` header, which must equal this.
   */
  action?: string;
}

export interface WireContract {
  /** Vendor documentation (or generated SDK source) the calls were read from, with a date. */
  source: string;
  calls: WireCall[];
}

/** What the test observed on the wire, reduced to what the contract talks about. */
export interface ObservedCall {
  method: string;
  path: string;
  queryKeys?: readonly string[];
  bodyKeys?: readonly string[];
  /** The `X-Amz-Target` header of an AWS JSON protocol call. */
  target?: string;
  /** The `X-TC-Action` header of a Tencent Cloud API call. */
  action?: string;
}

export const WIRE_CONTRACTS: Record<EdgeProviderId, WireContract> = {
  // --- L4: Gcore Cloud load balancers ------------------------------------------------
  gcore: {
    source:
      'https://api.gcore.com/docs/cloud (Cloud API v1), 2026-09-16; https://docs.gcore.com/api-reference/cloud/load-balancers/ (list load balancer flavors, preview load balancer price), 2026-10-22; https://docs.gcore.com/api-reference/cloud/ddos-protection/ (DDoS protection), 2026-11-12',
    calls: [
      {
        method: 'GET',
        path: '^/cloud/v1/loadbalancers/[^/]+/[^/]+$',
        purpose: 'list load balancers: credential test, region check, discovery by name, inventory',
      },
      {
        method: 'POST',
        path: '^/cloud/v1/loadbalancers/[^/]+/[^/]+$',
        purpose: 'create the load balancer with its TCP listener, pool and health monitor',
        body: ['name', 'flavor', 'listeners', 'tags'],
      },
      {
        method: 'GET',
        path: '^/cloud/v1/loadbalancers/[^/]+/[^/]+/[^/]+$',
        purpose: 'read one load balancer: describe, inspect, delete confirmation',
      },
      {
        method: 'DELETE',
        path: '^/cloud/v1/loadbalancers/[^/]+/[^/]+/[^/]+$',
        purpose: 'delete the load balancer (answers with a task)',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/tasks/[^/]+$',
        purpose: 'poll the create or delete task and read the resources it created',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/floatingips/[^/]+/[^/]+$',
        purpose: 'list floating IPs (inventory)',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/floatingips/[^/]+/[^/]+/[^/]+$',
        purpose: 'read a floating IP back after its delete',
      },
      {
        method: 'DELETE',
        path: '^/cloud/v1/floatingips/[^/]+/[^/]+/[^/]+$',
        purpose: 'release the floating IP the load balancer held',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/lbflavors/[^/]+/[^/]+$',
        purpose: 'list load balancer flavors (inventory, the location form)',
        withoutQuery: ['include_prices'],
      },
      {
        method: 'GET',
        path: '^/cloud/v1/lbflavors/[^/]+/[^/]+$',
        purpose: 'the flavors with their list prices, shown or hidden (price read)',
        query: ['include_prices'],
      },
      {
        method: 'POST',
        path: '^/cloud/v2/pricing/[^/]+/[^/]+/loadbalancers$',
        purpose: 'price preview of a flavor the list does not price, a few at most (price read)',
        body: ['flavor'],
      },
      {
        method: 'GET',
        path: '^/cloud/v1/projects$',
        purpose: 'credential test without a location; the projects the key can see (location form)',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/regions$',
        purpose: 'location form: the regions the key can see',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/networks/[^/]+/[^/]+$',
        purpose: 'location form: private networks for a private VIP',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/subnets/[^/]+/[^/]+$',
        purpose: 'location form: the subnets of those networks',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/ddos/accessibility/[^/]+$',
        purpose: 'DDoS protection: whether the region offers it',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/ddos/profile-templates/[^/]+$',
        purpose: "DDoS protection: the region's profile templates",
      },
      {
        method: 'GET',
        path: '^/cloud/v1/ddos/profiles/[^/]+/[^/]+$',
        purpose:
          'DDoS protection: the profiles on an address (step, discovery, destroy, edge page)',
      },
      {
        method: 'POST',
        path: '^/cloud/v1/ddos/profiles/[^/]+/[^/]+$',
        purpose: "DDoS protection: protect the edge's public IPv4 with a template",
        body: ['profile_template', 'ip_address'],
      },
      {
        method: 'PATCH',
        path: '^/cloud/v1/ddos/profiles/[^/]+/[^/]+/[^/]+$',
        purpose: "DDoS protection: switch a profile's template (edge page)",
        body: ['profile_template', 'ip_address'],
      },
      {
        method: 'POST',
        path: '^/cloud/v1/ddos/profiles/[^/]+/[^/]+/[^/]+/action$',
        purpose: 'DDoS protection: turn a profile on or off, with or without BGP',
        body: ['active', 'bgp'],
      },
      {
        method: 'DELETE',
        path: '^/cloud/v1/ddos/profiles/[^/]+/[^/]+/[^/]+$',
        purpose: 'DDoS protection: delete a profile (destroy, edge page)',
      },
      {
        method: 'GET',
        path: '^/cloud/v1/pricing/[^/]+/ddos$',
        purpose: "DDoS protection: the feature's list price (edge page)",
      },
    ],
  },

  // --- L4: UpCloud managed load balancers ---------------------------------------------
  upcloud: {
    source:
      'https://developers.upcloud.com/1.3/ (Managed Load Balancer, Pricing, Accounts), 2026-10-22',
    calls: [
      {
        method: 'GET',
        path: '^/1\\.3/account$',
        purpose: "credential test; the key's own username (price read)",
      },
      {
        method: 'GET',
        path: '^/1\\.3/account/details/[^/]+$',
        purpose: "the account's billing currency, the price list's (price read)",
      },
      {
        method: 'GET',
        path: '^/1\\.3/price$',
        purpose: 'the price list, per zone, in cents an hour (price read)',
      },
      { method: 'GET', path: '^/1\\.3/zone$', purpose: 'location form: the zones' },
      {
        method: 'POST',
        path: '^/1\\.3/load-balancer$',
        purpose: 'create the service with its TCP frontend and backend inline',
        body: ['name', 'plan', 'zone', 'frontends', 'backends'],
      },
      {
        method: 'GET',
        path: '^/1\\.3/load-balancer$',
        purpose: 'list services, page by page: discovery by name and inventory',
        query: ['limit', 'offset'],
      },
      {
        method: 'GET',
        path: '^/1\\.3/load-balancer/plans$',
        purpose: 'list the service plans, page by page (inventory and price read)',
        query: ['limit', 'offset'],
      },
      {
        method: 'GET',
        path: '^/1\\.3/load-balancer/(?!plans$)[^/]+$',
        purpose: 'read one service: describe, inspect, attachment check',
      },
      {
        method: 'DELETE',
        path: '^/1\\.3/load-balancer/(?!plans$)[^/]+$',
        purpose: 'delete the service (idempotent; re-issued until it answers 404)',
      },
      {
        method: 'POST',
        path: '^/1\\.3/load-balancer/[^/]+/ip-addresses$',
        purpose: 'delegate the floating IP to the service',
        body: ['address', 'network_name'],
      },
      {
        method: 'POST',
        path: '^/1\\.3/ip_address$',
        purpose: 'allocate the floating IPv4 that is published',
        body: ['ip_address'],
      },
      {
        method: 'GET',
        path: '^/1\\.3/ip_address$',
        purpose: 'list IP addresses: unknown-outcome discovery and inventory',
      },
      {
        method: 'DELETE',
        path: '^/1\\.3/ip_address/[^/]+$',
        purpose: 'release the floating IP',
      },
    ],
  },

  // --- L4: Scaleway load balancers (official SDK, zoned API) ---------------------------
  scaleway: {
    source:
      'https://www.scaleway.com/en/developers/api/load-balancer/zoned-api/ via @scaleway/sdk-lb v1, 2026-09-16; https://www.scaleway.com/en/developers/api/iam/ (api-keys), 2026-10-22; https://www.scaleway.com/en/developers/api/product-catalog/public-catalog/ and its generated client (scaleway-sdk-js `packages_generated/product_catalog`, v2alpha1), 2026-10-22',
    calls: [
      {
        method: 'GET',
        path: '^/product-catalog/v2alpha1/public-catalog/products$',
        purpose:
          "the public product catalog, unauthenticated (an alpha API): the zone's load balancer nodes and IPv4 priced an hour (price read)",
        query: ['product_types', 'zone', 'page_size'],
      },
      {
        method: 'GET',
        path: '^/iam/v1alpha1/api-keys/[^/]+$',
        purpose:
          "credential test: the API key's default project (a location with no Project id creates there)",
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/lbs$',
        purpose: 'list load balancers: credential test, discovery by name, inventory',
      },
      {
        method: 'POST',
        path: '^/lb/v1/zones/[^/]+/lbs$',
        purpose: 'create the load balancer over the already allocated IPs',
        body: ['name', 'type', 'ip_ids', 'project_id'],
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/lbs/[^/]+$',
        purpose:
          'read one load balancer: the wait for a ready LB around every change, describe, inspect, delete confirmation',
      },
      {
        method: 'DELETE',
        path: '^/lb/v1/zones/[^/]+/lbs/[^/]+$',
        purpose: 'delete the load balancer without releasing its IPs',
        query: ['release_ip'],
      },
      {
        method: 'POST',
        path: '^/lb/v1/zones/[^/]+/ips$',
        purpose: 'allocate a flexible IP (v4, and v6 when the template asks)',
        body: ['project_id', 'tags'],
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/ips$',
        purpose: 'list flexible IPs: discovery by tag and inventory',
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/ips/[^/]+$',
        purpose: 'read a flexible IP back after its release',
      },
      {
        method: 'DELETE',
        path: '^/lb/v1/zones/[^/]+/ips/[^/]+$',
        purpose: 'release a flexible IP',
      },
      {
        method: 'POST',
        path: '^/lb/v1/zones/[^/]+/lbs/[^/]+/backends$',
        purpose: 'create the TCP backend pointing at the origin',
        body: ['name', 'forward_protocol', 'forward_port', 'server_ip'],
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/lbs/[^/]+/backends$',
        purpose: 'list backends: discovery by name and inspect',
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/backends/[^/]+$',
        purpose: 'read a backend back after its delete',
      },
      {
        method: 'DELETE',
        path: '^/lb/v1/zones/[^/]+/backends/[^/]+$',
        purpose: 'delete the backend',
      },
      {
        method: 'POST',
        path: '^/lb/v1/zones/[^/]+/lbs/[^/]+/frontends$',
        purpose: 'create the frontend on the edge port',
        body: ['name', 'inbound_port', 'backend_id'],
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/lbs/[^/]+/frontends$',
        purpose: 'list frontends: discovery by name and inspect',
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/frontends/[^/]+$',
        purpose: 'read a frontend back: after its delete, and before it is saved again',
      },
      {
        method: 'PUT',
        path: '^/lb/v1/zones/[^/]+/frontends/[^/]+$',
        purpose:
          'save the frontend again with the fields it was read back with (a new address the outside check finds unreachable)',
        body: ['name', 'inbound_port', 'backend_id'],
      },
      {
        method: 'DELETE',
        path: '^/lb/v1/zones/[^/]+/frontends/[^/]+$',
        purpose: 'delete the frontend',
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/lbs/[^/]+/stats$',
        purpose: 'backend health for describe and inspect',
      },
      {
        method: 'GET',
        path: '^/lb/v1/zones/[^/]+/lb-types$',
        purpose:
          'list load balancer types (inventory; the price read when the catalog does not answer)',
      },
    ],
  },

  // --- L4: OVHcloud public cloud load balancers (signed requests) -----------------------
  ovh: {
    source:
      'https://api.ovh.com/console/ (/cloud/project/{serviceName}), 2026-09-16; https://eu.api.ovh.com/1.0/order.json (/order/catalog/public/cloud) and https://eu.api.ovh.com/1.0/me.json (/me), 2026-10-22',
    calls: [
      {
        method: 'GET',
        path: '^/1\\.0/auth/time$',
        purpose: 'server clock for the request signature (cached, unsigned)',
      },
      {
        method: 'GET',
        path: '^/1\\.0/me$',
        purpose: "the account's subsidiary, whose catalog it is priced in (price read)",
      },
      {
        method: 'GET',
        path: '^/1\\.0/order/catalog/public/cloud$',
        purpose:
          'the public cloud catalog, unsigned: balancer and floating IP prices in micro-cents (price read, kept an hour)',
        query: ['ovhSubsidiary'],
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project$',
        purpose: 'credential test without a location; the project ids (location form)',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+$',
        purpose: 'credential test in a location and the project label in the location form',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region$',
        purpose: 'location form: the regions of the project',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/network/private$',
        purpose: 'location form: the private networks',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/network/private/[^/]+/subnet$',
        purpose: 'location form: the subnets of a private network',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/operation$',
        purpose: 'in-flight balancer operations: absence is never confirmed during one',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/operation/[^/]+$',
        purpose: 'poll the compound create operation',
      },
      {
        method: 'POST',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/loadbalancing/loadbalancer$',
        purpose: 'create the balancer with its network, floating IP and listener inline',
        body: ['flavorId', 'name', 'network', 'listeners'],
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/loadbalancing/loadbalancer$',
        purpose: 'list balancers: discovery by name and inventory',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/loadbalancing/loadbalancer/[^/]+$',
        purpose: 'read one balancer: describe, inspect, delete confirmation',
      },
      {
        method: 'DELETE',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/loadbalancing/loadbalancer/[^/]+$',
        purpose: 'delete the balancer',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/loadbalancing/loadbalancer/[^/]+/stats$',
        purpose: 'balancer statistics (inspect)',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/loadbalancing/flavor$',
        purpose: 'list balancer flavors (inventory, the location form, price read)',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/floatingip$',
        purpose: 'find the floating IP the compound create minted, by its description marker',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/floatingip/[^/]+$',
        purpose: 'read a floating IP back after its delete',
      },
      {
        method: 'DELETE',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/floatingip/[^/]+$',
        purpose: 'release the floating IP',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/gateway$',
        purpose: 'find the gateway the compound create minted, by its FCP name',
      },
      {
        method: 'GET',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/gateway/[^/]+$',
        purpose: 'read a gateway back after its delete',
      },
      {
        method: 'DELETE',
        path: '^/1\\.0/cloud/project/[^/]+/region/[^/]+/gateway/[^/]+$',
        purpose: 'delete the gateway the compound create minted',
      },
    ],
  },

  // --- L7: Cloudflare (own zone) + the DNS writes a Fastly edge makes here --------------
  cloudflare: {
    source: 'https://developers.cloudflare.com/api/ via cloudflare@7.1.0, 2026-09-16',
    calls: [
      {
        method: 'GET',
        path: '^/client/v4/user/tokens/verify$',
        purpose: 'credential test: the token is active',
      },
      {
        // An account-owned token is unknown to the user endpoint (1000); it
        // verifies here. Source: developers.cloudflare.com/api/resources/accounts/
        // subresources/tokens/methods/verify/ via cloudflare@7.1.0, 2026-10-20.
        method: 'GET',
        path: '^/client/v4/accounts/[^/]+/tokens/verify$',
        purpose: 'credential test: an account-owned token is active',
      },
      {
        method: 'GET',
        path: '^/client/v4/zones$',
        purpose:
          'credential test (one page) and the account catalog (paged, up to 1,000): the zones the token reaches',
        query: ['page', 'per_page'],
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+$',
        purpose:
          "location check: the zone is readable, active and not paused (also a DNS account's zone read)",
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/settings/(ssl|websockets|cname_flattening)$',
        purpose:
          "location check: zone encryption mode and WebSockets setting (recorded, not required); a front's DNS zone flattening every CNAME, which hides certificate validation records",
      },
      {
        // Source: developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/,
        // /network/pseudo-ipv4/, /network/ip-geolocation/, 2026-10-21.
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/settings/(min_tls_version|pseudo_ipv4|ip_geolocation)$',
        purpose:
          'location check of a fronting account: lowest TLS version, Pseudo IPv4 and IP geolocation (recorded, never changed)',
      },
      {
        method: 'POST',
        path: '^/client/v4/zones/[^/]+/dns_records$',
        purpose:
          'create the proxied record that IS the edge; also the ACME and traffic records a Fastly edge writes into this zone',
        body: ['type', 'name', 'content', 'proxied', 'ttl', 'comment'],
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/dns_records$',
        purpose:
          'look one name up (unknown-outcome discovery, CAA preflight), including for a Fastly edge',
        query: ['name.exact', 'per_page'],
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/dns_records$',
        purpose: 'paged sweep of proxied records for the import inventory',
        query: ['page', 'per_page', 'proxied'],
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/dns_records/[^/]+$',
        purpose: 'read the record back: describe, inspect, import inspection, delete confirmation',
      },
      {
        method: 'DELETE',
        path: '^/client/v4/zones/[^/]+/dns_records/[^/]+$',
        purpose: 'delete the record (a Fastly edge deletes its records here too)',
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/rulesets/phases/http_request_origin/entrypoint$',
        purpose:
          'read the origin-rules entry point (404 = none yet), and the rule an imported hostname already carries',
      },
      {
        method: 'PUT',
        path: '^/client/v4/zones/[^/]+/rulesets/phases/http_request_origin/entrypoint$',
        purpose: 'bootstrap the entry point with our one origin rule, under the zone lock',
        body: ['rules'],
      },
      {
        // Source: developers.cloudflare.com/rules/transform/request-header-modification/create-api/,
        // 2026-10-21.
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/rulesets/phases/http_request_late_transform/entrypoint$',
        purpose:
          'read the request-header Transform Rules entry point (404 = none yet), and the rule an imported hostname already carries',
      },
      {
        method: 'PUT',
        path: '^/client/v4/zones/[^/]+/rulesets/phases/http_request_late_transform/entrypoint$',
        purpose:
          "bootstrap that entry point with our one header rule (the member's address removed for one hostname), under the zone lock",
        body: ['rules'],
      },
      {
        method: 'POST',
        path: '^/client/v4/zones/[^/]+/rulesets/[^/]+/rules$',
        purpose:
          "add the destination-port origin rule or the hostname's header rule, recovered by its ref",
        body: ['action', 'action_parameters', 'expression', 'ref'],
      },
      {
        method: 'DELETE',
        path: '^/client/v4/zones/[^/]+/rulesets/[^/]+/rules/[^/]+$',
        purpose: 'delete the origin rule or the header rule',
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/ssl/certificate_packs$',
        purpose:
          "certificate readiness for the minted hostname; a fronting account's location check reads the zone's wildcard",
      },
    ],
  },

  // --- L4: Cloudflare Spectrum with a Worker origin (relay Worker + application) --------
  cloudflareSpectrum: {
    source:
      'https://developers.cloudflare.com/api/ (Workers scripts, Spectrum applications) and /spectrum/how-to/route-tcp-traffic-to-a-worker/ via cloudflare@7.3.0, 2026-11-21',
    calls: [
      {
        method: 'GET',
        path: '^/client/v4/user/tokens/verify$',
        purpose: 'credential test: the token is active',
      },
      {
        method: 'GET',
        path: '^/client/v4/accounts/[^/]+/tokens/verify$',
        purpose: 'credential test: an account-owned token is active',
      },
      {
        method: 'GET',
        path: '^/client/v4/zones$',
        purpose: 'credential test (one page) and the account catalog: the zones the token reaches',
        query: ['page', 'per_page'],
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+$',
        purpose:
          'the location check (the zone is active, not paused, not on Free) and the account of the zone, where its relay Worker must live',
      },
      {
        method: 'GET',
        path: '^/client/v4/accounts/[^/]+/workers/scripts$',
        purpose:
          "credential test (the token reads the account's Workers) and relay Worker discovery by name",
      },
      {
        method: 'PUT',
        path: '^/client/v4/accounts/[^/]+/workers/scripts/[^/]+$',
        purpose: 'upload the relay Worker by name (idempotent: a re-upload replaces it)',
      },
      {
        method: 'DELETE',
        path: '^/client/v4/accounts/[^/]+/workers/scripts/[^/]+$',
        purpose: 'delete the relay Worker',
        query: ['force'],
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/spectrum/apps$',
        purpose: "the zone's applications: discovery by DNS name, the location inventory and check",
        query: ['page', 'per_page'],
      },
      {
        method: 'POST',
        path: '^/client/v4/zones/[^/]+/spectrum/apps$',
        purpose:
          'create the application forwarding one TCP port to the relay Worker (the four fields a Pro or Business zone takes)',
        body: ['dns', 'protocol', 'traffic_type', 'origin_worker_id'],
      },
      {
        method: 'GET',
        path: '^/client/v4/zones/[^/]+/spectrum/apps/[^/]+$',
        purpose:
          'describe and inspect: the application still exists, its DNS name and whether its Worker origin is available',
      },
      {
        method: 'DELETE',
        path: '^/client/v4/zones/[^/]+/spectrum/apps/[^/]+$',
        purpose: 'delete the application',
      },
    ],
  },

  // --- L7: Fastly (service + domain + TLS subscription) ---------------------------------
  fastly: {
    source:
      'https://www.fastly.com/documentation/reference/api/ via fastly@16.1.0, 2026-09-16; Domain Management (versionless domains) and TLS authorizations re-read 2026-10-20; TLS activations read 2026-11-02; the DNS records this adapter writes are Cloudflare API calls and are listed under `cloudflare`',
    calls: [
      {
        method: 'POST',
        path: '^/service$',
        purpose: 'create the VCL service (form encoded)',
        body: ['name', 'type'],
      },
      {
        method: 'GET',
        path: '^/service$',
        purpose: 'paged service sweep for the import inventory',
        query: ['page', 'per_page'],
      },
      {
        method: 'GET',
        path: '^/service/search$',
        purpose: 'discover the service by its deterministic name (404 = absent)',
        query: ['name'],
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/details$',
        purpose: 'active version: activation discovery, describe, import inspection, drift check',
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/domain$',
        purpose: 'every domain a service serves (the import ownership boundary)',
      },
      {
        method: 'DELETE',
        path: '^/service/[^/]+$',
        purpose: 'delete an exclusively owned service',
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version$',
        purpose: 'the version list: pick the draft, recognise a lost clone by its marker',
      },
      {
        method: 'PUT',
        path: '^/service/[^/]+/version/[^/]+$',
        purpose: 'stamp the clone marker comment on the work version',
        body: ['comment'],
      },
      {
        method: 'PUT',
        path: '^/service/[^/]+/version/[^/]+/clone$',
        purpose: 'clone the active version for a shared teardown',
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version/[^/]+/validate$',
        purpose: 'validate a version before activating it',
      },
      {
        method: 'PUT',
        path: '^/service/[^/]+/version/[^/]+/activate$',
        purpose: 'activate the version',
      },
      {
        method: 'PUT',
        path: '^/service/[^/]+/version/[^/]+/deactivate$',
        purpose: 'deactivate the active version before deleting the service',
      },
      {
        method: 'POST',
        path: '^/service/[^/]+/version/[^/]+/backend$',
        purpose:
          'create the single origin backend, its port always sent (the API defaults it to 80) with the TLS name for SNI and verification',
        body: ['name', 'address', 'port', 'use_ssl', 'override_host'],
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version/[^/]+/backend$',
        purpose: 'list backends: inspect and the import ownership check',
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version/[^/]+/backend/[^/]+$',
        purpose: 'discover the backend by name; read it back after a destroy',
      },
      {
        method: 'POST',
        path: '^/service/[^/]+/version/[^/]+/snippet$',
        purpose: 'install the VCL snippet that hands an Upgrade request to the WebSocket path',
        body: ['name', 'type', 'content'],
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version/[^/]+/snippet/[^/]+$',
        purpose: 'discover the snippet by name; read it back after a destroy',
      },
      {
        method: 'POST',
        path: '^/service/[^/]+/version/[^/]+/domain$',
        purpose:
          'add the fronted hostname to the draft version (an edge planned before versionless domains)',
        body: ['name'],
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version/[^/]+/domain$',
        purpose:
          'list the version domains: inspect, the import ownership boundary, shared-teardown confirmation',
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version/[^/]+/domain/[^/]+$',
        purpose: 'discover the domain by name; read it back after a destroy',
      },
      {
        method: 'GET',
        path: '^/service/[^/]+/version/[^/]+/domain/[^/]+/check$',
        purpose: 'DNS readiness of the fronted hostname',
      },
      {
        method: 'DELETE',
        path: '^/service/[^/]+/version/[^/]+/domain/[^/]+$',
        purpose: 'remove only our hostname from a shared service',
      },
      {
        method: 'POST',
        path: '^/domain-management/v1/domains$',
        purpose: 'create the fronted hostname as a versionless domain linked to the service',
        body: ['fqdn', 'service_id'],
      },
      {
        method: 'GET',
        path: '^/domain-management/v1/domains$',
        purpose: 'discover the versionless domain by its exact name',
        query: ['fqdn', 'fqdn_match'],
      },
      {
        method: 'GET',
        path: '^/domain-management/v1/domains$',
        purpose: 'the versionless domains linked to a service: inspect, inventory, import',
        query: ['service_id'],
      },
      {
        method: 'GET',
        path: '^/domain-management/v1/domains/[^/]+$',
        purpose: 'DNS readiness (still linked to the service); read it back after a destroy',
      },
      {
        method: 'DELETE',
        path: '^/domain-management/v1/domains/[^/]+$',
        purpose: 'delete the versionless domain, after its certificate',
      },
      {
        method: 'PUT',
        path: '^/enabled-products/v1/websockets/services/[^/]+$',
        purpose: 'enable the WebSockets product on the service (idempotent)',
      },
      {
        method: 'GET',
        path: '^/enabled-products/v1/websockets/services/[^/]+$',
        purpose: 'discover the product state, on import too; read it back after a destroy',
      },
      {
        method: 'DELETE',
        path: '^/enabled-products/v1/websockets/services/[^/]+$',
        purpose: 'disable the product last, after the service is gone',
      },
      {
        method: 'POST',
        path: '^/tls/subscriptions$',
        purpose:
          "order the certificate for the fronted hostname, or once the account's shared wildcard (JSON:API)",
        body: ['data'],
      },
      {
        method: 'GET',
        path: '^/tls/subscriptions$',
        purpose:
          "discover the subscription by domain (the hostname, or the zone's wildcard), and the certificate an imported hostname already has; confirm its removal",
        query: ['filter[tls_domains.id]'],
      },
      {
        method: 'GET',
        path: '^/tls/subscriptions/[^/]+$',
        purpose:
          'issuance state, what holds it up (the authorizations), the managed-DNS challenge, and when the shared certificate expires',
      },
      {
        method: 'DELETE',
        path: '^/tls/subscriptions/[^/]+$',
        purpose: 'delete the subscription (force, since its domain is enabled)',
        query: ['force'],
      },
      {
        method: 'GET',
        path: '^/tls/configurations$',
        purpose: 'account form choices, and the CNAME target every fronted hostname points at',
      },
      {
        method: 'POST',
        path: '^/tls/activations$',
        purpose: "activate a front's own name on the zone's wildcard certificate (JSON:API)",
        body: ['data'],
      },
      {
        method: 'GET',
        path: '^/tls/activations$',
        purpose: "discover a front's activation by its name; confirm its removal",
        query: ['filter[tls_domain.id]'],
        withoutQuery: ['filter[tls_certificate.id]'],
      },
      {
        method: 'GET',
        path: '^/tls/activations$',
        purpose: 'the activations left on an older certificate after the wildcard renews',
        query: ['filter[tls_certificate.id]'],
        withoutQuery: ['filter[tls_domain.id]'],
      },
      {
        method: 'PATCH',
        path: '^/tls/activations/[^/]+$',
        purpose: "move a front's activation to the renewed certificate",
        body: ['data'],
      },
      {
        method: 'DELETE',
        path: '^/tls/activations/[^/]+$',
        purpose: "delete a front's activation, before its domain",
      },
      {
        method: 'GET',
        path: '^/tokens/self$',
        purpose: 'credential test: the token scope',
      },
      {
        method: 'GET',
        path: '^/current_customer$',
        purpose: 'credential test: the pricing plan (informational)',
      },
    ],
  },

  // --- L7: CloudFront (distribution + shared origin request policy + ACM certificate) ---
  cloudfront: {
    source:
      "https://docs.aws.amazon.com/cloudfront/latest/APIReference/ and https://docs.aws.amazon.com/acm/latest/APIReference/ via @aws-sdk/client-cloudfront and @aws-sdk/client-acm 3.1063.0, 2026-10-22; ACM speaks the AWS JSON protocol (`POST /`, the operation in `X-Amz-Target`), CloudFront REST with XML bodies (the body keys are the root element's children); the DNS records this adapter writes are Cloudflare API calls and are listed under `cloudflare`",
    calls: [
      {
        method: 'POST',
        path: '^/$',
        target: 'CertificateManager.ListCertificates',
        purpose: 'list certificates (every key type): credential test, the shared wildcard by name',
        body: ['Includes', 'MaxItems'],
      },
      {
        method: 'POST',
        path: '^/$',
        target: 'CertificateManager.RequestCertificate',
        purpose: "request the zone's shared wildcard, DNS-validated, with an idempotency token",
        body: ['DomainName', 'ValidationMethod', 'IdempotencyToken'],
      },
      {
        method: 'POST',
        path: '^/$',
        target: 'CertificateManager.DescribeCertificate',
        purpose: 'read a certificate: its validation record, issuance and expiry',
        body: ['CertificateArn'],
      },
      {
        method: 'POST',
        path: '^/$',
        target: 'CertificateManager.DeleteCertificate',
        purpose: "remove the zone's shared wildcard (operator action, once no front uses it)",
        body: ['CertificateArn'],
      },
      {
        method: 'GET',
        path: '^/2020-05-31/origin-request-policy$',
        query: ['Type'],
        purpose: "list the account's own origin request policies (the shared ones by name)",
      },
      {
        method: 'POST',
        path: '^/2020-05-31/origin-request-policy$',
        purpose: 'create a shared origin request policy (a whitelist of WebSocket headers)',
        body: ['Name', 'HeadersConfig', 'CookiesConfig', 'QueryStringsConfig'],
      },
      {
        method: 'GET',
        path: '^/2020-05-31/distributionsByOriginRequestPolicyId/[^/]+$',
        purpose: 'count the distributions of a policy (100 at most per policy)',
      },
      {
        method: 'POST',
        path: '^/2020-05-31/distribution$',
        purpose: 'create the distribution (CallerReference = the edge name, its idempotency key)',
        body: [
          'CallerReference',
          'Aliases',
          'Origins',
          'DefaultCacheBehavior',
          'Comment',
          'ViewerCertificate',
          'Enabled',
        ],
      },
      {
        method: 'GET',
        path: '^/2020-05-31/distribution$',
        query: ['MaxItems'],
        purpose: 'list distributions: credential test, discovery by comment, inventory',
      },
      {
        method: 'GET',
        path: '^/2020-05-31/distribution/[^/]+$',
        purpose: 'read one distribution: deployment wait, describe, inspect, delete confirmation',
      },
      {
        method: 'GET',
        path: '^/2020-05-31/distribution/[^/]+/config$',
        purpose: 'read the distribution config and its ETag before disabling it',
      },
      {
        method: 'PUT',
        path: '^/2020-05-31/distribution/[^/]+/config$',
        purpose: 'disable the distribution (If-Match the ETag read)',
        body: ['CallerReference', 'Enabled'],
      },
      {
        method: 'DELETE',
        path: '^/2020-05-31/distribution/[^/]+$',
        purpose: 'delete the disabled, deployed distribution (If-Match its ETag)',
      },
    ],
  },
  // --- DNS only: Gandi LiveDNS (API v5) ----------------------------------------------
  gandi: {
    source:
      'https://api.gandi.net/docs/livedns/ (LiveDNS API v5), https://api.gandi.net/docs/organization/ and https://api.gandi.net/docs/authentication/, 2026-11-09',
    calls: [
      {
        method: 'GET',
        path: '^/v5/organization/organizations$',
        purpose: 'the organizations the token acts for: whose domains to list',
      },
      {
        method: 'GET',
        path: '^/v5/livedns/domains$',
        purpose: "list one organization's domains: credential test, zone list",
        query: ['per_page'],
      },
      {
        method: 'GET',
        path: '^/v5/livedns/domains/[^/]+$',
        purpose: 'read one domain: location check, zone read',
      },
      {
        method: 'GET',
        path: '^/v5/livedns/domains/[^/]+/nameservers$',
        purpose: "the domain's assigned LiveDNS name servers: is the zone delegated to them",
      },
      {
        method: 'GET',
        path: '^/v5/livedns/domains/[^/]+/records/[^/]+$',
        purpose: 'every record set at one name: discovery by name',
      },
      {
        method: 'GET',
        path: '^/v5/livedns/domains/[^/]+/records/[^/]+/[^/]+$',
        purpose: 'one record set: read before a write, a record read back, CAA',
      },
      {
        method: 'POST',
        path: '^/v5/livedns/domains/[^/]+/records/[^/]+/[^/]+$',
        purpose: 'create a record set holding one value',
        body: ['rrset_values', 'rrset_ttl'],
      },
      {
        method: 'PATCH',
        path: '^/v5/livedns/domains/[^/]+/records/[^/]+/[^/]+$',
        purpose: 'add or remove one value of a record set that holds others',
      },
      {
        method: 'PUT',
        path: '^/v5/livedns/domains/[^/]+/records/[^/]+/[^/]+$',
        purpose: 'replace the one value of a record set in one request: a moved name',
        body: ['rrset_values'],
      },
      {
        method: 'DELETE',
        path: '^/v5/livedns/domains/[^/]+/records/[^/]+/[^/]+$',
        purpose: "delete a record set whose only value is FCP's",
      },
    ],
  },
  // --- L7: Tencent EdgeOne acceleration domains --------------------------------------
  edgeone: {
    source:
      "https://www.tencentcloud.com/document/api/1145/50456 (Request Structure) and the EdgeOne API 2022-09-01 reference (https://www.tencentcloud.com/document/api/1145/54134 CreateAccelerationDomain, https://cloud.tencent.com/document/api/1552/80764 ModifyHostsCertificate, https://cloud.tencent.com/document/product/1552/115817 site acceleration settings), via tencentcloud-sdk-nodejs-teo 4.1.333, 2026-11-15; every call is `POST /` with its action in `X-TC-Action` and a JSON body (the body keys are the request's top-level fields); the CNAME a zone connected by CNAME needs is a DNS account's call, listed under `cloudflare` or `gandi`",
    calls: [
      {
        method: 'POST',
        path: '^/$',
        action: 'DescribeZones',
        purpose:
          "list the zones the key reaches: credential test, zone list, location check, the zone's service area",
        body: ['Offset', 'Limit'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'DescribeL7AccSetting',
        purpose:
          "the zone's WebSocket and client-address settings: credential test, location check",
        body: ['ZoneId'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'DescribeAccelerationDomains',
        purpose:
          "find a domain by its exact name, list the zone's domains: discovery, describe, inventory, delete confirmation",
        body: ['ZoneId', 'Limit'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'CreateAccelerationDomain',
        purpose: "create the front's acceleration domain with its origin, ports and Host",
        body: [
          'ZoneId',
          'DomainName',
          'OriginInfo',
          'OriginProtocol',
          'HttpOriginPort',
          'HttpsOriginPort',
        ],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'ModifyAccelerationDomainStatuses',
        purpose: "switch the front's acceleration domain off, which a delete needs",
        body: ['ZoneId', 'DomainNames', 'Status'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'DeleteAccelerationDomains',
        purpose: "delete the front's acceleration domain",
        body: ['ZoneId', 'DomainNames'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'ModifyHostsCertificate',
        purpose: "ask for EdgeOne's free certificate for the front's name",
        body: ['ZoneId', 'Hosts', 'Mode'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'DescribeDnsRecords',
        purpose: "a zone EdgeOne hosts: the records at the front's name",
        body: ['ZoneId', 'Filters'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'ModifyDnsRecordsStatus',
        purpose: 'a zone EdgeOne hosts: switch on the record EdgeOne added for the domain',
        body: ['ZoneId', 'RecordsToEnable'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'CreateDnsRecord',
        purpose: "a zone EdgeOne hosts: write the front's CNAME when EdgeOne added none",
        body: ['ZoneId', 'Name', 'Type', 'Content'],
      },
      {
        method: 'POST',
        path: '^/$',
        action: 'DeleteDnsRecords',
        purpose: 'a zone EdgeOne hosts: remove a record left at the name after the domain',
        body: ['ZoneId', 'RecordIds'],
      },
    ],
  },
  // --- L7: Google Project Shield (a site made by hand) ---------------------------------
  projectShield: {
    source:
      "https://support.google.com/project-shield/answer/17049346 (IP allowlists API, the X-Api-Key header), https://support.google.com/project-shield/answer/17026475 (reCAPTCHA API) and https://support.google.com/project-shield/answer/17043952 (Metrics API), 2026-12-10; the site API makes no site, hostname, origin or certificate, so these reads are all FCP calls; a front's A and AAAA records are a DNS account's calls, listed under `cloudflare` or `gandi`",
    calls: [
      {
        method: 'GET',
        path: '^/api/sites/[^/]+/ip-allowlists$',
        purpose:
          "read the site's allowlists: credential test, location check (the key is the site's)",
      },
      {
        method: 'GET',
        path: '^/api/sites/[^/]+/recaptcha$',
        purpose:
          "whether the site's reCAPTCHA is on: credential test, location check, a front's inspection",
      },
      {
        method: 'GET',
        path: '^/api/metrics/site/[^/]+$',
        purpose: "the site's last hour of traffic: a front's inspection only (30 reads a day)",
        query: ['api_key', 'timespan'],
      },
    ],
  },

  // --- L4: LocalToNet TCP tunnels -------------------------------------------------------
  localtonet: {
    source:
      'https://localtonet.com/swagger/v2/swagger.json (API v2, OpenAPI 3.0.1) and https://localtonet.com/documents/api-ui, 2026-12-16',
    calls: [
      {
        method: 'GET',
        path: '^/api/v2/auth-tokens$',
        purpose:
          "the account's agent tokens: credential test, whether the origin's kept token is still there (its step and that step's discovery)",
      },
      {
        method: 'POST',
        path: '^/api/v2/auth-tokens$',
        purpose: "make the origin's agent token (its value comes only in this answer)",
        body: ['customName'],
      },
      {
        method: 'GET',
        path: '^/api/v2/servers$',
        purpose: 'the servers a tunnel can be on: the account form and the location inventory',
      },
      {
        method: 'POST',
        path: '^/api/v2/tunnels/tcp-udp$',
        purpose: "make the TCP tunnel to the listener's port on the node, on the origin's token",
        body: ['authToken', 'serverCode', 'protocolType', 'ip', 'port'],
      },
      {
        method: 'GET',
        path: '^/api/v2/tunnels$',
        purpose:
          "the account's tunnels: discovery of a tunnel whose create answer was lost, inventory",
      },
      {
        method: 'GET',
        path: '^/api/v2/tunnels/[^/]+$',
        purpose:
          'describe and inspect: started, agent connected, public address and port, kept port',
      },
      {
        method: 'PATCH',
        path: '^/api/v2/tunnels/[^/]+/title$',
        purpose: 'name the tunnel after the edge (the create takes no name)',
        body: ['title'],
      },
      {
        method: 'POST',
        path: '^/api/v2/tunnels/[^/]+/actions/start$',
        purpose: 'start the tunnel (billed by the hour while started)',
      },
      {
        method: 'PATCH',
        path: '^/api/v2/tunnels/[^/]+/port-reserved$',
        purpose:
          'keep the public port across agent restarts (the start step, and again from describe while it is not kept)',
        query: ['isReserve'],
      },
      {
        method: 'DELETE',
        path: '^/api/v2/tunnels/[^/]+$',
        purpose: "delete the tunnel (the origin's agent token stays)",
      },
    ],
  },
};

// --- matching --------------------------------------------------------------------------

function matches(entry: WireCall, call: ObservedCall): boolean {
  if (entry.method !== call.method.toUpperCase()) return false;
  if (!new RegExp(entry.path).test(call.path)) return false;
  if ((entry.target ?? undefined) !== (call.target ?? undefined)) return false;
  if ((entry.action ?? undefined) !== (call.action ?? undefined)) return false;
  const queryKeys = new Set(call.queryKeys ?? []);
  for (const k of entry.query ?? []) if (!queryKeys.has(k)) return false;
  for (const k of entry.withoutQuery ?? []) if (queryKeys.has(k)) return false;
  const bodyKeys = call.bodyKeys;
  // Body keys are only required when the call actually sent a body: a `GET` and
  // a body-less `DELETE` of the same path are covered by the same entry.
  if (entry.body && bodyKeys && bodyKeys.length > 0) {
    const set = new Set(bodyKeys);
    for (const k of entry.body) if (!set.has(k)) return false;
  }
  return true;
}

/** The contract entry a recorded call satisfies, if any. */
export function matchWireCall(id: EdgeProviderId, call: ObservedCall): WireCall | undefined {
  return WIRE_CONTRACTS[id].calls.find((entry) => matches(entry, call));
}

/** Recorded calls that no contract entry covers (an undeclared endpoint). */
export function unmatchedCalls(id: EdgeProviderId, calls: readonly ObservedCall[]): ObservedCall[] {
  return calls.filter((c) => !matchWireCall(id, c));
}

/**
 * Recorded calls that more than one contract entry covers. Such a call would
 * count every entry it matches as exercised, so the entries must be told apart
 * (`query`, `withoutQuery`, a narrower path) until each call matches exactly one.
 */
export function ambiguousCalls(id: EdgeProviderId, calls: readonly ObservedCall[]): ObservedCall[] {
  return calls.filter((c) => WIRE_CONTRACTS[id].calls.filter((e) => matches(e, c)).length > 1);
}

/** Contract entries the observed lifecycle never exercised (a dead entry). */
export function uncoveredEntries(id: EdgeProviderId, calls: readonly ObservedCall[]): WireCall[] {
  return WIRE_CONTRACTS[id].calls.filter((entry) => !calls.some((c) => matches(entry, c)));
}

/** `GET /foo/[^/]+$` as one readable line (the doc table cell). */
export function wireCallLabel(entry: WireCall): string {
  const q = entry.query?.length ? ` ?${entry.query.join('&')}` : '';
  const nq = entry.withoutQuery?.length ? ` without ?${entry.withoutQuery.join('&')}` : '';
  const t = entry.target ? ` X-Amz-Target: ${entry.target}` : '';
  const a = entry.action ? ` X-TC-Action: ${entry.action}` : '';
  return `${entry.path}${q}${nq}${t}${a}`;
}

// --- documentation ------------------------------------------------------------------------

/** A markdown table cell: pipes would end the cell, newlines the row. */
function cell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\s*\n\s*/g, ' ');
}

export const WIRE_CONTRACT_HEADING = '## Provider wire contracts';

/**
 * The docs/edges.md section, rendered from `WIRE_CONTRACTS` alone: the test
 * beside this file re-renders it and fails when the checked-in section drifts,
 * so the documented endpoints are always the ones the adapters call.
 */
export function renderWireContractTable(): string {
  const rows: string[] = [
    '| provider | method | path | purpose | source |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const [id, contract] of Object.entries(WIRE_CONTRACTS)) {
    for (const entry of contract.calls) {
      rows.push(
        `| ${id} | ${entry.method} | \`${cell(wireCallLabel(entry))}\` | ${cell(entry.purpose)} | ${cell(contract.source)} |`,
      );
    }
  }
  return rows.join('\n');
}

/**
 * One markdown table row as trimmed cells; `null` for anything that is not a
 * row (prose, the `| --- |` separator). Comparing CELLS rather than lines is
 * what lets the checked-in doc be padded by the repo formatter and still be
 * pinned to this contract.
 */
export function tableRowCells(line: string): string[] | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith('|') || !trimmed.endsWith('|')) return null;
  const cells = trimmed
    .slice(1, -1)
    .split(/(?<!\\)\|/)
    .map((c) => c.trim().replace(/\\\|/g, '|'));
  if (cells.length === 0) return null;
  if (cells.every((c) => /^:?-{2,}:?$/.test(c))) return null;
  return cells;
}

/** The rendered table as trimmed cells (header row included). */
export function wireContractCells(): string[][] {
  return renderWireContractTable()
    .split('\n')
    .map(tableRowCells)
    .filter((row): row is string[] => row !== null);
}
