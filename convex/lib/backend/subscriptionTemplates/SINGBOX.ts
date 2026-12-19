import { TEMPLATE_DNS_DEFAULTS, type TemplateDns } from './dns';

/** The one group of the template: every proxy the backend splices in, and the default route. */
const GROUP = '→ Remnawave';

/**
 * The sing-box subscription template (JSON, compared structurally). The
 * tunnel resolver it names is a setting (./dns.ts).
 *
 * Its three DNS servers, in the order sing-box reads them:
 *  - `tunnel-dns`, the first and so the default: every query that is not an
 *    address lookup. It carries `detour` to the group, so the query travels
 *    through the tunnel like the traffic it belongs to. A server with no
 *    `detour` is dialled from the device itself, outside the tunnel.
 *  - `local`: the device's own DNS (sing-box's `local` type: whatever the
 *    system resolves with), asked for the address of a server's name
 *    (`route.default_domain_resolver`), the one lookup that cannot use the
 *    tunnel. The template names no resolver for the member's network.
 *  - `remote`: fake addresses for A and AAAA queries, resolved at the far end.
 */
export function singboxTemplate(dns: TemplateDns) {
  return {
    dns: {
      servers: [
        // Plain DNS where the node answers it (its port-53 rule catches it);
        // DNS over TLS to the configured resolver everywhere else.
        dns.viaNode
          ? { type: 'udp', tag: 'tunnel-dns', server: dns.tunnel, detour: GROUP }
          : { type: 'tls', tag: 'tunnel-dns', server: dns.tunnel, detour: GROUP },
        { type: 'local', tag: 'local' },
        { type: 'fakeip', tag: 'remote', inet4_range: '198.18.0.0/15', inet6_range: 'fc00::/18' },
      ],
      rules: [{ query_type: ['A', 'AAAA'], server: 'remote' }],
      independent_cache: true,
    },
    log: { level: 'debug', disabled: true, timestamp: true },
    route: {
      rules: [
        { action: 'sniff' },
        {
          mode: 'or',
          type: 'logical',
          rules: [{ protocol: 'dns' }, { port: 53 }],
          action: 'hijack-dns',
        },
        { outbound: 'direct', ip_is_private: true },
      ],
      auto_detect_interface: true,
      default_domain_resolver: { server: 'local', strategy: 'prefer_ipv4' },
    },
    inbounds: [
      {
        mtu: 9000,
        tag: 'tun-in',
        type: 'tun',
        stack: 'mixed',
        platform: { http_proxy: { server: '127.0.0.1', enabled: true, server_port: 2412 } },
        auto_route: true,
        strict_route: true,
        interface_name: 'tun125',
        endpoint_independent_nat: true,
        address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
      },
      {
        tag: 'mixed-in',
        type: 'mixed',
        users: [],
        listen: '127.0.0.1',
        listen_port: 2412,
        set_system_proxy: false,
      },
    ],
    outbounds: [
      {
        tag: GROUP,
        type: 'selector',
        outbounds: null,
        interrupt_exist_connections: true,
      },
      { tag: 'direct', type: 'direct' },
    ],
    experimental: {
      clash_api: {
        external_ui: 'yacd',
        default_mode: 'rule',
        external_controller: '127.0.0.1:9090',
        external_ui_download_url: 'https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip',
        // Through the tunnel like everything else: 'direct' looked GitHub up
        // with the device's own DNS and fetched it outside the tunnel on the
        // first start, in plain sight of the member's network.
        external_ui_download_detour: GROUP,
      },
      // Neutral names (docs/privacy.md §5c): `cache.db` is sing-box's own default
      // file; a non-empty id keeps this profile's store apart from other profiles
      // that share the file in the same app.
      cache_file: {
        path: 'cache.db',
        enabled: true,
        cache_id: 'default',
        store_fakeip: true,
      },
    },
  };
}

/** The template with the default resolvers. */
export const SINGBOX_JSON = singboxTemplate(TEMPLATE_DNS_DEFAULTS);
