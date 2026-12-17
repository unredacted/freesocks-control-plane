import { DEVICE_DNS, TEMPLATE_DNS_DEFAULTS, type TemplateDns } from './dns';
import { localNetworkRules } from './localNetwork';

/**
 * The MIHOMO subscription template (YAML, byte-exact: the backend splices proxies at the
 * anchors). The resolvers it names are settings (./dns.ts).
 *
 * DNS: a server's name is looked up with the device's own DNS
 * (`proxy-server-nameserver: [system]`, which Mihomo requires with
 * `respect-rules`). `respect-rules` routes the `nameserver` queries like other
 * traffic, so the tunnel resolver is asked through the tunnel. No
 * `default-nameserver`: it only looks up resolvers given by name. The
 * `fake-ip-filter` names get real answers: local names, and the Windows
 * connectivity check, which reports no internet on any other answer.
 *
 * Routing: the member's own network direct (./localNetwork.ts), everything
 * else to the proxy.
 */
export function mihomoYaml(dns: TemplateDns): string {
  return String.raw`mixed-port: 7890
socks-port: 7891
redir-port: 7892
allow-lan: false
ipv6: true
mode: rule
log-level: info
external-controller: 127.0.0.1:9090
dns:
  enable: true
  use-hosts: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  respect-rules: true
  proxy-server-nameserver:
    - ${DEVICE_DNS}
  nameserver:
    - ${dns.tunnel}
  fake-ip-filter:
    - '*.lan'
    - '*.msftconnecttest.com'
    - '*.msftncsi.com'

proxies: # LEAVE THIS LINE!

proxy-groups:
  - name: '→ Remnawave'
    type: 'select'
    proxies: # LEAVE THIS LINE!

rules:
${localNetworkRules()}
  - MATCH,→ Remnawave
`;
}

/** The template with the default resolvers. */
export const MIHOMO_YAML = mihomoYaml(TEMPLATE_DNS_DEFAULTS);
