import { TEMPLATE_DNS_DEFAULTS, nameserverLines, type TemplateDns } from './dns';
import { localNetworkRules } from './localNetwork';

/**
 * The CLASH subscription template (YAML, byte-exact: the backend splices proxies at the
 * anchors). The resolvers it names are settings (./dns.ts).
 */
export function clashYaml(dns: TemplateDns): string {
  const resolvers = nameserverLines(dns);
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
  nameserver:
${resolvers}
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
  - MATCH,→ Remnawave`;
}

/** The template with the default resolvers. */
export const CLASH_YAML = clashYaml(TEMPLATE_DNS_DEFAULTS);
