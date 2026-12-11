import { TEMPLATE_DNS_DEFAULTS, nameserverLines, type TemplateDns } from './dns';

/**
 * The MIHOMO subscription template (YAML, byte-exact: the backend splices proxies at the
 * anchors). The resolvers it names are settings (./dns.ts).
 */
export function mihomoYaml(dns: TemplateDns): string {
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
  default-nameserver:
${resolvers}
  nameserver:
${resolvers}
  fake-ip-filter:
    - '*.lan'
    - stun.*.*.*
    - stun.*.*
    - time.windows.com
    - time.nist.gov
    - time.apple.com
    - time.asia.apple.com
    - '*.openwrt.pool.ntp.org'
    - pool.ntp.org
    - ntp.ubuntu.com
    - time1.apple.com
    - time2.apple.com
    - time3.apple.com
    - time4.apple.com
    - time5.apple.com
    - time6.apple.com
    - time7.apple.com
    - time1.google.com
    - time2.google.com
    - time3.google.com
    - time4.google.com
    - api.joox.com
    - joox.com
    - '*.xiami.com'
    - '*.msftconnecttest.com'
    - '*.msftncsi.com'
    - '+.xboxlive.com'
    - '*.*.stun.playstation.net'
    - xbox.*.*.microsoft.com
    - '*.ipv6.microsoft.com'
    - speedtest.cros.wr.pvp.net

proxies: # LEAVE THIS LINE!

proxy-groups:
  - name: '→ Remnawave'
    type: 'select'
    proxies: # LEAVE THIS LINE!

rules:
  - MATCH,→ Remnawave
`;
}

/** The template with the default resolvers. */
export const MIHOMO_YAML = mihomoYaml(TEMPLATE_DNS_DEFAULTS);
