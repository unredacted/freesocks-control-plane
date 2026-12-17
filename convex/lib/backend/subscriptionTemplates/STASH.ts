import { DEVICE_DNS, TEMPLATE_DNS_DEFAULTS, type TemplateDns } from './dns';
import { localNetworkRules } from './localNetwork';

/**
 * The STASH subscription template (YAML, byte-exact: the backend splices proxies at the
 * anchors). The resolvers it names are settings (./dns.ts).
 *
 * Routing: the member's own network direct (./localNetwork.ts), QUIC refused
 * (apps fall back to TCP, still through the tunnel), everything else to the
 * proxy. The stock template's DIRECT rules for download managers, torrent
 * clients, other proxy apps and Apple services are gone: each sent that
 * traffic out from the member's own address.
 *
 * DNS: a server's name is looked up with the device's own DNS
 * (`proxy-server-nameserver: [system]`), which also keeps follow-rule from
 * needing the tunnel to find the tunnel. `follow-rule` (Stash's
 * `respect-rules`) routes the `nameserver` queries like other traffic, so the
 * tunnel resolver is asked through the tunnel. Stash's docs name the option without
 * its place; published Stash configs put it directly under `dns:`.
 */
export function stashYaml(dns: TemplateDns): string {
  return String.raw`proxy-groups:
  - name: → Remnawave
    type: select
    proxies: # LEAVE THIS LINE!

proxies: # LEAVE THIS LINE!

rules:
${localNetworkRules()}
  - SCRIPT,quic,REJECT
  - MATCH,→ Remnawave
script:
  shortcuts:
    quic: network == 'udp' and dst_port == 443
dns:
  follow-rule: true
  proxy-server-nameserver:
    - ${DEVICE_DNS}
  nameserver:
    - ${dns.tunnel}
ipv6: true
log-level: warning
mode: rule

`;
}

/** The template with the default resolvers. */
export const STASH_YAML = stashYaml(TEMPLATE_DNS_DEFAULTS);
