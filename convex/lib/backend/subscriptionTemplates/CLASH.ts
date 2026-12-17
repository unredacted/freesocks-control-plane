import { TEMPLATE_DNS_DEFAULTS, type TemplateDns } from './dns';
import { localNetworkRules } from './localNetwork';

/**
 * The CLASH subscription template (YAML, byte-exact: the backend splices proxies at the
 * anchors), for the legacy Clash core.
 *
 * No `dns` section: the legacy core has no way to send its resolver's queries
 * through the tunnel, so it names none and uses the device's own DNS. (Those
 * apps get the app notice in place of this body anyway, docs/client-compatibility.md.)
 * Takes the settings like every template, and names none of them.
 */
export function clashYaml(_dns: TemplateDns): string {
  return String.raw`mixed-port: 7890
socks-port: 7891
redir-port: 7892
allow-lan: false
ipv6: true
mode: rule
log-level: info
external-controller: 127.0.0.1:9090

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
