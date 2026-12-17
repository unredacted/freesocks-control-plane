/**
 * The one thing a subscription template sends around the tunnel: traffic to
 * the member's own network (pure). Everything else goes through the proxy.
 *
 * The ranges match what the sing-box template's `ip_is_private` rule treats as
 * not public: private, loopback, link-local and multicast, IPv4 and IPv6, plus
 * the IPv4 broadcast address. Through the proxy they would reach the node,
 * which drops private destinations, so a member could not reach their router,
 * printer or NAS. Every rule carries `no-resolve`: a rule on a name never
 * looks it up to test these ranges, so a name always goes to the proxy and is
 * resolved at the far end.
 */
export const LOCAL_NETWORK_V4 = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '224.0.0.0/4',
  '255.255.255.255/32',
] as const;

export const LOCAL_NETWORK_V6 = ['::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'] as const;

/**
 * The Clash-format rules (Clash, Mihomo, Stash) for those ranges, at the indent
 * the templates use. `IP-CIDR6` for IPv6: the legacy Clash core reads only that.
 */
export function localNetworkRules(indent = '  '): string {
  return [
    ...LOCAL_NETWORK_V4.map((r) => `${indent}- IP-CIDR,${r},DIRECT,no-resolve`),
    ...LOCAL_NETWORK_V6.map((r) => `${indent}- IP-CIDR6,${r},DIRECT,no-resolve`),
  ].join('\n');
}
