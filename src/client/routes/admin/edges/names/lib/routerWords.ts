/**
 * Refusals of a port's cover-site router (convex/sniRouter.ts, docs/edges.md
 * "A list with a site per name"), in words. Kept apart from the list page's
 * own words; `words.ts` folds them into its refusals.
 */
export const ROUTER_ERROR_WORDS: Record<string, string> = {
  'edge.sni.router_disabled': 'Lists with a site per SNI are turned off. Turn them on first.',
  'edge.sni.router_on': 'This port has its router on. Turn it off first, then let it finish.',
  'edge.sni.router_needed':
    'This list sends each SNI to its own site. Turn its router on for this port first.',
  'edge.sni.router_converting':
    'The router is being checked on every node. Try again once it is on.',
  'edge.sni.not_router_list': 'This list has one cover site. It needs no router.',
  'edge.sni.router_held_unserved':
    'Some SNIs members hold are not checked against their own site yet. Wait for the checks.',
  'edge.sni.router_no_nodes': 'No node serves this profile.',
  'edge.sni.router_no_port': 'No router port is free on every node of this profile.',
  'edge.sni.router_port_unreported':
    'Some nodes have not reported the router port free. Run the node role on them.',
  'edge.sni.router_unverified_nodes':
    'Some nodes cannot report the router port. Confirm you checked them yourself.',
  'edge.sni.router_busy': 'The router is changing. Try again once it settles.',
  'edge.sni.nothing_to_reprove': 'No write of this port has reached the backend yet.',
  'edge.sni.names_moved': 'The backend lists other SNIs than the last write. Send the SNIs again.',
};
