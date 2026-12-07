import type { SniRouterNode, SniRouterStatus } from '../../../../../../shared/contracts/sni';
import type { Dot } from './words';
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
  'edge.sni.router_no_network':
    'A list with a site per SNI is checked per front, so it takes no network.',
  'edge.sni.router_held_unserved':
    'Some SNIs members hold are not checked against their own site yet. Wait for the checks.',
  'edge.sni.router_no_nodes': 'No node serves this profile.',
  'edge.sni.router_held_off_network':
    'Some SNIs members hold live on another network than a front of this port. Allow them off-network on their sheets first, or members lose them there.',
  'edge.sni.router_unfronted':
    'Nothing fronts this port, so the router cannot be proven on it. Front a node behind it first.',
  'edge.sni.router_no_port': 'No router port is free on every node of this profile.',
  'edge.sni.router_port_unreported':
    'Some nodes have not reported the router port free. Run the node role on them.',
  'edge.sni.router_unverified_nodes':
    'Some nodes cannot report the router port. Confirm you checked them yourself.',
  'edge.sni.router_busy': 'The router is changing. Try again once it settles.',
  'edge.sni.nothing_to_reprove': 'No write of this port has reached the backend yet.',
  'edge.sni.names_moved': 'The backend lists other SNIs than the last write. Send the SNIs again.',
};

// --- the switch, and a port's router ----------------------------------------------------------

/** The settings switch (`edge.sni.router.enabled`). */
export function routerSwitchLine(on: boolean): string {
  return on
    ? 'On. A new list can send each SNI to its own site, through a router on the node. A port uses one only once you turn its router on.'
    : 'Off. Every list has one cover site, so it holds only SNIs that site serves. Routers already on keep running until you turn them off.';
}

/** Why a router is being turned off (convex/sniRouter.ts `revertReason`). */
export const ROUTER_REVERT_WORDS: Record<string, string> = {
  operator: 'You turned it off.',
  deadline: 'Not every node proved every SNI in 30 minutes.',
  node_not_back: 'A node did not come back after the router was written.',
  proof_failed: 'An SNI members hold failed through a node.',
  fallback_failed: 'A node stopped answering SNIs off the list like the default site.',
};

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const clock = (ms: number) =>
  new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });

/** A port's router in one line, with its dot. */
export function routerLine(s: SniRouterStatus): { dot: Dot; text: string } {
  switch (s.state) {
    case 'off':
      return {
        dot: 'grey',
        text: 'Router off. This port sends no SNI only its own site serves. Turn it on to use this list here.',
      };
    case 'converting':
      return {
        dot: 'amber',
        text: `Router on port ${s.port}, being proven on every node${
          s.deadline ? ` until ${clock(s.deadline)}` : ''
        }. Members keep their SNIs meanwhile. If a node fails, it turns itself off.`,
      };
    case 'active':
      return {
        dot: 'green',
        text: `Router on, port ${s.port}. Each SNI goes to its own site, SNIs off the list to the default site.`,
      };
    case 'reverting':
      return {
        dot: 'amber',
        text: `Turning the router off. ${
          ROUTER_REVERT_WORDS[s.revertReason ?? ''] ?? ''
        } SNIs only their own site serves leave members first${
          s.drainUntil && s.drainUntil > Date.now() ? `, until ${clock(s.drainUntil)}` : ''
        }.`.replace(/\s+/g, ' '),
      };
  }
}

/** One node behind a router: what it proved, and its fallback check. */
export function routerNodeLine(n: SniRouterNode): string {
  const parts = [`${plural(n.proven, 'SNI')} proven`];
  if (n.through > n.proven) parts.push(`${n.through - n.proven} waiting for a test`);
  if (n.failing) parts.push(`${n.failing} failing through the node`);
  if (n.retired) parts.push(`${n.retired} taken off this node`);
  const fallback =
    n.fallback === null
      ? 'SNIs off the list: not checked yet'
      : n.fallback === 'ok'
        ? 'SNIs off the list reach the default site'
        : 'SNIs off the list do not reach the default site';
  return `${parts.join(', ')}. ${fallback}.`;
}

/** Turning a port's router on or off. */
export const ROUTER_ACTION_WORDS = {
  on: 'Turn the router on',
  off: 'Turn the router off',
  onTitle: 'Turn on the router for this port?',
  onBody:
    'The port then answers as many sites: each SNI of the list by its own site, the rest by the default site. Every handshake also connects to that real site. The router listens on every node of this port’s profile, even where the port is not used, and a node that cannot start it stops serving. If a node does not come back, or an SNI members hold fails through a node, it turns itself off. Try it first on a profile with one node.',
  ackTitle: 'Some nodes cannot report the router port',
  ackBody:
    'FCP did not set these nodes up, so they cannot report whether the router port is free. Turn the router on only if you checked them yourself.',
  ackConfirm: 'I checked them, turn it on',
  offTitle: 'Turn off the router for this port?',
  offBody:
    'SNIs that only their own site serves leave members first, for the SNI drain time. Then the default site is this port’s cover site again. Members keep the other SNIs.',
  onDone: 'The router is being proven on every node.',
  offDone: 'The router is being turned off.',
} as const;
