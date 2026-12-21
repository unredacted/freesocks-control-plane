/**
 * Whether a front check through a CDN front says the NODE behind it is down,
 * not the front (docs/edges.md § "Block evidence from probes", the
 * `origin_unreachable` veto).
 *
 * FCP runs the check from its own host, outside every censored country, so a
 * front that is merely blocked somewhere still passes it. A check that got
 * through the front's TLS and then waited on the node for nothing (the
 * WebSocket upgrade or the VLESS answer never came, the node could not fetch
 * the probe target, or the CDN answered that it could not reach the origin) is
 * an outage behind the front: a new front would be built in front of the same
 * unreachable node and fail its own check the same way.
 *
 * Everything else (a TLS failure at the front, a refused or misrouted request,
 * no credential to check with) says nothing about the node, so the replacement
 * goes ahead as before.
 */
export interface FrontCheckVerdict {
  ok: boolean;
  code?: string | null;
  detail?: string | null;
}

/** Codes the session reports only after the front itself answered. */
const NODE_SIDE_CODES: ReadonlySet<string> = new Set([
  // The upgrade (or stream) through the front never got an answer.
  'timeout_transport',
  // The node took the stream but the VLESS answer never came.
  'timeout_vless',
  // The node answered but could not fetch the probe target.
  'egress_failed',
]);

/** A CDN's own answer that it could not reach the origin. */
const ORIGIN_UNREACHABLE_STATUSES: ReadonlySet<string> = new Set(['502', '503', '504']);

export function frontCheckSaysNodeDown(r: FrontCheckVerdict): boolean {
  if (r.ok || !r.code) return false;
  if (NODE_SIDE_CODES.has(r.code)) return true;
  return r.code === 'front_error' && ORIGIN_UNREACHABLE_STATUSES.has(r.detail ?? '');
}
