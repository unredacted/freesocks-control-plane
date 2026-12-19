/**
 * The origin probe (docs/edges.md § "Listener catalogue", discovery): how an
 * L7 front may dial a node's HTTP-transport transport, measured from the control
 * plane. Pure: every socket is injected (`OriginProbeDeps`); the `"use node"`
 * half (convex/edgeOriginProbeOps.ts) supplies the real ones.
 *
 * Per listener security:
 *  - `none`: the transport speaks plaintext HTTP; a TCP answer on the port is
 *    enough -> `{ scheme: 'http' }` (L7-only: a forwarder cannot add the TLS
 *    the CDN terminated).
 *  - `tls`: a handshake with SNI = the first server name, offering the ALPN a
 *    front would (`probeAlpn`: h2 for gRPC, which an origin serving only h2
 *    refuses any other way). `certPublic` = the chain verifies against the
 *    system store; `certNames` = the leaf's names; `acceptsHostHeader` =
 *    `'names'` (conservative) unless one HTTP/1.1 request with a FOREIGN Host
 *    header gets the transport's own answer (`'any'`, `hostCheckOf`): for
 *    WebSocket and HTTP Upgrade an upgrade at the transport's path answering
 *    101 (a terminator that serves only its own name answers a foreign Host
 *    with an empty 200 at every path, which says nothing about the
 *    transport); otherwise a `GET /` answering 2xx; never tried on a gRPC
 *    origin, which speaks no HTTP/1.1.
 *  - anything else (REALITY has no HTTP origin): not probed.
 *
 * Without a successful probe the listener stays L4-only and the plan says so.
 * Like the internal reachability probe, a NAME is resolved first and every
 * answer must be a public literal; the connection is made to one of those
 * literals, never to the name again (DNS rebinding). An origin that is itself
 * a private literal is refused: the control plane never dials its own network.
 */
import type {
  ListenerSecurity,
  ListenerStreamTransport,
} from '../../../src/shared/contracts/edgeProtocolIds';
import { isPublicIpLiteral, addressFamily } from './ip';
import type { OriginTransport } from './layers';
import { isValidHostname } from './hostnameSyntax';
import { DEFAULT_UPGRADE_TOKEN } from './frontCheck/httpupgrade';

export interface OriginProbeDeps {
  lookup: (name: string) => Promise<string[]>;
  tcpConnect: (opts: { host: string; port: number; timeoutMs: number }) => Promise<{
    ok: boolean;
    error?: string;
  }>;
  /** A verified handshake: `authorized` = the chain verifies; `names` = the leaf's DNS names (SAN + CN). */
  tlsInspect: (opts: {
    host: string;
    port: number;
    servername: string;
    /** The ALPN protocols to offer (`probeAlpn`). */
    alpn: string[];
    timeoutMs: number;
  }) => Promise<{
    ok: boolean;
    authorized: boolean;
    names: string[];
    error?: string;
  }>;
  /**
   * One request over a fresh handshake with the given Host header; the status
   * line's code, or null. `GET <path>` (default `/`); `upgrade` = the upgrade
   * token to ask for (`websocket`: the RFC 6455 handshake headers, which Xray's
   * HTTP Upgrade transport accepts too), absent for a plain request.
   */
  httpsStatus: (opts: {
    host: string;
    port: number;
    servername: string;
    hostHeader: string;
    path?: string;
    upgrade?: string;
    timeoutMs: number;
  }) => Promise<{ status: number | null; error?: string }>;
}

export interface OriginProbeRequest {
  listenerKey: string;
  originAddress: string;
  originPort: number;
  streamTransport: ListenerStreamTransport;
  security: ListenerSecurity;
  tlsNames: string[];
  /** The transport's own path (`transportParams.path`), where it has one. */
  path?: string;
  /** An HTTP Upgrade transport's declared token (`transportParams.upgradeToken`). */
  upgradeToken?: string;
}

export interface OriginProbeOutcome {
  listenerKey: string;
  originTransport: OriginTransport | null;
  /** Why no transport could be established (a short code, never an address). */
  reason?: string;
}

/**
 * The ALPN a front offers the origin for a transport: gRPC rides HTTP/2 only
 * (an h2-only origin rejects a handshake offering anything else), XHTTP either,
 * WebSocket and HTTP Upgrade HTTP/1.1.
 */
export function probeAlpn(streamTransport: ListenerStreamTransport): string[] {
  if (streamTransport === 'grpc') return ['h2'];
  if (streamTransport === 'xhttp') return ['h2', 'http/1.1'];
  return ['http/1.1'];
}

/** A Host header no origin serves for on purpose: does the node answer for ANY name? */
export const FOREIGN_HOST_HEADER = 'origin-probe.invalid';
const HTTP_TRANSPORTS: ReadonlySet<string> = new Set(['ws', 'httpupgrade', 'grpc', 'xhttp']);

/**
 * The request the foreign Host is sent with, and the answer that means the node
 * took it. WebSocket and HTTP Upgrade: an upgrade at the transport's own path
 * (an HTTP Upgrade transport with its declared token, as the front proof asks
 * for it), which only the transport answers with 101. XHTTP keeps a `GET /`
 * answering 2xx: its answer and a terminator's empty 200 share the status, and
 * the headers that would tell them apart are not proven across Xray versions.
 */
export function hostCheckOf(
  streamTransport: ListenerStreamTransport,
  path?: string,
  upgradeToken?: string,
): { path: string; upgrade: string | null; accepts: (status: number) => boolean } {
  if (streamTransport === 'ws')
    return { path: requestPath(path), upgrade: 'websocket', accepts: (s) => s === 101 };
  if (streamTransport === 'httpupgrade')
    return {
      path: requestPath(path),
      upgrade:
        upgradeToken && UPGRADE_TOKEN_RE.test(upgradeToken) ? upgradeToken : DEFAULT_UPGRADE_TOKEN,
      accepts: (s) => s === 101,
    };
  return { path: '/', upgrade: null, accepts: (s) => s >= 200 && s < 300 };
}

/** An RFC 9110 token: what an `Upgrade` header may carry (anything else is never sent). */
const UPGRADE_TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;

/**
 * A path fit for a request line: the declared one when it is a plain absolute
 * path (printable, no spaces), else `/` (Xray's default).
 */
export function requestPath(path: string | undefined): string {
  const p = (path ?? '').trim();
  return /^\/[\x21-\x7e]*$/.test(p) ? p : '/';
}

function shortReason(s: string | undefined, fallback: string): string {
  const r = (s ?? '').trim();
  return (r || fallback).slice(0, 40).replace(/[^A-Za-z0-9_.-]/g, '_');
}

/** Resolve the dial address: a public literal as given, a name through the resolver (all answers public). */
async function dialAddress(
  deps: OriginProbeDeps,
  address: string,
): Promise<{ ok: true; host: string } | { ok: false; reason: string }> {
  if (addressFamily(address)) {
    return isPublicIpLiteral(address)
      ? { ok: true, host: address }
      : { ok: false, reason: 'private_address' };
  }
  let answers: string[];
  try {
    answers = await deps.lookup(address);
  } catch {
    return { ok: false, reason: 'resolve_failed' };
  }
  if (answers.length === 0) return { ok: false, reason: 'no_address' };
  if (!answers.every((a) => isPublicIpLiteral(a))) return { ok: false, reason: 'private_address' };
  return { ok: true, host: answers[0]! };
}

export async function probeOriginTransport(
  deps: OriginProbeDeps,
  req: OriginProbeRequest,
  timeoutMs = 6000,
): Promise<OriginProbeOutcome> {
  const out = (originTransport: OriginTransport | null, reason?: string): OriginProbeOutcome => ({
    listenerKey: req.listenerKey,
    originTransport,
    ...(reason ? { reason } : {}),
  });
  if (!HTTP_TRANSPORTS.has(req.streamTransport)) return out(null, 'not_http_transport');
  if (req.security !== 'none' && req.security !== 'tls') return out(null, 'not_http_origin');
  const dial = await dialAddress(deps, req.originAddress);
  if (!dial.ok) return out(null, dial.reason);

  if (req.security === 'none') {
    const r = await deps.tcpConnect({ host: dial.host, port: req.originPort, timeoutMs });
    if (!r.ok) return out(null, shortReason(r.error, 'unreachable'));
    return out({ scheme: 'http', certPublic: false, certNames: [], acceptsHostHeader: 'any' });
  }

  const servername = req.tlsNames[0];
  if (!servername) return out(null, 'no_server_name');
  const hs = await deps.tlsInspect({
    host: dial.host,
    port: req.originPort,
    servername,
    alpn: probeAlpn(req.streamTransport),
    timeoutMs,
  });
  if (!hs.ok) return out(null, shortReason(hs.error, 'handshake_failed'));
  const certNames = [...new Set(hs.names.map((n) => n.trim().toLowerCase()).filter(Boolean))];
  let acceptsHostHeader: OriginTransport['acceptsHostHeader'] = 'names';
  if (req.streamTransport === 'grpc')
    return out({ scheme: 'https', certPublic: hs.authorized, certNames, acceptsHostHeader });
  const check = hostCheckOf(req.streamTransport, req.path, req.upgradeToken);
  try {
    const st = await deps.httpsStatus({
      host: dial.host,
      port: req.originPort,
      servername,
      hostHeader: FOREIGN_HOST_HEADER,
      path: check.path,
      ...(check.upgrade ? { upgrade: check.upgrade } : {}),
      timeoutMs,
    });
    if (st.status !== null && check.accepts(st.status)) acceptsHostHeader = 'any';
  } catch {
    // The conservative answer stands.
  }
  return out({ scheme: 'https', certPublic: hs.authorized, certNames, acceptsHostHeader });
}

/** Parse Node's `subjectaltname` ("DNS:a.example, DNS:*.b.example, IP Address:...") into DNS names. */
/**
 * The DNS names a leaf certificate presents: its SAN names; the subject CN
 * only when there is no SAN, and only when it IS a hostname (RFC 6125). An
 * origin certificate's CN is often an organisation or a label: not a name an
 * edge can present, and never a reason to fail a plan.
 */
export function leafNames(san: string | undefined | null, cn: string | undefined | null): string[] {
  const names = dnsNamesOfSan(san);
  if (names.length > 0) return names;
  const c = cn?.trim().toLowerCase();
  return c && isValidHostname(c) ? [c] : [];
}

export function dnsNamesOfSan(san: string | undefined | null): string[] {
  if (!san) return [];
  return san
    .split(',')
    .map((p) => p.trim())
    .filter((p) => /^DNS:/i.test(p))
    .map((p) => p.slice(4).trim())
    .filter(Boolean);
}
