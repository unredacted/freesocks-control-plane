/**
 * What one TLS handshake showed, and what it is asked to do: the plain data
 * between FCP's Node sockets (probeSockets.ts `inspect`) and the V8 checks
 * that judge it (lib/edges/sni/family.ts `judgeHandshake`). Types only, no
 * imports, so the Node side reaches nothing else through them.
 */

/** What one handshake against the family's target showed. */
export interface HandshakeResult {
  ok: boolean;
  /** The chain verified for the presented name. */
  authorized?: boolean;
  protocol?: string | null;
  alpn?: string | null;
  /** A code word from the dialler: `timeout`, `refused`, `private_address`, `resolve_failed`... */
  error?: string;
  /** The DNS names on the presented certificate, when the caller asked for them. */
  names?: string[];
}

export interface InspectArgs {
  host: string;
  port: number;
  servername: string;
  /** Offer only this key-exchange group (`X25519`, `X25519MLKEM768`). */
  ecdhCurve?: string;
  /** Also return the DNS names on the certificate presented. */
  wantNames?: boolean;
}
