/**
 * The network primitives the edge provider layer needs and the V8 isolate
 * cannot do itself: DNS lookups (CAA, NS, a CNAME / A / AAAA against a named
 * resolver) and one TLS handshake. The adapters run in V8; these run in the
 * Node runtime as FCP's own code with no npm packages (convex/netOps.ts), and
 * reach the adapters through this port.
 *
 * Each V8 action that can reach an adapter or a DNS client installs the port
 * first (`useNetPort` in ./netPort.ts). A V8 call evaluates its modules in a
 * fresh context, so the port one call installs is never seen by another.
 * Tests answer the adapters through their own seams instead.
 */
import type { CaaRecord } from './caa';

/** A lookup failure with the resolver's code (`ENODATA`, `ENOTFOUND`, `ETIMEOUT`...). */
export class NetLookupError extends Error {
  constructor(readonly code: string) {
    super(`lookup failed (${code})`);
    this.name = 'NetLookupError';
  }
}

/** Whether the TLS handshake shows the name served (see projectShield.ts). */
export type ServingState = 'ready' | 'pending' | 'unknown';

export interface NetPort {
  /** CAA records of exactly `name` (no climbing); `[]` when it has none. */
  caa(name: string): Promise<CaaRecord[]>;
  /** Public NS of a zone; `[]` when it has none. */
  ns(zone: string): Promise<string[]>;
  /** One record type at Cloudflare's public resolver; throws `NetLookupError`. */
  resolveAtCloudflare(kind: 'CNAME' | 'A' | 'AAAA', name: string): Promise<string[]>;
  /** One TLS handshake at `address:443` with `hostname` as SNI. */
  tlsServing(opts: { address: string; hostname: string; timeoutMs: number }): Promise<ServingState>;
}

let port: NetPort | null = null;

/** The adapters' default CAA lookup: through the port. */
export const netCaaLookup = async (name: string): Promise<CaaRecord[]> => net().caa(name);

/** Install the port for this call (./netPort.ts). */
export function setNetPort(p: NetPort | null): void {
  port = p;
}

/** The installed port; throws when a lookup is attempted without one. */
export function net(): NetPort {
  if (!port) throw new Error('network port not installed in this call (useNetPort)');
  return port;
}
