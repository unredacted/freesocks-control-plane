'use node';
/**
 * FCP's own sockets for the probes and the server-name checks, and nothing
 * else: name lookups through the host's resolver, one TLS handshake, the
 * internal probe (lib/edges/probes/internal.ts) and the X.509 check of a
 * certificate a probe brought back. These need Node (`node:dns`, `node:tls`,
 * `node:net`, `X509Certificate`); everything that decides, every HTTP client
 * (Globalping, check-host, RIPE Atlas, OONI, the list services) and every
 * parser runs in the V8 isolate (probeOps, sniQualifyOps, sniHuntOps,
 * sniVantageOps, sniRouterChecks, sniTransportOps), which calls these with
 * `ctx.runAction` and passes plain data across. Keep third-party packages out
 * of this file and what it imports: a `"use node"` action shares one
 * long-lived process with every other and can read the backend's own
 * environment, a V8 action cannot (docs/convex-security.md).
 *
 * Nothing here chooses what to dial: the callers dial only verified public
 * literals (lib/edges/dial.ts) or FCP's own addresses.
 */
import { X509Certificate } from 'node:crypto';
import { promises as dns } from 'node:dns';
import tls from 'node:tls';
import { v } from 'convex/values';
import { internalAction } from './_generated/server';
import {
  classifyHandshakeError,
  internalProbe as runInternalProbe,
  type InternalProbeDeps,
  type ProbeUntested,
} from './lib/edges/probes/internal';
import type { ProbeResult } from './lib/edges/probes/types';
import type { HandshakeResult, InspectArgs } from './lib/edges/sni/handshake';
import { resolvePaced, type NameAnswers } from './lib/edges/sni/hunt/paced';

const HANDSHAKE_TIMEOUT_MS = 8000;
/** A sweep batch is at most 100 names (sniHuntOps); anything far past that is a bug. */
const MAX_NAMES = 500;
const MAX_CERT_CHECKS = 500;

function codeOf(err: unknown): string {
  const e = err as { name?: string; code?: string; cause?: { code?: string } };
  return String(e?.cause?.code ?? e?.code ?? e?.name ?? '');
}

// --- name lookups ---------------------------------------------------------------------------------

/**
 * Every answer for a name through the system resolver (`getaddrinfo`), in one
 * family or both. A failure comes back as its code (`ENOTFOUND`, ...), never
 * thrown: the caller's public-address rule reads it (lib/edges/dial.ts).
 */
export const lookup = internalAction({
  args: { name: v.string(), family: v.optional(v.union(v.literal(4), v.literal(6))) },
  handler: async (_ctx, { name, family }): Promise<{ addresses: string[] } | { error: string }> => {
    try {
      const answers = await dns.lookup(name, {
        all: true,
        verbatim: true,
        ...(family ? { family } : {}),
      });
      return { addresses: answers.map((a) => a.address) };
    } catch (err) {
      return { error: codeOf(err) || 'resolve_failed' };
    }
  },
});

/**
 * Ordinary A (and AAAA) lookups of a batch of names, at no more than
 * `perSecond` a second when given (a sweep), at once otherwise (one
 * candidate). A name with no answer, or one that fails, has none.
 */
export const resolveNames = internalAction({
  args: {
    names: v.array(v.string()),
    withV6: v.boolean(),
    perSecond: v.optional(v.number()),
  },
  handler: async (_ctx, { names, withV6, perSecond }): Promise<NameAnswers[]> => {
    if (names.length > MAX_NAMES) throw new Error('resolveNames: too many names');
    const resolver = new dns.Resolver({ timeout: 3000, tries: 2 });
    return resolvePaced(
      {
        resolve4: (n) => resolver.resolve4(n).catch(() => []),
        resolve6: (n) => resolver.resolve6(n).catch(() => []),
        sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
      },
      names,
      withV6,
      perSecond,
    );
  },
});

// --- one TLS handshake ----------------------------------------------------------------------------

/** The DNS names of a certificate's `subjectaltname` (`DNS:a, DNS:b, IP Address:…`). */
function certNames(san: string | undefined): string[] {
  if (!san) return [];
  return san
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.startsWith('DNS:'))
    .map((p) => p.slice(4).toLowerCase())
    .slice(0, 500);
}

/**
 * One handshake presenting `servername`, ALPN h2 + http/1.1. Completing it is
 * the point; validity is judged afterwards (lib/edges/sni/family.ts
 * `judgeHandshake`), so a bad certificate is reported as that, not as a
 * transport error. A runtime that does not know an `ecdhCurve` answers an error.
 */
export function tlsInspect(args: InspectArgs): Promise<HandshakeResult> {
  return new Promise((resolve) => {
    let settled = false;
    let socket: tls.TLSSocket | null = null;
    const done = (r: HandshakeResult) => {
      if (settled) return;
      settled = true;
      socket?.destroy();
      resolve(r);
    };
    try {
      socket = tls.connect(
        {
          host: args.host,
          port: args.port,
          servername: args.servername,
          rejectUnauthorized: false,
          ALPNProtocols: ['h2', 'http/1.1'],
          ...(args.ecdhCurve ? { ecdhCurve: args.ecdhCurve, minVersion: 'TLSv1.3' as const } : {}),
        },
        () =>
          done({
            ok: true,
            authorized: socket!.authorized,
            protocol: socket!.getProtocol(),
            alpn: socket!.alpnProtocol || null,
            ...(args.wantNames
              ? { names: certNames(socket!.getPeerCertificate()?.subjectaltname) }
              : {}),
          }),
      );
    } catch {
      // An option this runtime refuses outright (an unknown group).
      done({ ok: false, error: 'unsupported' });
      return;
    }
    socket.setTimeout(HANDSHAKE_TIMEOUT_MS, () => done({ ok: false, error: 'timeout' }));
    socket.on('error', (err) => done({ ok: false, error: classifyHandshakeError(err).error }));
  });
}

export const inspect = internalAction({
  args: {
    host: v.string(),
    port: v.number(),
    servername: v.string(),
    ecdhCurve: v.optional(v.string()),
    wantNames: v.optional(v.boolean()),
  },
  handler: (_ctx, a): Promise<HandshakeResult> => tlsInspect(a),
});

// --- X.509 ----------------------------------------------------------------------------------------

/**
 * Whether each certificate (PEM, as a probe brought it back) covers its name:
 * true / false, or null when it cannot be read.
 */
export const certCovers = internalAction({
  args: { checks: v.array(v.object({ pem: v.string(), name: v.string() })) },
  handler: async (_ctx, { checks }): Promise<(boolean | null)[]> => {
    if (checks.length > MAX_CERT_CHECKS) throw new Error('certCovers: too many certificates');
    return checks.map(({ pem, name }) => {
      try {
        return new X509Certificate(pem).checkHost(name) !== undefined;
      } catch {
        return null;
      }
    });
  },
});

// --- the internal probe ---------------------------------------------------------------------------

/**
 * Test seam: the internal probe's socket-level dependencies (TLS handshake,
 * TCP connect, resolver). The `tls-sni` shape check opens a real `node:tls`
 * socket, which a test must stub the way it stubs `fetch`.
 */
let internalProbeDeps: Omit<InternalProbeDeps, 'fetchFn'> = {};
export function __setInternalProbeDeps(deps: Omit<InternalProbeDeps, 'fetchFn'> | null): void {
  internalProbeDeps = deps ?? {};
}

/** FCP's own host connects to the target (probeOps `internal` source). */
export const internalProbe = internalAction({
  args: {
    target: v.object({
      address: v.string(),
      port: v.number(),
      addressKind: v.union(v.literal('ip'), v.literal('name')),
      protocol: v.union(
        v.literal('tcp'),
        v.literal('tls'),
        v.literal('https'),
        v.literal('tls-sni'),
      ),
      servername: v.optional(v.string()),
      requestedFamily: v.union(v.literal(4), v.literal(6), v.literal('any')),
      ipVersion: v.optional(v.union(v.literal(4), v.literal(6))),
    }),
  },
  handler: (_ctx, { target }): Promise<ProbeResult | ProbeUntested> =>
    runInternalProbe({ fetchFn: (...a) => fetch(...a), ...internalProbeDeps }, target),
});
