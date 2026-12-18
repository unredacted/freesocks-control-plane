'use node';
/**
 * The Node half of the edge provider layer's network port (lib/edges/net.ts):
 * DNS lookups and one TLS handshake, which the V8 isolate cannot do. FCP's
 * own code only, no npm packages: the adapters, SDKs and DNS clients that use
 * these run in V8 and call in here through `ctx.runAction`.
 *
 * Every answer is a plain value or `{ code }`, so a resolver code (`ENODATA`)
 * crosses the action boundary intact and the V8 side can rethrow it.
 */
import { Resolver } from 'node:dns/promises';
import * as tls from 'node:tls';
import { v } from 'convex/values';
import { internalAction } from './_generated/server';
import { dnsCaaLookup } from './lib/edges/providers/dns/caaLookup';

/**
 * The Node version that runs `"use node"` actions, decided by the self-hosted
 * Convex backend image (its .nvmrc), not by FCP. The deploy entrypoint reads it
 * to refuse a backend below the floor (scripts/node-floor.mjs), and the edge
 * reconcile records it for the admin dashboard.
 */
export const runtimeInfo = internalAction({
  args: {},
  handler: async (): Promise<{ nodeVersion: string }> => ({ nodeVersion: process.version }),
});

type Answer<T> = { ok: true; value: T } | { ok: false; code: string };

async function answer<T>(fn: () => Promise<T>): Promise<Answer<T>> {
  try {
    return { ok: true, value: await fn() };
  } catch (e) {
    const code = (e as { code?: unknown })?.code;
    return { ok: false, code: typeof code === 'string' && code ? code : 'ELOOKUP' };
  }
}

/** CAA of exactly `name`, as the certificate authority reads it (system resolver). */
export const caa = internalAction({
  args: { name: v.string() },
  handler: (_ctx, { name }) => answer(() => dnsCaaLookup(name)),
});

/** Public NS of a zone; `[]` when it has none (system resolver). */
export const ns = internalAction({
  args: { zone: v.string() },
  handler: (_ctx, { zone }) =>
    answer(async () => {
      const resolver = new Resolver({ timeout: 4_000, tries: 2 });
      try {
        return await resolver.resolveNs(zone);
      } catch (e) {
        const code = (e as { code?: unknown }).code;
        if (code === 'ENODATA' || code === 'ENOTFOUND') return [];
        throw e;
      }
    }),
});

/**
 * One record type at Cloudflare's own resolver, which answers for a zone it
 * hosts without waiting on another resolver's cache (Spectrum applications).
 */
export const resolveAtCloudflare = internalAction({
  args: { kind: v.union(v.literal('CNAME'), v.literal('A'), v.literal('AAAA')), name: v.string() },
  handler: (_ctx, { kind, name }) =>
    answer(async () => {
      const r = new Resolver({ timeout: 3_000, tries: 2 });
      r.setServers(['1.1.1.1', '1.0.0.1', '[2606:4700:4700::1111]']);
      if (kind === 'CNAME') return await r.resolveCname(name);
      if (kind === 'A') return await r.resolve4(name);
      return await r.resolve6(name);
    }),
});

/**
 * Whether an address serves a hostname: one TLS handshake at `address:443`
 * with the hostname as SNI. `ready` = the chain verifies and names the
 * hostname; `pending` = it answered otherwise (another certificate, or the
 * handshake was refused); `unknown` = no answer.
 */
export const tlsServing = internalAction({
  args: { address: v.string(), hostname: v.string(), timeoutMs: v.number() },
  handler: (_ctx, { address, hostname, timeoutMs }) =>
    new Promise<'ready' | 'pending' | 'unknown'>((resolve) => {
      let settled = false;
      const done = (r: 'ready' | 'pending' | 'unknown') => {
        if (settled) return;
        settled = true;
        socket.destroy();
        resolve(r);
      };
      // The chain is checked by hand so a certificate for another name reads as
      // "not served yet" instead of a thrown error.
      const socket = tls.connect(
        {
          host: address,
          port: 443,
          servername: hostname,
          rejectUnauthorized: false,
          ALPNProtocols: ['http/1.1'],
        },
        () => {
          const cert = socket.getPeerCertificate();
          const named = !!cert && tls.checkServerIdentity(hostname, cert) === undefined;
          done(socket.authorized && named ? 'ready' : 'pending');
        },
      );
      socket.setTimeout(timeoutMs, () => done('unknown'));
      // A refused handshake (no certificate for this name) is an answer.
      socket.on('error', (err: NodeJS.ErrnoException) =>
        done(
          err.code === 'ETIMEDOUT' || err.code === 'ENETUNREACH' || err.code === 'EHOSTUNREACH'
            ? 'unknown'
            : 'pending',
        ),
      );
    }),
});
