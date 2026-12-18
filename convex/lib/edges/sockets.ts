/**
 * The V8 side's handle on FCP's own sockets (convex/probeSockets.ts, the only
 * `"use node"` part of the probes and the server-name checks). Each call is
 * one `ctx.runAction` with plain data both ways; the public-address rule for
 * what may be dialled stays here, in the isolate (lib/edges/dial.ts).
 */
import type { ActionCtx } from '../../_generated/server';
import { internal } from '../../_generated/api';
import { dialAddress, type DialAddress } from './dial';
import type { HandshakeResult, InspectArgs } from './sni/handshake';
import type { NameAnswers } from './sni/hunt/paced';

export type { InspectArgs };

export interface Sockets {
  /** Every answer for a name (system resolver); throws with the resolver's code. */
  lookup(name: string, family?: 4 | 6): Promise<string[]>;
  /** Every answer, or none when the name does not resolve. */
  answersOf(name: string): Promise<string[]>;
  /** Where to dial an address: a public literal, or a name whose every answer is public. */
  dial(address: string): Promise<DialAddress>;
  /** One TLS handshake presenting `servername` (judged by the caller). */
  inspect(args: InspectArgs): Promise<HandshakeResult>;
  /** A and AAAA answers of a batch of names, paced when `perSecond` is given. */
  resolveNames(names: string[], withV6: boolean, perSecond?: number): Promise<NameAnswers[]>;
  /** Whether each PEM certificate covers its name (null: unreadable). */
  certCovers(checks: Array<{ pem: string; name: string }>): Promise<(boolean | null)[]>;
}

export function socketsOf(ctx: ActionCtx): Sockets {
  const lookup = async (name: string, family?: 4 | 6): Promise<string[]> => {
    const r = await ctx.runAction(internal.probeSockets.lookup, {
      name,
      ...(family ? { family } : {}),
    });
    // The resolver's own code, where lib/edges/dial.ts reads it.
    if ('error' in r) throw Object.assign(new Error(r.error), { code: r.error });
    return r.addresses;
  };
  return {
    lookup,
    answersOf: async (name) => {
      try {
        return await lookup(name);
      } catch {
        return [];
      }
    },
    dial: (address) => dialAddress(address, (n) => lookup(n)),
    inspect: (args) => ctx.runAction(internal.probeSockets.inspect, args),
    resolveNames: (names, withV6, perSecond) =>
      ctx.runAction(internal.probeSockets.resolveNames, {
        names,
        withV6,
        ...(perSecond !== undefined ? { perSecond } : {}),
      }),
    certCovers: (checks) =>
      checks.length === 0
        ? Promise.resolve([])
        : ctx.runAction(internal.probeSockets.certCovers, { checks }),
  };
}
