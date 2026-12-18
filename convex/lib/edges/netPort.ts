/**
 * Install the network port (./net.ts) for one V8 action: every lookup becomes
 * a `runAction` into convex/netOps.ts, the Node half. Call it first in any
 * action that can reach an edge provider adapter or a DNS client.
 */
import { internal } from '../../_generated/api';
import { internalAction, type ActionCtx } from '../../_generated/server';
import { NetLookupError, setNetPort } from './net';

type Answer<T> = { ok: true; value: T } | { ok: false; code: string };

function unwrap<T>(a: Answer<T>): T {
  if (a.ok) return a.value;
  throw new NetLookupError(a.code);
}

export function useNetPort(ctx: ActionCtx): void {
  setNetPort({
    caa: async (name) => unwrap(await ctx.runAction(internal.netOps.caa, { name })),
    ns: async (zone) => unwrap(await ctx.runAction(internal.netOps.ns, { zone })),
    resolveAtCloudflare: async (kind, name) =>
      unwrap(await ctx.runAction(internal.netOps.resolveAtCloudflare, { kind, name })),
    tlsServing: (opts) => ctx.runAction(internal.netOps.tlsServing, opts),
  });
}

/**
 * `internalAction` that installs the network port before its handler runs:
 * for every action that can reach an edge provider adapter or a DNS client.
 */
export const netAction = ((def: {
  handler: (ctx: ActionCtx, args: unknown) => unknown;
  [k: string]: unknown;
}) =>
  internalAction({
    ...def,
    handler: (ctx: ActionCtx, args: unknown) => {
      useNetPort(ctx);
      return def.handler(ctx, args);
    },
  } as never)) as unknown as typeof internalAction;
