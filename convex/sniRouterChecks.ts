'use node';
/**
 * The network half of a cover-site router (convex/sniRouter.ts): resolving the
 * guard's hostnames, checking names against a site, and the through-node
 * checks. A through-node check is what an unauthenticated prober presenting
 * the name to that node's tested address is shown: the router must hand it
 * that name's own site, with a certificate valid for the name. A fallback
 * check presents a random name no list holds: the DEFAULT site must answer
 * (its certificate covers the default cover host; it mismatches the presented
 * name, as it should).
 *
 * At most two handshakes a second per run; a node never sees a scan.
 */
import { randomBytes } from 'node:crypto';
import { v } from 'convex/values';
import { internalAction } from './_generated/server';
import { internal } from './_generated/api';
import { runWithCronOutcome } from './cronHeartbeat';
import { isPublicIpLiteral } from './lib/edges/ip';
import { judgeHandshake } from './lib/edges/sni/family';
import { FALLBACK_PROOF, certCovers } from './lib/edges/sni/router';
import { dialAddress, tlsInspect } from './sniQualifyOps';

const GAP_MS = 500;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function lookup(name: string): Promise<string[]> {
  const dns = await import('node:dns/promises');
  try {
    return (await dns.lookup(name, { all: true, verbatim: true })).map((a) => a.address);
  } catch {
    return [];
  }
}

/** The guard's addresses: the known literals and every public answer of the known hostnames. */
export const guardAddresses = internalAction({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }): Promise<string[]> => {
    const src = await ctx.runQuery(internal.sniRouter.guardSources, { bindingId });
    const out = new Set(src.literals);
    for (const h of src.hostnames) for (const a of await lookup(h)) out.add(a);
    // Private ranges are blocked by the guard's first rule already.
    return [...out].filter((a) => isPublicIpLiteral(a)).sort();
  },
});

/** Which names a site (`host:port`) serves: TLS 1.3 and a certificate valid for the name. */
export const servedBy = internalAction({
  args: { target: v.string(), names: v.array(v.string()) },
  handler: async (_ctx, { target, names }): Promise<string[]> => {
    const m = /^\[?([^\]]+?)\]?:(\d+)$/.exec(target);
    if (!m) return [];
    const at = await dialAddress(m[1]!);
    if (!at.ok) return [];
    const out: string[] = [];
    for (const name of names) {
      const r = await tlsInspect({ host: at.host, port: Number(m[2]), servername: name });
      if (judgeHandshake(r, { requireH2: false }).ok) out.push(name);
      await sleep(GAP_MS);
    }
    return out;
  },
});

/** One through-node check (exported for tests). */
export async function throughCheck(
  c: { name: string; host: string; port: number; defaultHost: string },
  inspect: typeof tlsInspect = tlsInspect,
): Promise<{ ok: boolean; code?: string }> {
  if (c.name === FALLBACK_PROOF) {
    const random = `x${randomBytes(6).toString('hex')}.invalid`;
    const r = await inspect({ host: c.host, port: c.port, servername: random, wantNames: true });
    if (!r.ok) return { ok: false, code: 'fallback_refused' };
    return certCovers(r.names ?? [], c.defaultHost)
      ? { ok: true }
      : { ok: false, code: 'fallback_wrong_site' };
  }
  const r = await inspect({ host: c.host, port: c.port, servername: c.name });
  const verdict = judgeHandshake(r, { requireH2: false });
  return verdict.ok ? { ok: true } : { ok: false, code: verdict.code ?? 'q_unreachable' };
}

/** The `sni-router` cron (cronGates.ts): advance every convert or revert, then the due checks. */
export const run = internalAction({
  args: {},
  handler: async (ctx): Promise<{ checked: number }> =>
    runWithCronOutcome(ctx, 'sni-router', async () => {
      for (const bindingId of await ctx.runQuery(internal.sniRouter.routerBindings, {}))
        await ctx.runMutation(internal.sniRouter.advance, { bindingId });
      const due = await ctx.runQuery(internal.sniRouter.dueChecks, {});
      const results = [];
      for (const c of due) {
        results.push({
          bindingId: c.bindingId,
          listenerId: c.listenerId,
          name: c.name,
          ...(await throughCheck(c)),
        });
        await sleep(GAP_MS);
      }
      if (results.length) await ctx.runMutation(internal.sniRouter.recordChecks, { results });
      // A pass may have made a name ready for FCP's authenticated test.
      if (results.some((r) => r.ok))
        await ctx.scheduler.runAfter(0, internal.sniAutoConfirm.sweep, {});
      return { checked: results.length };
    }),
});
