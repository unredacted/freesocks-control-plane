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
 * At most two handshakes a second per run; a node never sees a scan. Runs in
 * the V8 isolate; the lookups and handshakes are FCP's own sockets
 * (probeSockets.ts, through lib/edges/sockets.ts).
 */
import { v } from 'convex/values';
import { internalAction, type ActionCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { runWithCronOutcome } from './cronHeartbeat';
import { isPublicIpLiteral } from './lib/edges/ip';
import { judgeHandshake } from './lib/edges/sni/family';
import { FALLBACK_PROOF, certCovers, guardDue, guardOwed } from './lib/edges/sni/router';
import { socketsOf, type Sockets } from './lib/edges/sockets';

const GAP_MS = 500;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * The guard's addresses, the nodes' own apart from the edges': the known
 * literals and every public answer of the nodes' hostnames.
 */
async function guardNow(
  ctx: ActionCtx,
  bindingId: Id<'sniInboundBindings'>,
): Promise<{ nodes: string[]; edges: string[] }> {
  const src = await ctx.runQuery(internal.sniRouter.guardSources, { bindingId });
  const net = socketsOf(ctx);
  const nodes = new Set(src.nodes.literals);
  for (const h of src.nodes.hostnames) for (const a of await net.answersOf(h)) nodes.add(a);
  // Private ranges are blocked by the guard's first rule already.
  const pub = (list: Iterable<string>) => [...list].filter((a) => isPublicIpLiteral(a));
  return { nodes: pub(nodes), edges: pub(src.edges) };
}

export const guardAddresses = internalAction({
  args: { bindingId: v.id('sniInboundBindings') },
  handler: async (ctx, { bindingId }): Promise<string[]> => {
    const { nodes, edges } = await guardNow(ctx, bindingId);
    return [...new Set([...nodes, ...edges])].sort();
  },
});

/** Which names a site (`host:port`) serves: TLS 1.3 and a certificate valid for the name. */
export const servedBy = internalAction({
  args: { target: v.string(), names: v.array(v.string()) },
  handler: async (ctx, { target, names }): Promise<string[]> => {
    const m = /^\[?([^\]]+?)\]?:(\d+)$/.exec(target);
    if (!m) return [];
    const net = socketsOf(ctx);
    const at = await net.dial(m[1]!);
    if (!at.ok) return [];
    const out: string[] = [];
    for (const name of names) {
      const r = await net.inspect({ host: at.host, port: Number(m[2]), servername: name });
      if (judgeHandshake(r, { requireH2: false }).ok) out.push(name);
      await sleep(GAP_MS);
    }
    return out;
  },
});

function randomHex(bytes: number): string {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

const sameNames = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && [...a].sort().every((n, i) => n === [...b].sort()[i]);

/**
 * One through-node check (exported for tests). The fallback presents a random
 * name no list holds, through the node AND to the default site itself: the
 * node must answer as that site does (the same certificate, or the same
 * refusal: a site that refuses names it does not serve refuses them through
 * the node too). A certificate through the node must cover the default host.
 */
export async function throughCheck(
  c: { name: string; host: string; port: number; defaultHost: string; defaultPort: number },
  inspect: Sockets['inspect'],
  dial: Sockets['dial'],
): Promise<{ ok: boolean; code?: string }> {
  if (c.name === FALLBACK_PROOF) {
    const random = `x${randomHex(6)}.invalid`;
    const node = await inspect({ host: c.host, port: c.port, servername: random, wantNames: true });
    const at = await dial(c.defaultHost);
    if (!at.ok) return { ok: false, code: 'fallback_site_unreachable' };
    const site = await inspect({
      host: at.host,
      port: c.defaultPort,
      servername: random,
      wantNames: true,
    });
    if (!site.ok) return node.ok ? { ok: false, code: 'fallback_wrong_site' } : { ok: true };
    if (!node.ok) return { ok: false, code: 'fallback_refused' };
    return certCovers(node.names ?? [], c.defaultHost) &&
      sameNames(node.names ?? [], site.names ?? [])
      ? { ok: true }
      : { ok: false, code: 'fallback_wrong_site' };
  }
  const r = await inspect({ host: c.host, port: c.port, servername: c.name });
  const verdict = judgeHandshake(r, { requireH2: false });
  return verdict.ok ? { ok: true } : { ok: false, code: verdict.code ?? 'q_unreachable' };
}

/** Where these sites answer: a literal as it is, a name by its public DNS answers. */
async function sitesAt(ctx: ActionCtx, sites: readonly string[]): Promise<string[]> {
  const names = sites.filter((s) => !isPublicIpLiteral(s));
  const out = [...sites];
  for (let i = 0; i < names.length; i += 500)
    for (const a of await socketsOf(ctx).resolveNames(names.slice(i, i + 500), true))
      out.push(...a.v4, ...a.v6);
  return out;
}

/**
 * Write the guards that lack an address, whether or not the names changed. The
 * write restarts Xray on every node of the profile, and edges come and go by
 * themselves, so an edge's new address waits for the operator's hour unless a
 * site the router dials answers at it; a node's own never waits. Every router
 * of the profile that lacks one goes into the SAME write: one restart.
 */
async function refreshGuards(ctx: ActionCtx): Promise<void> {
  const { hourUtc, routers } = await ctx.runQuery(internal.sniRouter.routerGuards, {});
  const byProfile = new Map<string, { ids: Id<'sniInboundBindings'>[]; due: boolean }>();
  for (const r of routers) {
    const owed = guardOwed(r.guard, await guardNow(ctx, r.bindingId));
    if (owed.missing.length === 0) continue;
    const at = { now: Date.now(), hourUtc };
    const p = byProfile.get(r.profile) ?? { ids: [], due: false };
    p.ids.push(r.bindingId);
    p.due ||= guardDue(owed, [], at) || guardDue(owed, await sitesAt(ctx, r.sites), at);
    byProfile.set(r.profile, p);
  }
  for (const { ids, due } of byProfile.values()) {
    if (!due) continue;
    try {
      await ctx.runAction(internal.sniRollouts.refreshGuards, { bindingIds: ids });
    } catch (err) {
      // Busy (another change holds the profile): the next run tries again.
      console.warn(`[sni-router] guard refresh deferred: ${(err as Error).message}`);
    }
  }
}

/** The `sni-router` cron (cronGates.ts): advance every convert or revert, then the due checks. */
export const run = internalAction({
  args: {},
  handler: async (ctx): Promise<{ checked: number }> =>
    runWithCronOutcome(ctx, 'sni-router', async () => {
      for (const bindingId of await ctx.runQuery(internal.sniRouter.routerBindings, {}))
        await ctx.runMutation(internal.sniRouter.advance, { bindingId });
      await refreshGuards(ctx);
      const due = await ctx.runQuery(internal.sniRouter.dueChecks, {});
      const net = socketsOf(ctx);
      const results = [];
      for (const c of due) {
        results.push({
          bindingId: c.bindingId,
          listenerId: c.listenerId,
          name: c.name,
          ...(await throughCheck(c, net.inspect, net.dial)),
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
