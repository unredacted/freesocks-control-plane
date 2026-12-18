/**
 * Qualify server names against their family's TARGET (never against a node):
 * one TLS handshake per name, presenting that name, verifying the chain for it
 * and recording the TLS version and ALPN. This is what an unauthenticated
 * prober presenting the name to a REALITY node would be shown, because REALITY
 * forwards such a handshake to the target.
 *
 * The target is operator-supplied, so the dial is guarded like the internal
 * probe: a hostname is resolved, EVERY answer must be public, and the
 * connection goes to one of those verified literals (never to the name again).
 * At most two handshakes a second per run, so a target never sees a scan.
 *
 * Runs in the V8 isolate; the lookups and handshakes are FCP's own sockets
 * (probeSockets.ts, through lib/edges/sockets.ts).
 */
import { v } from 'convex/values';
import { internalAction } from './_generated/server';
import { internal } from './_generated/api';
import { runWithCronOutcome } from './cronHeartbeat';
import type { DialAddress } from './lib/edges/dial';
import { socketsOf } from './lib/edges/sockets';
import { judgeHandshake, type HandshakeResult } from './lib/edges/sni/family';
import { allOnNetwork, qualificationNetworkVerdict } from './lib/edges/networks';
import { ROUTER_UPSTREAM_PORT } from './lib/backend/sniRouter';
import type { Id } from './_generated/dataModel';

const GAP_MS = 500;

/**
 * "Find a list for it" (docs/edges.md "Finding a list for a name"): the name
 * checked against every enabled list's cover site, by the same handshake and
 * judgement as qualification (a list on a network: the name must resolve on
 * it too). Nothing is written: the page offers the lists that pass, and a
 * move then checks it again against the one picked before it is used.
 */
export const findList = internalAction({
  args: { name: v.string() },
  handler: async (
    ctx,
    { name },
  ): Promise<{
    name: string;
    lists: { slug: string; label: string; holds: boolean; ok: boolean; code: string | null }[];
  }> => {
    const sockets = socketsOf(ctx);
    const { name: norm, lists } = await ctx.runQuery(internal.sniFamilies.coverSites, { name });
    const dialled = new Map<string, DialAddress>();
    const shaken = new Map<string, HandshakeResult>();
    const nameAnswers = lists.some((l) => l.network) ? await sockets.answersOf(norm) : [];
    const out = [];
    for (const l of lists) {
      if (!dialled.has(l.address)) dialled.set(l.address, await sockets.dial(l.address));
      const at = dialled.get(l.address)!;
      const network =
        l.network && at.ok
          ? qualificationNetworkVerdict(at.all, nameAnswers, l.network, { useAnyway: false })
          : null;
      let shake: HandshakeResult;
      if (!at.ok) shake = { ok: false, error: at.error };
      else if (network?.code) shake = { ok: false, error: network.code };
      else {
        // One handshake per cover site, however many lists share it.
        const key = `${at.host}|${l.port}`;
        if (!shaken.has(key)) {
          if (shaken.size > 0) await new Promise((r) => setTimeout(r, GAP_MS));
          shaken.set(key, await sockets.inspect({ host: at.host, port: l.port, servername: norm }));
        }
        shake = shaken.get(key)!;
      }
      const verdict = judgeHandshake(shake, { requireH2: l.requireH2 });
      out.push({
        slug: l.slug,
        label: l.label,
        holds: l.holds,
        ok: verdict.ok,
        code: verdict.code ?? null,
      });
    }
    // The lists that pass first, the one that holds it last.
    out.sort((x, y) => Number(y.ok) - Number(x.ok) || Number(x.holds) - Number(y.holds));
    return { name: norm, lists: out };
  },
});

export const run = internalAction({
  args: {},
  handler: async (ctx): Promise<{ checked: number; ok: number }> =>
    runWithCronOutcome(ctx, 'sni-qualify', async () => {
      // FCP's own test of sends still waiting on a node, on this cron's cadence
      // (sniAutoConfirm.ts; nothing while `edge.sni.autoConfirm` is off).
      await ctx.scheduler.runAfter(0, internal.sniAutoConfirm.sweep, {});
      const { names, networks, allNetworks, defer } = await ctx.runQuery(
        internal.sniFamilies.dueForQualification,
        {},
      );
      // What the pass walked past steps out of the head of the queue.
      if (defer.length > 0)
        await ctx.runMutation(internal.sniFamilies.deferQualification, { names: defer });
      const sockets = socketsOf(ctx);
      let ok = 0;
      const dialled = new Map<string, DialAddress>();
      for (const n of names) {
        // A cover-site router list's name is its own target (sniRouter.ts):
        // dialled on its own public answers, on the port the router dials.
        const own = n.own === true;
        const answers = own || n.network ? await sockets.answersOf(n.name) : [];
        let at: DialAddress;
        if (own) at = await sockets.dial(n.name);
        else {
          if (!dialled.has(n.address)) dialled.set(n.address, await sockets.dial(n.address));
          at = dialled.get(n.address)!;
        }
        const port = own ? ROUTER_UPSTREAM_PORT : n.port;
        // A family on a network: the target and the name must both live on it
        // (lib/edges/networks.ts), before any handshake is worth making. An
        // operator's "use anyway" lifts only the name's own network check.
        const net = n.network ? networks[n.network] : undefined;
        const network =
          net && at.ok
            ? qualificationNetworkVerdict(at.all, answers, net, {
                useAnyway: n.useAnyway === true,
              })
            : null;
        const shake: HandshakeResult = at.ok
          ? network?.code
            ? { ok: false, error: network.code }
            : await sockets.inspect({ host: at.host, port, servername: n.name })
          : { ok: false, error: at.error };
        const verdict = judgeHandshake(shake, { requireH2: n.requireH2 });
        if (verdict.ok) ok++;
        await ctx.runMutation(internal.sniFamilies.recordQualification, {
          id: n.id,
          ok: verdict.ok,
          code: verdict.code,
          tlsVersion: verdict.tlsVersion,
          alpn: verdict.alpn,
          // Recorded only under "use anyway": the page keeps such a name marked.
          ...(network?.offNetwork && n.useAnyway ? { offNetwork: true } : {}),
          // What this verdict was judged under: an operator who turned "use
          // anyway" on or off meanwhile gets the recheck they asked for instead.
          ...(n.network ? { useAnyway: n.useAnyway === true } : {}),
          // Where its own site lives: every network holding all its answers.
          ...(own
            ? {
                networks: Object.entries(allNetworks)
                  .filter(([, p]) => answers.length > 0 && allOnNetwork(answers, p))
                  .map(([id]) => id as Id<'edgeNetworks'>),
              }
            : {}),
        });
        await new Promise((r) => setTimeout(r, GAP_MS));
      }
      return { checked: names.length, ok };
    }),
});
