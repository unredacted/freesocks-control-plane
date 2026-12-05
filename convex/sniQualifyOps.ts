'use node';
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
 */
import { v } from 'convex/values';
import { internalAction } from './_generated/server';
import { internal } from './_generated/api';
import { runWithCronOutcome } from './cronHeartbeat';
import { isPublicIpLiteral } from './lib/edges/ip';
import { classifyHandshakeError, resolvePublic } from './lib/edges/probes/internal';
import { judgeHandshake, type HandshakeResult } from './lib/edges/sni/family';
import { allOnNetwork, qualificationNetworkVerdict } from './lib/edges/networks';
import { ROUTER_UPSTREAM_PORT } from './lib/backend/sniRouter';
import type { Id } from './_generated/dataModel';

const TIMEOUT_MS = 8000;
const GAP_MS = 500;

async function lookup(name: string): Promise<string[]> {
  const dns = await import('node:dns/promises');
  return (await dns.lookup(name, { all: true, verbatim: true })).map((a) => a.address);
}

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

export async function tlsInspect(args: {
  host: string;
  port: number;
  servername: string;
  /**
   * Offer only these key-exchange groups (`X25519`, `X25519MLKEM768`): whether
   * the target accepts that one. Absent = the runtime's defaults, as qualification uses.
   */
  ecdhCurve?: string;
  /** Also return the DNS names on the certificate presented. */
  wantNames?: boolean;
}): Promise<HandshakeResult> {
  const tls = await import('node:tls');
  return new Promise((resolve) => {
    let settled = false;
    const done = (r: HandshakeResult) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(r);
    };
    const socket = tls.connect(
      {
        host: args.host,
        port: args.port,
        servername: args.servername,
        // Completing the handshake is the point; validity is judged afterwards
        // so a bad certificate is reported as that, not as a transport error.
        rejectUnauthorized: false,
        ALPNProtocols: ['h2', 'http/1.1'],
        ...(args.ecdhCurve ? { ecdhCurve: args.ecdhCurve, minVersion: 'TLSv1.3' as const } : {}),
      },
      () =>
        done({
          ok: true,
          authorized: socket.authorized,
          protocol: socket.getProtocol(),
          alpn: socket.alpnProtocol || null,
          ...(args.wantNames
            ? { names: certNames(socket.getPeerCertificate()?.subjectaltname) }
            : {}),
        }),
    );
    socket.setTimeout(TIMEOUT_MS, () => done({ ok: false, error: 'timeout' }));
    socket.on('error', (err) => done({ ok: false, error: classifyHandshakeError(err).error }));
  });
}

/**
 * Where to dial a target: a public literal as is, a name resolved with EVERY
 * answer public, then one of those verified literals (never the name again).
 * Finding names dials a family's target through this too.
 */
export async function dialAddress(
  address: string,
  resolve: (name: string) => Promise<string[]> = lookup,
): Promise<{ ok: true; host: string; all: string[] } | { ok: false; error: string }> {
  const literal = /^[0-9.]+$/.test(address) || address.includes(':');
  if (literal)
    return isPublicIpLiteral(address)
      ? { ok: true, host: address, all: [address] }
      : { ok: false, error: 'private_address' };
  const r = await resolvePublic(address, resolve);
  return r.ok
    ? { ok: true, host: r.addresses[0]!, all: r.addresses }
    : { ok: false, error: r.error };
}

/** Every address a name resolves to (none when it does not resolve). */
async function answersOf(name: string): Promise<string[]> {
  try {
    return await lookup(name);
  } catch {
    return [];
  }
}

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
    const { name: norm, lists } = await ctx.runQuery(internal.sniFamilies.coverSites, { name });
    const dialled = new Map<string, Awaited<ReturnType<typeof dialAddress>>>();
    const shaken = new Map<string, HandshakeResult>();
    const nameAnswers = lists.some((l) => l.network) ? await answersOf(norm) : [];
    const out = [];
    for (const l of lists) {
      if (!dialled.has(l.address)) dialled.set(l.address, await dialAddress(l.address));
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
          shaken.set(key, await tlsInspect({ host: at.host, port: l.port, servername: norm }));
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
      let ok = 0;
      const dialled = new Map<string, Awaited<ReturnType<typeof dialAddress>>>();
      for (const n of names) {
        // A cover-site router list's name is its own target (sniRouter.ts):
        // dialled on its own public answers, on the port the router dials.
        const own = n.own === true;
        const answers = own || n.network ? await answersOf(n.name) : [];
        let at: Awaited<ReturnType<typeof dialAddress>>;
        if (own) at = await dialAddress(n.name);
        else {
          if (!dialled.has(n.address)) dialled.set(n.address, await dialAddress(n.address));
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
            : await tlsInspect({ host: at.host, port, servername: n.name })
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
