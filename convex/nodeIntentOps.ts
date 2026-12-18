'use node';
/**
 * The Node half of node intents: public resolution of an origin name and the
 * front ingress check (TLS to the origin name, the WebSocket path answered, a
 * foreign Host answered), which need sockets. The origin DNS records live in
 * nodeIntentDnsOps.ts (V8). Nothing here writes a workflow row directly.
 */
import { promises as dns } from 'node:dns';
import * as https from 'node:https';
import * as tls from 'node:tls';
import { v } from 'convex/values';
import { internalAction } from './_generated/server';
import { verifyResolution } from './lib/backend/originDns';

/** A lookup error that is an answer: the name has no such record, or does not exist. */
const NO_RECORD = new Set(['ENODATA', 'ENOTFOUND']);

/**
 * A and AAAA for one name. `conclusive` is false when either lookup failed
 * with anything but "no such record" (a timeout, a server failure, a refusal):
 * its empty list is then not known to be empty.
 */
async function resolveBoth(
  name: string,
): Promise<{ v4: string[]; v6: string[]; conclusive: boolean }> {
  let conclusive = true;
  const settle = (e: unknown) => {
    if (!NO_RECORD.has((e as { code?: string })?.code ?? '')) conclusive = false;
    return [] as string[];
  };
  const [v4, v6] = await Promise.all([
    dns.resolve4(name).catch(settle),
    dns.resolve6(name).catch(settle),
  ]);
  return { v4, v6, conclusive };
}

/**
 * The origin name as public resolvers answer it, against the addresses FCP's
 * records hold: DNS only, nothing dialled. The role sets the machine up (an
 * ACME certificate needs the name) only once FCP says the name resolves, and
 * reports applied after that, so this is proved before the applied report;
 * the full ingress check (`checkFrontIngress`) follows the report.
 */
export interface OriginResolution {
  resolves: boolean;
  answers: { v4: string[]; v6: string[] };
}
type OriginResolver = (a: {
  hostname: string;
  expected: { v4: string | null; v6: string | null };
}) => Promise<OriginResolution>;
let originResolver: OriginResolver | null = null;
/** Test seam: answer the origin name's resolution without DNS (null = the real lookup). */
export function __setOriginResolutionForTests(f: OriginResolver | null): void {
  originResolver = f;
}

export const checkOriginResolves = internalAction({
  args: {
    hostname: v.string(),
    expected: v.object({ v4: v.union(v.string(), v.null()), v6: v.union(v.string(), v.null()) }),
  },
  handler: async (_ctx, a): Promise<OriginResolution> => {
    if (originResolver) return originResolver(a);
    const { v4, v6 } = await resolveBoth(a.hostname);
    const answers = { v4, v6 };
    return { resolves: verifyResolution(answers, a.expected), answers };
  },
});

/** `conclusive: false` = a lookup failed (absent = both answered). */
type NameResolver = (name: string) => Promise<{ v4: string[]; v6: string[]; conclusive?: boolean }>;
let nameResolver: NameResolver | null = null;
/** Test seam: answer `resolveNames` without DNS (null = the real lookup). */
export function __setNameResolutionForTests(f: NameResolver | null): void {
  nameResolver = f;
}

/**
 * What public resolvers answer for a few names (A and AAAA): whether a Host
 * dialling a node by a name dials the node, or a front elsewhere
 * (edgeHostHides `resolveNodeNames`). DNS only; a failed lookup is no answer,
 * and the name is listed `inconclusive` (one of its lookups failed with
 * anything but "no such record"), so nothing is concluded from what is missing.
 */
export const resolveNames = internalAction({
  args: { names: v.array(v.string()) },
  handler: async (
    _ctx,
    { names },
  ): Promise<{ answers: Record<string, string[]>; inconclusive: string[] }> => {
    const answers: Record<string, string[]> = {};
    const inconclusive: string[] = [];
    // A few at a time: a node's Hosts may dial many names, each one query.
    for (let i = 0; i < names.length; i += 20)
      await Promise.all(
        names.slice(i, i + 20).map(async (name) => {
          const r = await (nameResolver ?? resolveBoth)(name).catch(() => ({
            v4: [] as string[],
            v6: [] as string[],
            conclusive: false,
          }));
          answers[name] = [...r.v4, ...r.v6];
          if (r.conclusive === false) inconclusive.push(name);
        }),
      );
    return { answers, inconclusive };
  },
});

function tlsCheck(
  host: string,
  port: number,
  servername: string,
): Promise<{ valid: boolean; names: string[] }> {
  return new Promise((resolve) => {
    const s = tls.connect(
      { host, port, servername, rejectUnauthorized: false, timeout: 8000 },
      () => {
        const cert = s.getPeerCertificate();
        const names = String(cert?.subjectaltname ?? '')
          .split(',')
          .map((x) => x.trim().replace(/^DNS:/i, '').toLowerCase())
          .filter(Boolean);
        resolve({
          valid: s.authorized === true && names.includes(servername.toLowerCase()),
          names,
        });
        s.end();
      },
    );
    s.on('error', () => resolve({ valid: false, names: [] }));
    s.on('timeout', () => {
      s.destroy();
      resolve({ valid: false, names: [] });
    });
  });
}

function httpsStatus(
  host: string,
  port: number,
  servername: string,
  hostHeader: string,
  path: string,
  headers: Record<string, string> = {},
): Promise<number | null> {
  return new Promise((resolve) => {
    const req = https.request(
      {
        host,
        port,
        servername,
        path,
        method: 'GET',
        headers: { host: hostHeader, ...headers },
        rejectUnauthorized: false,
        timeout: 8000,
      },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? null);
      },
    );
    // A transport that ACCEPTS the WebSocket handshake answers 101: Node hands
    // that to 'upgrade' (never 'response'), and without a listener it destroys
    // the socket and only emits 'close', taking the timeout with it. The check
    // then never returned and held the node's reconcile forever.
    req.on('upgrade', (res, socket) => {
      socket.destroy();
      resolve(res.statusCode ?? null);
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => {
      req.destroy();
      resolve(null);
    });
    // Last resort: whatever closed the request without an answer is no answer
    // (a settled promise ignores a later resolve).
    req.on('close', () => resolve(null));
    req.end();
  });
}

/**
 * The external hop of a front node, as the world sees it: the name resolves
 * to the intended addresses, TLS presents a publicly valid certificate naming
 * it, the WebSocket path is proxied (an upgrade attempt is answered by the
 * transport, not the decoy's 404), and a foreign Host header is answered.
 */
export interface FrontIngressCheck {
  resolves: boolean;
  answers: { v4: string[]; v6: string[] };
  tlsValid: boolean;
  certNames: string[];
  pathProxied: boolean;
  foreignHostAnswered: boolean;
}
type FrontIngressChecker = (a: {
  hostname: string;
  port: number;
  path: string;
  expected: { v4: string | null; v6: string | null };
}) => Promise<FrontIngressCheck>;
let ingressChecker: FrontIngressChecker | null = null;
/** Test seam: answer the external-hop check without DNS or sockets (null = the real check). */
export function __setFrontIngressCheckForTests(f: FrontIngressChecker | null): void {
  ingressChecker = f;
}

export const checkFrontIngress = internalAction({
  args: {
    hostname: v.string(),
    port: v.number(),
    path: v.string(),
    expected: v.object({ v4: v.union(v.string(), v.null()), v6: v.union(v.string(), v.null()) }),
  },
  handler: async (_ctx, a): Promise<FrontIngressCheck> => {
    if (ingressChecker) return ingressChecker(a);
    const answers = await resolveBoth(a.hostname);
    const resolves = verifyResolution(answers, a.expected);
    const dial = a.expected.v4 ?? answers.v4[0] ?? a.hostname;
    const cert = await tlsCheck(dial, a.port, a.hostname);
    const upgrade = await httpsStatus(dial, a.port, a.hostname, a.hostname, a.path, {
      connection: 'Upgrade',
      upgrade: 'websocket',
      'sec-websocket-version': '13',
      'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
    });
    const foreign = await httpsStatus(
      dial,
      a.port,
      'foreign-host.invalid',
      'foreign-host.invalid',
      '/',
    );
    return {
      resolves,
      answers,
      tlsValid: cert.valid,
      certNames: cert.names,
      // Xray answers a WebSocket handshake with 101 (or 400 for a bad one); the decoy answers 404.
      pathProxied: upgrade === 101 || upgrade === 400,
      foreignHostAnswered: foreign !== null && foreign < 500,
    };
  },
});
