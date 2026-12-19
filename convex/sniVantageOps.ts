/**
 * Checks of server names from inside a country, the network half: one batch
 * (one address, one country, a few names) against one source. Runs in the V8
 * isolate (the Globalping SDK and the Atlas client are fetch only); FCP's own
 * resolver, its handshake with a real site and the X.509 check of a
 * certificate Atlas brought back are FCP's own sockets (probeSockets.ts,
 * through lib/edges/sockets.ts). Everything that decides lives in pure modules
 * (lib/edges/probes/nameCheck.ts, lib/edges/sni/vantage.ts).
 *
 * Every name of a batch is measured from the SAME vantages: Globalping reuses
 * the first measurement's probes (`locations` = its id), Atlas pins one probe
 * list for every definition. Calls to one service are spaced by
 * `edge.probe.sourceSpacingMs`. Nothing about the member side is involved:
 * the address is FCP's own, the name is a public site's.
 */
import { v } from 'convex/values';
import Globalping from 'globalping';
import { internalAction, type ActionCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import {
  GLOBALPING_USER_AGENT,
  recordingClient,
  type GlobalpingLike,
  type TimedReading,
} from './lib/edges/probes/globalping';
import { saveGlobalpingReadings, saveNamePool } from './lib/edges/probes/globalpingNote';
import { RIPE_ATLAS_BASE } from './lib/edges/probes/ripeatlas';
import { resolvePublic } from './lib/edges/dial';
import { socketsOf, type Sockets } from './lib/edges/sockets';
import { addressFamily } from './lib/edges/ip';
import { normalizeAddress } from './lib/edges/hosts';
import type { RealHostSkip } from '../src/shared/contracts/edgeCodes';
import {
  atlasNameBody,
  atlasProbeQuery,
  createFirstNameMeasurement,
  globalpingNameRequest,
  isNoProbesError,
  parseAtlasNameResults,
  parseAtlasProbes,
  parseGlobalpingNameResults,
  pickAtlasProbes,
  type CertCovers,
  type NamePool,
  type NameVantageResult,
} from './lib/edges/probes/nameCheck';
import type { ProbeNetworks } from './lib/edges/probes/networks';

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const GLOBALPING_DEADLINE_MS = 75_000;
const ATLAS_DEADLINE_MS = 150_000;

let globalpingFactory: (token: string) => GlobalpingLike = (token) =>
  new Globalping({
    auth: token || undefined,
    userAgent: GLOBALPING_USER_AGENT,
    timeout: 20_000,
  }) as unknown as GlobalpingLike;

/** Test seam: swap the SDK client. */
export function __setVantageGlobalpingFactory(f: typeof globalpingFactory | null): void {
  globalpingFactory =
    f ??
    ((token) =>
      new Globalping({
        auth: token || undefined,
        userAgent: GLOBALPING_USER_AGENT,
        timeout: 20_000,
      }) as unknown as GlobalpingLike);
}

let certCoversOverride: CertCovers | null = null;
/** Test seam: the leaf-certificate check (a fixture has no real chain). */
export function __setVantageCertCovers(f: CertCovers | null): void {
  certCoversOverride = f;
}

/**
 * The leaf certificates of one Atlas answer, checked against the name in one
 * call to FCP's X.509 (Node), so the pure parser can ask synchronously. A
 * certificate already checked for the name in this batch (`seen`, across polls)
 * is not sent again.
 */
async function certCoversFor(
  net: Sockets,
  body: unknown,
  name: string,
  seen: Map<string, boolean | null>,
): Promise<CertCovers> {
  if (certCoversOverride) return certCoversOverride;
  const key = (pem: string) => `${name}\u0000${pem}`;
  const fresh = [
    ...new Set(
      (Array.isArray(body) ? (body as Array<Record<string, unknown>>) : [])
        .map((raw) => (Array.isArray(raw?.cert) ? raw.cert[0] : undefined))
        .filter((pem): pem is string => typeof pem === 'string' && !seen.has(key(pem))),
    ),
  ];
  const answers = await net.certCovers(fresh.map((pem) => ({ pem, name })));
  fresh.forEach((pem, i) => seen.set(key(pem), answers[i] ?? null));
  return (pem, n) => seen.get(`${n}\u0000${pem}`) ?? null;
}

interface Row {
  id: Id<'sniVantageProbes'>;
  name: string;
  /** What is dialled: FCP's address, or for a real-host control the real site's. */
  address: string;
  port: number;
  /** A real-host control: the real site's address (also `address`). */
  realAddress?: string;
}
interface Settled {
  done: Array<{
    id: Id<'sniVantageProbes'>;
    externalId?: string;
    results: NameVantageResult[];
    realAddress?: string;
  }>;
  failed: Array<{ id: Id<'sniVantageProbes'>; error: string; realAddress?: string }>;
}

// --- real-host controls -------------------------------------------------------------------------

/** The real site is dialled on HTTPS: a name's public site answers there. */
const REAL_HOST_PORT = 443;

export interface RealHostDeps {
  /** Every answer for `name` in one address family (the system resolver). */
  lookup: (name: string, family: 4 | 6) => Promise<string[]>;
  /** One TLS handshake from FCP's host presenting `servername`: completed with a chain valid for it. */
  serves: (host: string, servername: string) => Promise<boolean>;
}

function socketRealHostDeps(net: Sockets): RealHostDeps {
  return {
    lookup: (name, family) => net.lookup(name, family),
    serves: async (host, servername) => {
      const r = await net.inspect({ host, port: REAL_HOST_PORT, servername });
      return r.ok && r.authorized === true;
    },
  };
}
let realHostOverrides: Partial<RealHostDeps> | null = null;
/** Test seam: the resolver and FCP's own handshake. */
export function __setRealHostDeps(d: Partial<RealHostDeps> | null): void {
  realHostOverrides = d;
}

/**
 * The real site of `name` as a vantage should dial it: its public DNS answer
 * in the family of FCP's address (every answer public, the first that is not
 * one of FCP's own), and only once a handshake from FCP's own host shows it
 * serves the name. Otherwise a skip code and nothing is dialled from the country.
 */
export async function realSiteOf(
  realHostDeps: RealHostDeps,
  name: string,
  family: 4 | 6,
  own: ReadonlySet<string>,
): Promise<{ ok: true; address: string } | { ok: false; error: RealHostSkip }> {
  const r = await resolvePublic(name, (n) => realHostDeps.lookup(n, family));
  if (!r.ok)
    return { ok: false, error: r.error === 'private_address' ? 'real_private' : 'real_resolve' };
  // Canonical spellings on both sides (`own` is canonical already), and the
  // lowest answer, not the first: a resolver that rotates its answers still
  // gives every source of a batch the same real site.
  const answers = [...new Set(r.addresses.map(normalizeAddress))].sort();
  const address = answers.find((a) => !own.has(a));
  if (!address) return { ok: false, error: 'real_is_ours' };
  let serves = false;
  try {
    serves = await realHostDeps.serves(address, name);
  } catch {
    serves = false;
  }
  return serves ? { ok: true, address } : { ok: false, error: 'real_not_serving' };
}

async function runGlobalping(
  rows: readonly Row[],
  c: {
    country: string;
    perCountryLimit: number;
    networks: ProbeNetworks;
    minVantages: number;
    spacingMs: number;
  },
  token: string,
  /** Collects what Globalping says about the allowance (saved by the caller). */
  readings: TimedReading[] = [],
): Promise<Settled & { pool: NamePool | null }> {
  const client = recordingClient(globalpingFactory(token), readings);
  const out: Settled & { pool: NamePool | null } = { done: [], failed: [], pool: null };
  const created: Array<{ row: Row; id: string }> = [];
  let first: string | null = null;
  for (const [i, row] of rows.entries()) {
    if (i > 0) await sleep(c.spacingMs);
    let res;
    if (first) res = await client.createMeasurement(globalpingNameRequest(row, { reuse: first }));
    else {
      // Shaped by the country's probes: too few home-network ones are topped up.
      const made = await createFirstNameMeasurement(
        client,
        row,
        {
          country: c.country,
          limit: c.perCountryLimit,
          networks: c.networks,
          minVantages: c.minVantages,
        },
        () => sleep(c.spacingMs),
      );
      res = made.res;
      out.pool = made.pool;
    }
    const id = res.ok ? (res.data as { id?: unknown } | undefined)?.id : undefined;
    if (typeof id !== 'string') {
      out.failed.push({
        id: row.id,
        error: isNoProbesError(res.response?.status, res.data) ? 'no_probes' : 'create_failed',
      });
      continue;
    }
    first ??= id;
    created.push({ row, id });
  }
  const deadline = Date.now() + GLOBALPING_DEADLINE_MS;
  const pending = new Map(created.map((x) => [x.row.id as string, x]));
  while (pending.size > 0 && Date.now() < deadline) {
    await sleep(3000);
    for (const [key, { row, id }] of pending) {
      const res = await client.getMeasurement(id);
      const data = res.ok ? (res.data as { status?: unknown; results?: unknown }) : null;
      if (!data || data.status !== 'finished') continue;
      out.done.push({
        id: row.id,
        externalId: id,
        results: parseGlobalpingNameResults(data.results, c.country, [row.name, row.address]),
      });
      pending.delete(key);
    }
  }
  for (const { row } of pending.values()) out.failed.push({ id: row.id, error: 'timeout' });
  return out;
}

async function atlasJson(url: string, key: string, init: RequestInit = {}) {
  const res = await fetch(url, {
    ...init,
    headers: {
      authorization: `Key ${key}`,
      accept: 'application/json',
      ...(init.body ? { 'content-type': 'application/json' } : {}),
    },
  });
  return { ok: res.ok, status: res.status, body: res.ok ? ((await res.json()) as unknown) : null };
}

async function runAtlas(
  net: Sockets,
  rows: readonly Row[],
  c: { country: string; perCountryLimit: number },
  key: string,
): Promise<Settled> {
  const out: Settled = { done: [], failed: [] };
  const failAll = (error: string) => {
    for (const r of rows) out.failed.push({ id: r.id, error });
    return out;
  };
  if (!key) return failAll('no_key');
  const af = rows[0]!.address.includes(':') ? 6 : 4;
  const probes = await atlasJson(`${RIPE_ATLAS_BASE}/probes/?${atlasProbeQuery(c.country)}`, key);
  if (!probes.ok) return failAll('probe_list_failed');
  const picked = pickAtlasProbes(parseAtlasProbes(probes.body, af), c.perCountryLimit);
  if (picked.length === 0) return failAll('no_probes');
  const asnByProbe: Record<number, string> = {};
  for (const p of picked) if (p.asn) asnByProbe[p.id] = p.asn;
  const created = await atlasJson(`${RIPE_ATLAS_BASE}/measurements/`, key, {
    method: 'POST',
    body: JSON.stringify(
      atlasNameBody(
        rows,
        picked.map((p) => p.id),
        af,
      ),
    ),
  });
  const ids = (created.body as { measurements?: unknown } | null)?.measurements;
  if (!created.ok || !Array.isArray(ids) || ids.length !== rows.length)
    return failAll('create_failed');
  const deadline = Date.now() + ATLAS_DEADLINE_MS;
  const pending = new Map(rows.map((r, i) => [r.id as string, { row: r, mid: Number(ids[i]) }]));
  const last = new Map<string, NameVantageResult[]>();
  const covers = new Map<string, boolean | null>();
  while (pending.size > 0 && Date.now() < deadline) {
    await sleep(10_000);
    for (const [k, { row, mid }] of pending) {
      const res = await atlasJson(`${RIPE_ATLAS_BASE}/measurements/${mid}/results/`, key);
      if (!res.ok) continue;
      const results = parseAtlasNameResults(res.body, row.name, {
        asnByProbe,
        certCovers: await certCoversFor(net, res.body, row.name, covers),
        redact: [row.address],
      });
      last.set(k, results);
      if (Array.isArray(res.body) && res.body.length >= picked.length) {
        out.done.push({ id: row.id, externalId: String(mid), results });
        pending.delete(k);
      }
    }
  }
  // Partial answers are evidence too; a measurement nobody answered timed out.
  for (const [k, { row, mid }] of pending) {
    const results = last.get(k) ?? [];
    if (results.length > 0) out.done.push({ id: row.id, externalId: String(mid), results });
    else out.failed.push({ id: row.id, error: 'timeout' });
  }
  return out;
}

export const executeBatch = internalAction({
  args: { batch: v.string(), source: v.union(v.literal('globalping'), v.literal('ripeatlas')) },
  handler: async (ctx: ActionCtx, { batch, source }): Promise<null> => {
    const c = await ctx.runQuery(internal.sniVantage.batchContext, { batch, source });
    if (!c) return null;
    // A gate closed after the plan (switched off, country or source taken out,
    // edges frozen): settle the rows, dial nothing.
    if (c.gate) {
      await ctx.runMutation(internal.sniVantage.finishBatch, {
        batch,
        done: [],
        failed: c.rows.map((r) => ({ id: r.id, error: c.gate! })),
      });
      return null;
    }
    const valid = c.rows.filter((r) => r.valid);
    const moved = c.rows.filter((r) => !r.valid).map((r) => ({ id: r.id, error: 'target_moved' }));
    if (valid.length === 0) {
      await ctx.runMutation(internal.sniVantage.finishBatch, { batch, done: [], failed: moved });
      return null;
    }
    await ctx.runMutation(internal.sniVantage.markRunning, { ids: valid.map((r) => r.id) });
    // A real-host control dials the name's real site instead of FCP's address,
    // once FCP's own host has found it (public, not ours) and seen it serve the
    // name; otherwise it is settled with the reason and nothing is dialled.
    const own = new Set(c.own);
    const net = socketsOf(ctx);
    const realHostDeps = { ...socketRealHostDeps(net), ...realHostOverrides };
    const dial: Row[] = [];
    const skipped: Settled['failed'] = [];
    for (const r of valid) {
      if (r.role !== 'real_host') {
        dial.push(r);
        continue;
      }
      // Real-host controls turned off since the plan: the real site is not visited.
      if (!c.realHostOn) {
        skipped.push({ id: r.id, error: 'gate_real_host' });
        continue;
      }
      const site = await realSiteOf(
        realHostDeps,
        r.name,
        addressFamily(r.address) === 'v6' ? 6 : 4,
        own,
      );
      if (site.ok)
        dial.push({ ...r, address: site.address, port: REAL_HOST_PORT, realAddress: site.address });
      else skipped.push({ id: r.id, error: site.error });
    }
    let settled: Settled & { pool?: NamePool | null };
    const readings: TimedReading[] = [];
    try {
      settled =
        dial.length === 0
          ? { done: [], failed: [] }
          : source === 'globalping'
            ? await runGlobalping(dial, c, c.secrets.globalpingToken, readings)
            : await runAtlas(net, dial, c, c.secrets.ripeAtlasKey);
    } catch {
      // Service text is never stored: the run failed, that is all.
      settled = { done: [], failed: dial.map((r) => ({ id: r.id, error: 'source_error' })) };
    }
    await saveGlobalpingReadings(ctx, readings);
    if (settled.pool) await saveNamePool(ctx, c.country, settled.pool);
    const realOf = new Map(dial.filter((r) => r.realAddress).map((r) => [r.id, r.realAddress!]));
    const withReal = <T extends { id: Id<'sniVantageProbes'> }>(x: T) =>
      realOf.has(x.id) ? { ...x, realAddress: realOf.get(x.id)! } : x;
    await ctx.runMutation(internal.sniVantage.finishBatch, {
      batch,
      done: settled.done.map(withReal),
      failed: [...settled.failed.map(withReal), ...skipped, ...moved],
    });
    return null;
  },
});
