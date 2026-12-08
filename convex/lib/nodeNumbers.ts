/**
 * The numbers the Servers pages show per node (docs/servers.md "Node
 * numbers"): keys on the node, people online now and their peak over a day,
 * traffic today, CPU, and the 24-hour check bars. Pure: the reads are in
 * convex/nodeNumbers.ts, the shape is `NodeNumbers` / `NodeChecks` in
 * src/shared/contracts/servers.ts, and the Convex validators below name the
 * same fields (a test holds the two together).
 *
 * Every figure is null when it is not known (no recount yet, the backend did
 * not report it, no reading today): a page drops that line, never shows 0.
 */
import { v, type Infer } from 'convex/values';
import {
  CHECK_SLOT_MS,
  checkBars,
  firstShownSlot,
  slotOf,
  sumSlots,
  type CheckMark,
  type CheckSlot,
} from './checkHistory';
import type { NodeKeys } from './nodeKeyCounts';

const iso = (ms: number) => new Date(ms).toISOString();

// --- Validators (agree with the zod contract) ---------------------------------

export const checkMarkV = v.union(
  v.literal('ok'),
  v.literal('warn'),
  v.literal('bad'),
  v.literal('none'),
);
const barsV = v.array(checkMarkV);
const countryBarsV = v.object({ country: v.string(), bars: barsV });

export const nodeNumbersV = v.object({
  keys: v.union(
    v.object({
      total: v.number(),
      byGroup: v.array(v.object({ groupUuid: v.string(), keys: v.number() })),
      countedAt: v.union(v.string(), v.null()),
    }),
    v.null(),
  ),
  online: v.union(
    v.object({
      now: v.number(),
      peak24h: v.union(v.number(), v.null()),
      peakAt: v.union(v.string(), v.null()),
      line: v.array(v.object({ at: v.string(), max: v.number() })),
    }),
    v.null(),
  ),
  trafficToday: v.union(v.object({ bytes: v.number(), day: v.string(), at: v.string() }), v.null()),
  cpu: v.union(v.object({ load5: v.number(), cores: v.number(), percent: v.number() }), v.null()),
  statsAt: v.union(v.string(), v.null()),
});
export type NodeNumbersOut = Infer<typeof nodeNumbersV>;

export const nodeChecksV = v.object({
  from: v.string(),
  bars: v.union(barsV, v.null()),
  transports: v.array(
    v.object({
      tag: v.string(),
      app: v.union(barsV, v.null()),
      countries: v.array(countryBarsV),
    }),
  ),
  addresses: v.array(
    v.object({
      targetKind: v.union(v.literal('edge'), v.literal('relay')),
      targetRef: v.string(),
      port: v.union(v.number(), v.null()),
      tag: v.union(v.string(), v.null()),
      app: v.union(barsV, v.null()),
      countries: v.array(countryBarsV),
    }),
  ),
});
export type NodeChecksOut = Infer<typeof nodeChecksV>;

// --- People online ------------------------------------------------------------

export interface OnlineSlot {
  s: number;
  max: number;
}

/** Fold one reading of users online into the per-half-hour maxima (the last day kept). */
export function foldOnline(
  slots: readonly OnlineSlot[] | undefined,
  usersOnline: number,
  now: number,
): OnlineSlot[] {
  const first = firstShownSlot(now);
  const s = slotOf(now);
  const kept = (slots ?? []).filter((x) => x.s >= first && x.s <= s).map((x) => ({ ...x }));
  const n = Math.max(0, Math.round(usersOnline));
  const cur = kept.find((x) => x.s === s);
  if (cur) cur.max = Math.max(cur.max, n);
  else kept.push({ s, max: n });
  return kept.sort((a, b) => a.s - b.s);
}

export function onlineView(
  current: number | null,
  slots: readonly OnlineSlot[] | undefined,
  now: number,
): NodeNumbersOut['online'] {
  if (current === null) return null;
  const first = firstShownSlot(now);
  const shown = (slots ?? []).filter((x) => x.s >= first && x.s <= slotOf(now));
  let peak: OnlineSlot | null = null;
  for (const x of shown) if (!peak || x.max > peak.max) peak = x;
  return {
    now: current,
    peak24h: peak ? Math.max(peak.max, current) : null,
    peakAt: peak ? iso((peak.max >= current ? peak.s : slotOf(now)) * CHECK_SLOT_MS) : null,
    line: shown.map((x) => ({ at: iso(x.s * CHECK_SLOT_MS), max: x.max })),
  };
}

// --- Traffic and CPU ------------------------------------------------------------

/** Today's bytes, only while the reading is of today (UTC). */
export function trafficView(
  t: { bytes: number; day: string; at: number } | undefined,
  now: number,
): NodeNumbersOut['trafficToday'] {
  if (!t || t.day !== new Date(now).toISOString().slice(0, 10)) return null;
  return { bytes: t.bytes, day: t.day, at: iso(t.at) };
}

/** The 5-minute load over the cores, as a percent of the machine (may pass 100). */
export function cpuView(
  load5: number | undefined,
  cores: number | undefined,
): NodeNumbersOut['cpu'] {
  if (load5 === undefined || cores === undefined) return null;
  if (!Number.isFinite(load5) || load5 < 0 || !Number.isFinite(cores) || cores <= 0) return null;
  return { load5, cores, percent: Math.round((load5 / cores) * 100) };
}

export function keysView(
  keys: NodeKeys | undefined,
  known: boolean,
  countedAt: number | null,
): NodeNumbersOut['keys'] {
  if (!known) return null;
  return {
    total: keys?.total ?? 0,
    byGroup: keys?.byGroup ?? [],
    countedAt: countedAt === null ? null : iso(countedAt),
  };
}

// --- Checks ---------------------------------------------------------------------

export interface SeriesRow {
  lane: 'app' | 'probe';
  targetKind: 'edge' | 'relay';
  targetRef: string;
  port?: number;
  country?: string;
  tag?: string;
  slots: CheckSlot[];
}

const bars = (series: readonly CheckSlot[][], now: number): CheckMark[] =>
  checkBars(sumSlots(series, now), now);

function countryBars(rows: readonly SeriesRow[], now: number) {
  const by = new Map<string, CheckSlot[][]>();
  for (const r of rows)
    if (r.lane === 'probe' && r.country) by.set(r.country, [...(by.get(r.country) ?? []), r.slots]);
  return [...by.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([country, series]) => ({ country, bars: bars(series, now) }));
}

function appBars(rows: readonly SeriesRow[], now: number): CheckMark[] | null {
  const app = rows.filter((r) => r.lane === 'app').map((r) => r.slots);
  return app.length > 0 ? bars(app, now) : null;
}

/** A node's bars: the whole node, per transport (app check, per country) and per address. */
export function nodeChecksView(rows: readonly SeriesRow[], now: number): NodeChecksOut {
  const from = iso(firstShownSlot(now) * CHECK_SLOT_MS);
  const byTag = new Map<string, SeriesRow[]>();
  for (const r of rows) if (r.tag) byTag.set(r.tag, [...(byTag.get(r.tag) ?? []), r]);
  const byAddress = new Map<string, SeriesRow[]>();
  for (const r of rows) {
    // An edge is one address whatever it was checked on; a node's own origin
    // address is one per port (each port is another transport).
    const k =
      r.targetKind === 'edge' ? `edge:${r.targetRef}` : `relay:${r.targetRef}:${r.port ?? ''}`;
    byAddress.set(k, [...(byAddress.get(k) ?? []), r]);
  }
  return {
    from,
    bars:
      rows.length > 0
        ? bars(
            rows.map((r) => r.slots),
            now,
          )
        : null,
    transports: [...byTag.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([tag, rs]) => ({ tag, app: appBars(rs, now), countries: countryBars(rs, now) })),
    addresses: [...byAddress.values()].map((rs) => {
      const r = rs[0]!;
      return {
        targetKind: r.targetKind,
        targetRef: r.targetRef,
        port: rs.find((x) => x.port !== undefined)?.port ?? null,
        tag: rs.find((x) => x.tag)?.tag ?? null,
        app: appBars(rs, now),
        countries: countryBars(rs, now),
      };
    }),
  };
}
