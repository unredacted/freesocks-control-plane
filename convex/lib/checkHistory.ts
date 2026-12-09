/**
 * The last 24 hours of checks as half-hour bars (docs/servers.md "Node
 * numbers"). Pure: the table writer is convex/checkHistory.ts.
 *
 * A SERIES is one thing checked from one place: FCP's own app check of one
 * address, or one country's probe runs of one address (an edge, or the node's
 * own origin address at one port). Each series keeps, per half-hour SLOT, how
 * many results landed there as ok, warn and bad. Counts add, so any wider bar
 * (a transport in a country, a whole node) is the sum of its series, read
 * without rescanning a run.
 *
 * A slot's mark (`slotMark`):
 *   none   no result landed in it;
 *   ok     every result was ok;
 *   bad    at least half of the results were bad;
 *   warn   anything else (a partial result, or a minority of failures).
 * So one failed run among several reads as a warning, not a block, and a bar
 * only turns red when most of what was checked in that half hour failed.
 */

/** One half hour. */
export const CHECK_SLOT_MS = 30 * 60_000;
/** Slots shown: 24 hours. */
export const CHECK_SLOTS = 48;

/** The series of one node read at most (a node has a handful of addresses, each a few countries). */
export const NODE_SERIES_CAP = 600;

export type CheckMark = 'ok' | 'warn' | 'bad' | 'none';
/** What one result counts as. */
export type CheckResultMark = 'ok' | 'warn' | 'bad';

export interface CheckSlot {
  /** The slot number: floor(time / CHECK_SLOT_MS). */
  s: number;
  ok: number;
  warn: number;
  bad: number;
}

export const slotOf = (at: number): number => Math.floor(at / CHECK_SLOT_MS);

/** The oldest slot still shown at `now` (the window is the current slot and the 47 before it). */
export const firstShownSlot = (now: number): number => slotOf(now) - (CHECK_SLOTS - 1);

/**
 * Add one result at `at` and drop slots that fell out of the window. A result
 * from the future (a clock skew) lands in the current slot; one older than the
 * window is dropped.
 */
export function foldCheck(
  slots: readonly CheckSlot[],
  at: number,
  mark: CheckResultMark,
  now: number,
): CheckSlot[] {
  const first = firstShownSlot(now);
  const s = Math.min(slotOf(at), slotOf(now));
  const kept = slots.filter((x) => x.s >= first).map((x) => ({ ...x }));
  if (s < first) return kept;
  let slot = kept.find((x) => x.s === s);
  if (!slot) {
    slot = { s, ok: 0, warn: 0, bad: 0 };
    kept.push(slot);
  }
  slot[mark] += 1;
  return kept.sort((a, b) => a.s - b.s);
}

/** Sum several series slot by slot (inside the window at `now`). */
export function sumSlots(series: readonly (readonly CheckSlot[])[], now: number): CheckSlot[] {
  const first = firstShownSlot(now);
  const by = new Map<number, CheckSlot>();
  for (const slots of series)
    for (const x of slots) {
      if (x.s < first || x.s > slotOf(now)) continue;
      const cur = by.get(x.s) ?? { s: x.s, ok: 0, warn: 0, bad: 0 };
      cur.ok += x.ok;
      cur.warn += x.warn;
      cur.bad += x.bad;
      by.set(x.s, cur);
    }
  return [...by.values()].sort((a, b) => a.s - b.s);
}

/** The mark of one slot (the rule in the header). */
export function slotMark(c: Pick<CheckSlot, 'ok' | 'warn' | 'bad'>): CheckMark {
  const total = c.ok + c.warn + c.bad;
  if (total <= 0) return 'none';
  if (c.bad * 2 >= total) return 'bad';
  if (c.warn > 0 || c.bad > 0) return 'warn';
  return 'ok';
}

/** The bars of a series at `now`: CHECK_SLOTS marks, oldest first, the current half hour last. */
export function checkBars(slots: readonly CheckSlot[], now: number): CheckMark[] {
  const first = firstShownSlot(now);
  const by = new Map(slots.map((x) => [x.s, x]));
  const out: CheckMark[] = [];
  for (let i = 0; i < CHECK_SLOTS; i++) {
    const x = by.get(first + i);
    out.push(x ? slotMark(x) : 'none');
  }
  return out;
}

/** A probe round's verdict for one country (probeReachability `verdict`) as a result; unknown counts as none. */
export function probeVerdictMark(verdict: string): CheckResultMark | null {
  if (verdict === 'reachable') return 'ok';
  if (verdict === 'mixed') return 'warn';
  if (verdict === 'unreachable') return 'bad';
  return null;
}

/** FCP's app check verdict (CLIENT_CHECK_VERDICTS) as a result. */
export function appCheckMark(verdict: string): CheckResultMark {
  if (verdict === 'passed') return 'ok';
  if (verdict === 'passed_with_refusals') return 'warn';
  return 'bad';
}

// --- by country (the Countries tab and Reachability) --------------------------------------------

/** The series one by-country read takes at most (a series is one small row; far under the read limit). */
export const COUNTRY_SERIES_CAP = 2500;

/** The fields of a `checkHistory` row the by-country fold reads. */
export interface CountrySeriesRow {
  lane: 'app' | 'probe';
  targetKind: 'edge' | 'relay';
  targetRef: string;
  country?: string;
  slots: readonly CheckSlot[];
}

export interface CountryHistory {
  /** ISO start of the first half hour shown. */
  from: string;
  /** Every checked country: all of its probe series summed (the country card's bars). */
  countries: Array<{ country: string; bars: CheckMark[] }>;
  /** Per address (an edge, or a node's own address with its ports summed), per country. */
  targets: Array<{
    targetKind: 'edge' | 'relay';
    targetRef: string;
    countries: Array<{ country: string; bars: CheckMark[] }>;
  }>;
  /** FCP's own app check per address (not a country). */
  app: Array<{ targetKind: 'edge' | 'relay'; targetRef: string; bars: CheckMark[] }>;
  /** More series than one read takes: some bars are missing. */
  truncated: boolean;
}

const hasMark = (bars: readonly CheckMark[]) => bars.some((b) => b !== 'none');
const byCode = (a: { country: string }, b: { country: string }) =>
  a.country.localeCompare(b.country);

/**
 * The 24-hour bars by country, from every series (pure). Probe series are
 * summed per country and per (address, country) across ports; app series
 * stand per address. Anything with no result in the window is left out, so a
 * page hides the line rather than drawing 48 empty bars.
 */
export function countryHistory(
  rows: readonly CountrySeriesRow[],
  now: number,
  truncated = false,
): CountryHistory {
  const perCountry = new Map<string, CheckSlot[][]>();
  const perTarget = new Map<
    string,
    { targetKind: 'edge' | 'relay'; targetRef: string; by: Map<string, CheckSlot[][]> }
  >();
  const app: CountryHistory['app'] = [];
  for (const r of rows) {
    if (r.lane === 'app') {
      const bars = checkBars(r.slots, now);
      if (hasMark(bars)) app.push({ targetKind: r.targetKind, targetRef: r.targetRef, bars });
      continue;
    }
    if (!r.country) continue;
    const slots = [...r.slots];
    perCountry.set(r.country, [...(perCountry.get(r.country) ?? []), slots]);
    const key = `${r.targetKind}:${r.targetRef}`;
    const t = perTarget.get(key) ?? {
      targetKind: r.targetKind,
      targetRef: r.targetRef,
      by: new Map<string, CheckSlot[][]>(),
    };
    t.by.set(r.country, [...(t.by.get(r.country) ?? []), slots]);
    perTarget.set(key, t);
  }
  const bars = (series: CheckSlot[][]) => checkBars(sumSlots(series, now), now);
  const countries = [...perCountry]
    .map(([country, series]) => ({ country, bars: bars(series) }))
    .filter((c) => hasMark(c.bars))
    .sort(byCode);
  const targets = [...perTarget.values()]
    .map((t) => ({
      targetKind: t.targetKind,
      targetRef: t.targetRef,
      countries: [...t.by]
        .map(([country, series]) => ({ country, bars: bars(series) }))
        .filter((c) => hasMark(c.bars))
        .sort(byCode),
    }))
    .filter((t) => t.countries.length > 0)
    .sort((a, b) =>
      `${a.targetKind}:${a.targetRef}`.localeCompare(`${b.targetKind}:${b.targetRef}`),
    );
  app.sort((a, b) =>
    `${a.targetKind}:${a.targetRef}`.localeCompare(`${b.targetKind}:${b.targetRef}`),
  );
  return {
    from: new Date(firstShownSlot(now) * CHECK_SLOT_MS).toISOString(),
    countries,
    targets,
    app,
    truncated,
  };
}
