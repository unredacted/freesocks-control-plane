/**
 * Suggested modes by country, admin side (Admin → Connection modes): per
 * country, the modes the picker suggests (`delivery.country.modes`,
 * convex/lib/countryModes.ts). The card also shows each country's exit
 * locations (`delivery.country.exits`) read only: those are edited on the
 * country's Preferences tab under Servers → Countries (docs/edges.md
 * "Country preferences"), so the card's save never writes them. With them, the
 * methods "Automatic" leaves out in that country (`delivery.auto.leaveOut`,
 * docs/auto-mode-design.md).
 */
import { exitRows } from './countryExits';

/** The server's MAX_MODES_PER_COUNTRY. */
export const MODE_SLOTS = 6;
/** The server's MAX_COUNTRY_MODE_COUNTRIES and MAX_EXIT_COUNTRIES: rows past it are never read. */
export const MAX_PREFERENCE_COUNTRIES = 64;

export interface CountryPreferenceRow {
  country: string;
  modes: string[];
  locations: string[];
  /** The modes a bundle ("Automatic") leaves out in this country. */
  leaveOut: string[];
}

function modeRows(raw: unknown): Array<{ country: string; modes: string[] }> {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((r) => {
    if (!r || typeof r !== 'object') return [];
    const { country, modes } = r as { country?: unknown; modes?: unknown };
    if (typeof country !== 'string' || !Array.isArray(modes)) return [];
    return [{ country, modes: modes.filter((m): m is string => typeof m === 'string') }];
  });
}

/** One row per country holding any list: mode countries first, in order. */
export function preferenceRows(
  modesRaw: unknown,
  exitsRaw: unknown,
  leaveOutRaw?: unknown,
): CountryPreferenceRow[] {
  const modes = modeRows(modesRaw);
  const exits = exitRows(exitsRaw);
  const leaveOuts = modeRows(leaveOutRaw);
  const leaveOutOf = (country: string) => leaveOuts.find((l) => l.country === country)?.modes ?? [];
  const out: CountryPreferenceRow[] = [];
  for (const m of modes) {
    if (out.some((r) => r.country === m.country)) continue;
    out.push({
      country: m.country,
      modes: m.modes,
      locations: exits.find((e) => e.country === m.country)?.locations ?? [],
      leaveOut: leaveOutOf(m.country),
    });
  }
  for (const e of exits) {
    if (out.some((r) => r.country === e.country)) continue;
    out.push({
      country: e.country,
      modes: [],
      locations: e.locations,
      leaveOut: leaveOutOf(e.country),
    });
  }
  for (const l of leaveOuts) {
    if (out.some((r) => r.country === l.country)) continue;
    out.push({ country: l.country, modes: [], locations: [], leaveOut: l.modes });
  }
  return out;
}

/** Ordered, de-duplicated, capped. */
function clean(list: readonly string[], cap: number): string[] {
  const out: string[] = [];
  for (const v of list) if (v && !out.includes(v) && out.length < cap) out.push(v);
  return out;
}

/** The settings a set of rows saves as: modes and leave-outs (empty lists drop out; exits are never written). */
export function preferencePatch(rows: readonly CountryPreferenceRow[]): {
  'delivery.country.modes': Array<{ country: string; modes: string[] }>;
  'delivery.auto.leaveOut': Array<{ country: string; modes: string[] }>;
} {
  const modes: Array<{ country: string; modes: string[] }> = [];
  const leaveOut: Array<{ country: string; modes: string[] }> = [];
  for (const r of rows) {
    const m = clean(r.modes, MODE_SLOTS);
    if (m.length > 0 && modes.length < MAX_PREFERENCE_COUNTRIES)
      modes.push({ country: r.country, modes: m });
    const l = clean(r.leaveOut ?? [], MODE_SLOTS);
    if (l.length > 0 && leaveOut.length < MAX_PREFERENCE_COUNTRIES)
      leaveOut.push({ country: r.country, modes: l });
  }
  return { 'delivery.country.modes': modes, 'delivery.auto.leaveOut': leaveOut };
}

/** The rows with one country's row put in place (added at the end when new), or removed (null). */
export function withRow(
  rows: readonly CountryPreferenceRow[],
  country: string,
  next: CountryPreferenceRow | null,
): CountryPreferenceRow[] {
  const at = rows.findIndex((r) => r.country === country);
  if (next === null) return rows.filter((r) => r.country !== country);
  if (at < 0) return [...rows, next];
  return [...rows.slice(0, at), next, ...rows.slice(at + 1)];
}

/** Move the item at `i` by `delta` (a no-op past either end). */
export function moved<T>(list: readonly T[], i: number, delta: -1 | 1): T[] {
  const j = i + delta;
  if (j < 0 || j >= list.length) return list.slice();
  const next = list.slice();
  [next[i], next[j]] = [next[j]!, next[i]!];
  return next;
}
