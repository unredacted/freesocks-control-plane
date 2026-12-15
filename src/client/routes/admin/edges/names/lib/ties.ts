/**
 * Ties in a country's order (pure; unit-tested). docs/edges.md "Names for the
 * member's country": places share one priority in bands of `spread`
 * (`edge.sni.preferSpread`; band = (place - 1) / spread, rounded down, as
 * convex/lib/edges/sni/preferences.ts `preferenceBand`), and each member gets
 * the names of a band in their own order. So the order an operator sets is
 * not the order every member sees: "First choices" draws a band as one group,
 * and the member sample says when its first pick is one of a tie.
 *
 *   preferenceBand(place, spread)   the band of a place
 *   tieGroups(places, spread)       per row: the band it opens, or null
 *   tieWords(from, to)              the line over a band
 *   usableOn(port)                  the names one sampled port can hand out
 *   sampleTieWords(first, orders, usable)   the sample's line when its first pick is tied
 */
import type { SniPreferenceView } from '../../../../../../shared/contracts/sniPreferences';

export function preferenceBand(place: number, spread: number): number {
  return Math.floor((Math.max(1, Math.floor(place)) - 1) / Math.max(1, Math.floor(spread)));
}

export interface TieGroup {
  /** The first and last place shown in the band. */
  from: number;
  to: number;
  /** Rows in the band. */
  size: number;
  band: number;
}

/**
 * For rows in order, by their place: at the first row of a band holding two
 * or more rows, that band; null on every other row (and on every row when
 * each place has its own priority).
 */
export function tieGroups(places: readonly (number | null)[], spread: number): (TieGroup | null)[] {
  if (spread <= 1) return places.map(() => null);
  const bands = places.map((p) => (p === null ? null : preferenceBand(p, spread)));
  return places.map((p, i) => {
    const band = bands[i];
    if (p === null || band === null || band === undefined) return null;
    if (i > 0 && bands[i - 1] === band) return null;
    let j = i;
    while (j + 1 < places.length && bands[j + 1] === band) j++;
    if (j === i) return null;
    return { from: p, to: places[j]!, size: j - i + 1, band };
  });
}

/** The band of each row (null: no place), for drawing the rows of one band together. */
export function bandsOf(places: readonly (number | null)[], spread: number): (number | null)[] {
  return places.map((p) => (p === null || spread <= 1 ? null : preferenceBand(p, spread)));
}

export function tieWords(g: Pick<TieGroup, 'from' | 'to' | 'size'>): string {
  const places = g.size === 2 ? `${g.from} and ${g.to}` : `${g.from} to ${g.to}`;
  return `Places ${places} take turns. Each member gets them in their own order.`;
}

const joined = (names: readonly string[], word: 'and' | 'or') =>
  names.length <= 1
    ? (names[0] ?? '')
    : `${names.slice(0, -1).join(', ')} ${word} ${names[names.length - 1]}`;

/**
 * The names one sampled port can hand out (`GET sni/sample`): every name it
 * handed, and those it lists as "also eligible" (`outside_slots`). Selection
 * ranks only these, so a preferred name that is in use on another transport
 * does not tie here. A port whose list of reasons was cut short may leave
 * some eligible names out: the tie line then says less, never something wrong.
 */
export function usableOn(port: {
  handed: readonly string[];
  notHanded: readonly { name: string; reason: string }[];
}): ReadonlySet<string> {
  return new Set([
    ...port.handed,
    ...port.notHanded.filter((n) => n.reason === 'outside_slots').map((n) => n.name),
  ]);
}

/**
 * The sample member's first SNI when it shares a band with other names of the
 * order that applies (the country's when it ranks the name, else
 * Everywhere's) that this port can hand out (`usable`): which names rotate
 * with it, and, when the order puts another of them first, that this is why.
 * Null when the first pick has a band of its own here or is in no order.
 */
export function sampleTieWords(
  first: string,
  orders: readonly (SniPreferenceView | null | undefined)[],
  usable: ReadonlySet<string>,
): string | null {
  for (const o of orders) {
    const me = o?.names.find((n) => n.name === first);
    if (!o || !me) continue;
    const band = preferenceBand(me.rank, o.spread);
    const tied = o.names
      .filter(
        (n) =>
          n.state === 'active' &&
          (n.name === first || usable.has(n.name)) &&
          preferenceBand(n.rank, o.spread) === band,
      )
      .sort((a, b) => a.rank - b.rank);
    const others = tied.filter((n) => n.name !== first).map((n) => n.name);
    if (others.length === 0) return null;
    const top = tied[0]!;
    const head = `Tied: ${first} shares one priority with ${joined(others, 'and')}.`;
    return top.name === first
      ? `${head} Another member may get ${joined(others, 'or')} first.`
      : `${head} That is why it comes before ${top.name}, first in the order. Each member gets tied SNIs in their own order.`;
  }
  return null;
}
