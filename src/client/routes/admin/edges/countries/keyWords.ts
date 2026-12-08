/**
 * Keys by country in words (pure; unit-tested): how many keys are set to a
 * country, and what that number is not (docs/edges.md "Keys by country").
 *
 * The numbers are counts of keys of freedom modes: a key of a privacy mode
 * carries no country, and a member who never answered and was never guessed
 * is counted for no country. Every sentence here keeps to that.
 *
 * Exports:
 *   keysLine      one country's count, for its row and its page
 *   keysCard      under the countries: tiles for the keys no listed country holds, and a lead
 *   KEYS_SCOPE    the one-line reminder of what the count leaves out
 *   KEYS_UNLISTED / KEYS_NOT_COUNTED   why a page gives no number
 */
import type { CountryKeyCounts, CountryKeyTotals } from '@shared/contracts/edges';
import { relativeTime } from '../lib/time';

const num = (n: number) => n.toLocaleString('en-US');

/** What a count of keys by country leaves out, in one line. */
export const KEYS_SCOPE =
  'Only keys of freedom modes are counted. A key of a privacy mode carries no country, and a member who never answered and was never guessed is counted for no country.';

/** A country that is not on the list has no count of its own. */
export const KEYS_UNLISTED =
  'Keys are counted per country only for countries on the censored-country list.';

/** Before the first count has finished: no number, never zero. */
export const KEYS_NOT_COUNTED =
  'Keys by country are not counted yet. The first count runs a few minutes after an update.';

/**
 * One country's count: "212 keys are set to it: 180 by the member's own
 * answer, 32 by FCP's guess." `where` is how the page names the country
 * ("it" on the list, "this country" on its own page). Null until the first
 * count has finished.
 */
export function keysLine(
  keys: CountryKeyCounts,
  counted: boolean,
  where: 'it' | 'this country' = 'it',
): string | null {
  if (!counted) return null;
  const total = keys.answered + keys.guessed;
  if (total === 0) return `No key is set to ${where}.`;
  const head = `${num(total)} ${total === 1 ? 'key is' : 'keys are'} set to ${where}`;
  if (keys.guessed === 0) return `${head}, by the member's own answer.`;
  if (keys.answered === 0) return `${head}, by FCP's guess.`;
  return `${head}: ${num(keys.answered)} by the member's own answer, ${num(keys.guessed)} by FCP's guess.`;
}

/** One tile of "Keys by country" (the shape StatTiles draws). */
export interface KeyTile {
  label: string;
  /** Null before the first count: a dash, never 0. */
  value: number | null;
  sub?: string;
}

/**
 * The "Keys by country" card under the countries: three tiles for the keys no
 * listed country holds, and one paragraph whose first sentence is the lead
 * (the rest goes behind More). Before the first count the tiles are dashes
 * and the lead says the count has not run.
 */
export function keysCard(
  totals: CountryKeyTotals,
  now: number,
): { stats: KeyTile[]; text: string } {
  const counted = totals.counted;
  const when = totals.countedAt ? `, last ${relativeTime(totals.countedAt, now)}` : '';
  const stats: KeyTile[] = [
    { label: 'Opted out', value: counted ? totals.optOut : null, sub: 'chose no country' },
    {
      label: 'No answer or guess',
      value: counted ? totals.neither : null,
      sub: counted ? `counted daily${when}` : 'counted daily',
    },
    {
      label: 'Guessed elsewhere',
      value: counted ? totals.otherGuessed : null,
      sub: 'not on this list',
    },
  ];
  if (!counted) return { stats, text: `${KEYS_NOT_COUNTED} ${KEYS_SCOPE}` };
  return {
    stats,
    text: `Keys no country on the list holds; each country's own count is on its page. Opted out: the member chose not to give a country. Keys with no answer and no guess are counted once a day, and the numbers per country move as members answer. ${KEYS_SCOPE}`,
  };
}
