/**
 * What one SNI counts as in one country, in one word (pure; unit-tested).
 * docs/edges.md "The page" ("One status per SNI and country").
 *
 * Every admin view of an SNI in a country reads this one rule: the SNIs page
 * (its country cells and the sheet's country list, from `SniNameRow`) and a
 * country's SNIs tab (from the country view's `CountryViewName` /
 * `CountryViewSni`). Before it, the SNIs page skipped what the checks suggest
 * and said "not known" where the country tab said "May work".
 *
 * The rule, first match wins:
 *   1. a mark (an operator's, or one the checks applied): Works / Blocked
 *   2. what the checks from inside (or a block list) suggest, not applied yet:
 *      May work / May be blocked
 *   3. members there report it: Reported
 *   4. Not known
 *
 * Only (1) changes what members are handed; (2) and (3) wait for a person.
 */
import type { CountryViewName, CountryViewSni } from '@shared/contracts/edges';
import type { SniNameRow } from '@shared/contracts/sni';

export type SniStatus =
  'works' | 'blocked' | 'may_work' | 'may_be_blocked' | 'reported' | 'unknown';

/** ok = works, bad = blocked, warn = waits for a person, none = nothing known. */
export type SniStatusTone = 'ok' | 'bad' | 'warn' | 'none';

export const SNI_STATUS_WORDS: Record<SniStatus, { label: string; tone: SniStatusTone }> = {
  works: { label: 'Works', tone: 'ok' },
  blocked: { label: 'Blocked', tone: 'bad' },
  may_work: { label: 'May work', tone: 'warn' },
  may_be_blocked: { label: 'May be blocked', tone: 'warn' },
  reported: { label: 'Reported', tone: 'warn' },
  unknown: { label: 'Not known', tone: 'none' },
};

/** The facts the rule reads, the same from every source. */
export interface SniStatusFacts {
  /** The mark standing there (an operator's or the checks'), or none. */
  mark: 'proven' | 'blocked' | null;
  /** Who wrote the mark. */
  markBy: 'operator' | 'checks' | null;
  /** What the checks (or a block list) suggest and nobody applied. */
  suggestion: 'proven' | 'blocked' | null;
  /** Where that suggestion comes from. */
  suggestedBy: 'checks' | 'list' | null;
  /** Members there single it out in their reports. */
  reported: boolean;
}

export function sniStatus(f: SniStatusFacts): SniStatus {
  if (f.mark) return f.mark === 'blocked' ? 'blocked' : 'works';
  if (f.suggestion) return f.suggestion === 'blocked' ? 'may_be_blocked' : 'may_work';
  return f.reported ? 'reported' : 'unknown';
}

/** Who says so, for a line under the word ("by you"); null when nobody does. */
export function sniStatusBy(f: SniStatusFacts): string | null {
  if (f.mark) return f.markBy === 'checks' ? 'The checks' : 'You';
  if (f.suggestion) return f.suggestedBy === 'list' ? 'A country list' : 'The checks';
  return f.reported ? 'Member reports' : null;
}

/** From the SNIs page's row (the SNI list's own read). */
export function factsOfNameRow(
  r: Pick<SniNameRow, 'blockedIn' | 'provenIn' | 'probeMarkedIn' | 'suspectIn' | 'vantage'>,
  cc: string,
): SniStatusFacts {
  const mark = r.blockedIn.includes(cc) ? 'blocked' : r.provenIn.includes(cc) ? 'proven' : null;
  const v = r.vantage.find((x) => x.country === cc);
  const suggestion = v?.suggestion ?? null;
  return {
    mark,
    markBy: mark ? (r.probeMarkedIn.includes(cc) ? 'checks' : 'operator') : null,
    suggestion,
    suggestedBy: suggestion ? (v?.provenance === 'list' ? 'list' : 'checks') : null,
    reported: r.suspectIn.includes(cc),
  };
}

/**
 * From a country view's name (one transport's copy) or its country-wide
 * summary. A summary carries no reports: pass them from its transports.
 */
export function factsOfCountryName(
  n: Pick<CountryViewSni, 'state' | 'basis'> & Partial<Pick<CountryViewName, 'reports' | 'lists'>>,
  reported = n.reports?.suspect ?? false,
): SniStatusFacts {
  const known = n.state === 'proven' || n.state === 'blocked' ? n.state : null;
  const marked = n.basis === 'mark' || n.basis === 'checks_mark';
  const suggested = n.basis === 'checks';
  // The view sets `lists.suggestion` only when the suggestion is the block list's.
  const fromList = n.lists?.suggestion === 'blocked';
  return {
    mark: marked ? known : null,
    markBy: marked && known ? (n.basis === 'checks_mark' ? 'checks' : 'operator') : null,
    suggestion: suggested ? known : null,
    suggestedBy: suggested && known ? (fromList ? 'list' : 'checks') : null,
    reported,
  };
}
