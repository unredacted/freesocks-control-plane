/**
 * The words of a country's SNIs (pure; unit-tested): which
 * SNIs members there get, from which name list, what they count as there,
 * and whether other countries use them too (`CountryViewSni.scope`, from the
 * marks the selection reads).
 *
 * Exports:
 *   countryShort        "Iran"; an unknown code stays the code
 *   sniCardTitle   the country page's SNI card
 *   sniScopeBadge       the short badge of a scope (null: none shown)
 *   sniScopeLine        where else an SNI is used, in one sentence
 *   sniVerdictLine      what it counts as there, and why
 *   sniHandedLine       how many members there are handed it
 *   sniPreferLine   an SNI an allowlist puts first there, and what speaks against it
 *   sniSummaryLine      the countries list's count (null: no SNI in use)
 */
import type { CountryViewSni } from '@shared/contracts/edges';
import { countryName } from '@client/lib/countries';
import { NAME_BASIS_WORDS, STATE_WORDS, percent } from './words';

export function countryShort(code: string): string {
  const name = countryName(code, 'en');
  return name && name !== code ? name : code;
}

/** "China", "China or Russia", "China, Russia or Turkey". */
function orList(items: readonly string[]): string {
  if (items.length <= 1) return items[0] ?? '';
  return `${items.slice(0, -1).join(', ')} or ${items[items.length - 1]}`;
}

export function sniCardTitle(code: string): string {
  return `SNIs in ${countryShort(code)}`;
}

export function sniScopeBadge(s: Pick<CountryViewSni, 'scope'>, code: string): string | null {
  if (s.scope === 'only_here') return `Only for ${countryShort(code)}`;
  if (s.scope === 'not_here') return 'Not used here';
  return null;
}

export function sniScopeLine(
  s: Pick<CountryViewSni, 'scope' | 'blockedElsewhere'>,
  code: string,
): string {
  switch (s.scope) {
    case 'shared':
      return 'Shared across all countries.';
    case 'some':
      return `Shared except in ${orList(s.blockedElsewhere.map(countryShort))}.`;
    case 'only_here':
      return `Only for ${countryShort(code)}. Blocked in every other listed country.`;
    case 'not_here':
      return `Excluded from delivery in ${countryShort(code)}.`;
  }
}

export function sniVerdictLine(s: Pick<CountryViewSni, 'state' | 'basis'>): string {
  if (s.basis === 'checks')
    return `Checks suggest it ${s.state === 'blocked' ? 'is blocked' : 'works'}. No mark applied yet.`;
  return `${STATE_WORDS[s.state].label} here. ${NAME_BASIS_WORDS[s.basis]}`;
}

export function sniHandedLine(s: Pick<CountryViewSni, 'handed' | 'transports'>): string | null {
  const parts: string[] = [];
  if (s.handed > 0)
    parts.push(
      `${s.transports > 1 && s.handed >= 0.01 ? 'Up to ' : ''}${percent(s.handed)} of sampled keys.`,
    );
  if (s.transports > 1) parts.push(`On ${s.transports} transports.`);
  return parts.length > 0 ? parts.join(' ') : null;
}

/**
 * An SNI on an allowlist that prefers its SNIs (docs/edges.md "Names on a
 * country's allowlist"): what that does for members there, and what speaks
 * against it and waits for a person. Null when no list puts it first.
 */
export function sniPreferLine(s: Pick<CountryViewSni, 'preferred' | 'preferDoubt'>): string | null {
  if (!s.preferred) return null;
  if (s.preferDoubt === 'checks')
    return 'An allowlist still prioritizes this SNI despite failed checks. Mark it blocked on its SNI list to stop delivery.';
  if (s.preferDoubt === 'reports')
    return 'An allowlist still prioritizes this SNI despite unusually frequent member reports.';
  return 'An allowlist prioritizes this SNI over untested alternatives.';
}

export function sniSummaryLine(
  counts: { used: number; onlyHere: number; preferred?: number },
  code: string,
): string | null {
  if (counts.used === 0) return null;
  const parts = [`${counts.used} ${counts.used === 1 ? 'SNI' : 'SNIs'} in use there`];
  if (counts.onlyHere > 0) parts.push(`${counts.onlyHere} only for ${countryShort(code)}`);
  if (counts.preferred) parts.push(`${counts.preferred} preferred from lists`);
  return `${parts.join(', ')}.`;
}
