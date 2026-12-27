import { suggestionCountry } from './mirrorSuggestion';

/**
 * The warning a member sees when they pick a Privacy mode while connecting from
 * a country on the censored-country list: those modes are not made to get past
 * blocking. A warning only, never a refusal: the country can be a guess, and
 * the choice stays theirs. Worked out on the page from what it already holds;
 * nothing about it is sent or stored.
 */

/** Judged by the family, not by how the key is delivered: a Freedom mode can
 *  hand out a raw configuration too, and it is made for blocked networks. */
export function isPrivacyMode(m: { family?: string | null } | null | undefined): boolean {
  return m?.family === 'privacy';
}

/**
 * The censored country to warn about, or null. The member's word comes first:
 * the answer picked on this page (sign-up), then the stored one; "Somewhere
 * else" (`ZZ`) means no warning. Else the country guessed for their key (a
 * member on a VPN abroad keeps it), else this request's, each only when it is
 * on the list.
 */
export function privacyWarningCountry(o: {
  /** Sign-up: the answer picked on the page, `''` before one. */
  answer?: string;
  /** The sealed connection-region view, where the page has read it. */
  view?: {
    choice: string | null;
    guess?: { country: string } | null;
    options: readonly string[];
  } | null;
  geoCountry?: string | null;
  geoCountryCensored?: boolean;
}): string | null {
  const said = o.answer || o.view?.choice;
  if (said) {
    // A picked answer is always one the list offered; a stored one may have
    // left the list since.
    const listed = !!o.answer || !!o.view?.options.includes(said);
    return said !== 'ZZ' && listed ? said : null;
  }
  const guess = o.view?.guess?.country;
  if (guess && o.view?.options.includes(guess)) return guess;
  return suggestionCountry({ geoCountry: o.geoCountry, geoCountryCensored: o.geoCountryCensored });
}
