/**
 * ISO-3166-1 alpha-2 country codes for the "trouble connecting? pick your region"
 * mirror selector. Only the CODES are bundled - display names are rendered at
 * runtime via `Intl.DisplayNames` in the user's locale (so the picker is localized
 * for free, fa/ar/ru/zh included, with zero translation upkeep).
 */
export const COUNTRY_CODES: string[] =
  'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(
    ' ',
  );

/** Localized country name for a code, falling back to the code itself. */
export function countryName(code: string, locale: string): string {
  // `XX`: FCP's own check from its server (the internal probe), not a region.
  if (code.toUpperCase() === 'XX') return "FCP's own check";
  try {
    return new Intl.DisplayNames([locale], { type: 'region' }).of(code) ?? code;
  } catch {
    return code;
  }
}

/**
 * The member's own answer to "Where are you connecting from?" as a country the
 * consent blocks may prefill: a listed country they chose, never the guess and
 * never "Somewhere else" (`ZZ`). Null when there is no such answer.
 */
export function ownCountryOf(
  view: { source: string; choice: string | null } | null | undefined,
): string | null {
  const c = view?.source === 'choice' ? view.choice : null;
  return c && c !== 'ZZ' && COUNTRY_CODES.includes(c) ? c : null;
}
