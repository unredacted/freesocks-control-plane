/**
 * Which countries' App Stores do not carry an app. An iPhone installs from the
 * App Store only, and Apple keeps a separate one per country, so a store link
 * that works in one country is a dead end in another. The client catalog's
 * `appStoreMissing` holds the countries, checked with Apple's public lookup
 * (docs/client-compatibility.md "Install links"). Zod-free: Convex imports it.
 */

/** Longest accepted list (there are about 175 App Stores). */
export const APP_STORE_MISSING_MAX = 200;

/** Known-shape country codes: upper-cased, deduped, sorted. Null = one of them is not a code. */
export function cleanCountryCodes(raw: readonly string[]): string[] | null {
  const out = new Set<string>();
  for (const value of raw) {
    const code = value.trim().toUpperCase();
    if (!code) continue;
    if (!/^[A-Z]{2}$/.test(code)) return null;
    out.add(code);
  }
  return out.size > APP_STORE_MISSING_MAX ? null : [...out].sort();
}

/**
 * Whether a member in `country` can't install the app on `platform` for want of
 * a store listing. Only the iPhone tab has that limit, and an unknown country
 * hides nothing.
 */
export function missingFromStore(
  app: { appStoreMissing?: readonly string[] },
  platform: string,
  country: string | null | undefined,
): boolean {
  return platform === 'ios' && !!country && (app.appStoreMissing ?? []).includes(country);
}
