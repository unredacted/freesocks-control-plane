/**
 * The provider accounts list and one account's tabs (pure; unit-tested in
 * accountList.test.ts).
 *
 * Exports:
 *   sortAccounts(accounts)       enabled first, then by name (the Providers list order;
 *                                "the first account" of a provider kind is the first here)
 *   ACCOUNT_TABS / AccountTab    the `?tab` values of an account page, in order
 *   ACCOUNT_TAB_LABELS           each tab's label
 *   accountTab(value)            a `?tab` value -> its tab (anything else -> overview)
 *   ACCOUNT_PARTS / accountPart  the Settings tab's `?part=` (templates, inventory)
 *   accountSearch(search)        an old six-tab link -> the new tab (+ part), or null
 */

export function sortAccounts<T extends { enabled: boolean; name: string }>(
  accounts: readonly T[],
): T[] {
  return [...accounts].sort(
    (a, b) => Number(!a.enabled) - Number(!b.enabled) || a.name.localeCompare(b.name),
  );
}

export const ACCOUNT_TABS = ['overview', 'locations', 'settings'] as const;
export type AccountTab = (typeof ACCOUNT_TABS)[number];

export const ACCOUNT_TAB_LABELS: Record<AccountTab, string> = {
  overview: 'Overview',
  locations: 'Locations',
  settings: 'Settings',
};

export function accountTab(value: string | null | undefined): AccountTab {
  return (ACCOUNT_TABS as readonly string[]).includes(value ?? '')
    ? (value as AccountTab)
    : 'overview';
}

/**
 * The sections of Settings (`?part=` opens Advanced as needed and
 * scrolls to it): what an old tab link names lands on its part.
 */
export const ACCOUNT_PARTS = ['cost', 'pool', 'limits', 'templates', 'inventory'] as const;
export type AccountPart = (typeof ACCOUNT_PARTS)[number];
export function accountPart(value: string | null | undefined): AccountPart | null {
  return (ACCOUNT_PARTS as readonly string[]).includes(value ?? '') ? (value as AccountPart) : null;
}

/** The account page's old six tabs: where each lives now (tab, and the Settings part). */
const OLD_TABS: Record<string, { tab: AccountTab; part: AccountPart | null }> = {
  countries: { tab: 'locations', part: null },
  templates: { tab: 'settings', part: 'templates' },
  inventory: { tab: 'settings', part: 'inventory' },
  credentials: { tab: 'settings', part: null },
};

/**
 * An account page address with an old `?tab=` (countries, templates,
 * inventory, credentials) -> the same page at its new tab, other params kept
 * in order (`?template=` too); null when nothing changes.
 */
export function accountSearch(search: string): string | null {
  const params = new URLSearchParams(search);
  const to = OLD_TABS[params.get('tab') ?? ''];
  if (!to) return null;
  const out = new URLSearchParams();
  for (const [k, v] of params) {
    if (k === 'part') continue;
    out.append(k, k === 'tab' ? to.tab : v);
  }
  if (to.part) out.set('part', to.part);
  return `?${out.toString()}`;
}
