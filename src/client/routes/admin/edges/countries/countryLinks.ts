import { edgesPaths } from '../lib/routes';
import type { CountryTab } from './sections';

/** Preserve the expanded matrix when moving between country sections. */
export function countrySection(code: string, id: CountryTab, all: boolean) {
  const tab = id === 'overview' ? null : id;
  const path = edgesPaths.country(code, { tab });
  return all ? path + (tab ? '&' : '?') + 'all=1' : path;
}

/** Keep target selection on the country's existing Reachability tab. */
export const countryRuns = (code: string, target: string, all: boolean) =>
  `${countrySection(code, 'reachability', all)}&target=${encodeURIComponent(target)}`;

/** Only carry a country code across pages, never a free-form return URL. */
export const listCountry = (value: string) =>
  /^[a-z]{2}$/i.test(value) ? value.toUpperCase() : '';
export const filteredLists = (country: string, id?: string) => {
  const path = id ? edgesPaths.list(id) : edgesPaths.lists();
  const code = listCountry(country);
  return code ? `${path}?country=${code}` : path;
};
