import { edgesPaths } from '../lib/routes';

/** Keep target selection on the country's existing Reachability tab. */
export const countryRuns = (code: string, target: string) =>
  `${edgesPaths.country(code, { tab: 'reachability' })}&target=${encodeURIComponent(target)}`;

/** Only carry a country code across pages, never a free-form return URL. */
export const listCountry = (value: string) =>
  /^[a-z]{2}$/i.test(value) ? value.toUpperCase() : '';
export const filteredLists = (country: string, id?: string) => {
  const path = id ? edgesPaths.list(id) : edgesPaths.lists();
  const code = listCountry(country);
  return code ? `${path}?country=${code}` : path;
};
