/**
 * Client data layer for the per-country SNI order
 * (`/api/v1/admin/edges/sni/preferences`; src/shared/contracts/sniPreferences.ts).
 * The only place this path is built.
 */
import { createQuery, type QueryClient } from '@tanstack/svelte-query';
import { apiClient } from './api';
import { SniPreferenceView } from '../../shared/contracts/sniPreferences';

const PATH = '/api/v1/admin/edges/sni/preferences';

/** One country's order (`*` = Everywhere). */
export const fetchSniPreferences = (country: string) =>
  apiClient.get(`${PATH}?country=${encodeURIComponent(country)}`, SniPreferenceView);

/** Replace one country's order, best first (`[]` clears it). Answers the new view. */
export const putSniPreferences = (country: string, names: readonly string[]) =>
  apiClient.put(PATH, { country, names: [...names] }, SniPreferenceView);

export const sniPreferenceKeys = {
  all: ['sni', 'preferences'] as const,
  country: (country: string) => ['sni', 'preferences', country] as const,
};

export const sniPreferencesQuery = (country: () => string) =>
  createQuery(() => {
    // A previous country's order can refetch after the sheet changes scope.
    // Always fetch the country that owns this cache entry.
    const cc = country();
    return {
      queryKey: sniPreferenceKeys.country(cc),
      queryFn: () => fetchSniPreferences(cc),
    };
  });

/** After a write: the order itself, and every country (a name's state can move with it). */
export function invalidateSniPreferences(qc: QueryClient): void {
  void qc.invalidateQueries({ queryKey: sniPreferenceKeys.all });
}
