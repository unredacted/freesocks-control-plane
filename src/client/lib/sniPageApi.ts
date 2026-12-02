/**
 * Client data for the SNIs page (routes/admin/edges/names/SnisPage.svelte):
 * every name across every SNI list, and the per-country preference order.
 * The sample render, finding a list and moving a name are in sniApi.ts. Same layers as sniApi.ts: typed route
 * functions, keys, query wrappers. Keys live under sniKeys.all, so
 * `invalidateSni` refreshes everything here too.
 *
 * The wire shapes are in ./sniPageContract.ts.
 */
import { createQueries, createQuery } from '@tanstack/svelte-query';
import { apiClient } from './api';
import { fetchFamily, sniKeys } from './sniApi';
import { SniPreferenceView } from './sniPageContract';
import type { SniFamilyDetail, SniFamilySummary } from '../../shared/contracts/sni';

export * from './sniPageContract';

const BASE = '/api/v1/admin/edges/sni';
const enc = encodeURIComponent;

// --- the per-country preference order ---------------------------------------------------------

export const fetchPreferences = (country: string) =>
  apiClient.get(`${BASE}/preferences?country=${enc(country)}`, SniPreferenceView);
/** The whole order for one country, best first. An empty list clears it. */
export const putPreferences = (country: string, names: readonly string[]) =>
  apiClient.put(`${BASE}/preferences`, { country, names: [...names] }, SniPreferenceView);

export const sniPageKeys = {
  preferences: (country: string) => [...sniKeys.all, 'preferences', country] as const,
};

export const preferencesQuery = (country: () => string) =>
  createQuery(() => ({
    queryKey: sniPageKeys.preferences(country()),
    queryFn: () => fetchPreferences(country()),
    refetchInterval: 60_000,
    retry: false,
  }));

// --- every name across every list -------------------------------------------------------------

/**
 * Every list's page read at once (the same keys as the list page, so one
 * refresh serves both). `families` is the list of lists.
 */
export const familyDetailsQueries = (families: () => readonly SniFamilySummary[]) =>
  createQueries(() => ({
    queries: families().map((f) => ({
      queryKey: sniKeys.family(f.slug),
      queryFn: () => fetchFamily(f.slug),
      refetchInterval: 30_000,
    })),
    combine: (results) => ({
      details: results.map((r) => r.data).filter((d): d is SniFamilyDetail => !!d),
      pending: results.some((r) => r.isPending),
      error: results.find((r) => r.isError)?.error ?? null,
    }),
  }));
