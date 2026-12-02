/**
 * Client data for the SNIs page (routes/admin/edges/names/SnisPage.svelte):
 * every name across every SNI list, the per-country preference order, and the
 * sample render ("What a member gets"). Same layers as sniApi.ts: typed route
 * functions, keys, query wrappers. Keys live under sniKeys.all, so
 * `invalidateSni` refreshes everything here too.
 *
 * The wire shapes are in ./sniPageContract.ts.
 */
import { createQueries, createQuery } from '@tanstack/svelte-query';
import { apiClient } from './api';
import { fetchFamily, sniKeys } from './sniApi';
import { EVERYWHERE, SniFindList, SniMoved, SniPreferenceView, SniSample } from './sniPageContract';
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
  sample: (p: SampleParams) => [...sniKeys.all, 'sample', p.country, p.seed] as const,
};

export const preferencesQuery = (country: () => string) =>
  createQuery(() => ({
    queryKey: sniPageKeys.preferences(country()),
    queryFn: () => fetchPreferences(country()),
    refetchInterval: 60_000,
    retry: false,
  }));

// --- the sample render ("What a member gets") -------------------------------------------------

export interface SampleParams {
  /** A country code, or `*` for a member with no country. */
  country: string;
  /** Any string: the same seed is the same member ("Try another member" picks a new one). */
  seed: string;
}

export const fetchSample = (p: SampleParams) => {
  const q = new URLSearchParams({ seed: p.seed });
  if (p.country !== EVERYWHERE) q.set('country', p.country);
  return apiClient.get(`${BASE}/sample?${q.toString()}`, SniSample);
};

export const sampleQuery = (params: () => SampleParams) =>
  createQuery(() => ({
    queryKey: sniPageKeys.sample(params()),
    queryFn: () => fetchSample(params()),
    staleTime: 30_000,
    retry: false,
  }));

// --- moving a name, and finding a list that serves it -----------------------------------------

/** Test a name against every list's cover site; the ones that pass can take it. Writes nothing. */
export const findListFor = (sni: string) =>
  apiClient.post(`${BASE}/names/find-list`, { sni }, SniFindList);

/** Move names to another list: marks kept, requalified there, drained on the source. */
export const moveNames = (slug: string, snis: readonly string[], to: string) =>
  apiClient.post(`${BASE}/families/${enc(slug)}/names/move`, { snis: [...snis], to }, SniMoved);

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
