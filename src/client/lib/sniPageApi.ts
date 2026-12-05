/**
 * Every name across every SNI list, for the SNIs page
 * (routes/admin/edges/names/SnisPage.svelte): each list's page read at once,
 * under the same keys as the list page, so `invalidateSni` refreshes both.
 * The country order is in sniPreferencesApi.ts; the sample render, finding a
 * list and moving a name in sniApi.ts.
 */
import { createQueries } from '@tanstack/svelte-query';
import { fetchFamily, sniKeys } from './sniApi';
import type { SniFamilyDetail, SniFamilySummary } from '../../shared/contracts/sni';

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
      /** A list's read that failed (by slug), told apart from one still loading. */
      errorOf: Object.fromEntries(
        families().flatMap((f, i) => (results[i]?.isError ? [[f.slug, results[i].error]] : [])),
      ) as Record<string, unknown>,
    }),
  }));
