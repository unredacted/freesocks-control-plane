/**
 * Everything the SNIs tab reads, once per component that asks (the reads
 * share their query keys, so a second reader costs nothing): the SNI
 * settings (for the censored countries), every list and its SNIs, every
 * country's order, and what follows from them (lib/snisModel.ts).
 */
import { createQueries, useQueryClient } from '@tanstack/svelte-query';
import { familiesQuery, sniConfigQuery, sniKeys } from '@client/lib/sniApi';
import { familyDetailsQueries } from '@client/lib/sniPageApi';
import { fetchSniPreferences, sniPreferenceKeys } from '@client/lib/sniPreferencesApi';
import type { SniPreferenceView } from '../../../../../../shared/contracts/sniPreferences';
import { ranksOf, sniProblems } from './snisModel';
import { countryTabs, pageNames } from './sniPageWords';

export function snisReader() {
  const qc = useQueryClient();
  const config = sniConfigQuery();
  const families = familiesQuery();
  const details = familyDetailsQueries(() => families.data?.families ?? []);
  const curated = $derived(config.data?.config.curatedCountries ?? []);
  const tabs = $derived(countryTabs(curated));
  const orders = createQueries(() => ({
    queries: tabs.map((cc) => ({
      queryKey: sniPreferenceKeys.country(cc),
      queryFn: () => fetchSniPreferences(cc),
    })),
    combine: (results) => results.map((r) => r.data ?? null),
  }));
  const names = $derived(pageNames(details.details));
  const views = $derived(orders.filter((v): v is SniPreferenceView => !!v));
  const ranks = $derived(ranksOf(views));
  const problems = $derived(sniProblems(names, views));

  return {
    config,
    families,
    details,
    retryDetails() {
      for (const slug of Object.keys(details.errorOf)) {
        void qc.refetchQueries({ queryKey: sniKeys.family(slug) });
      }
    },
    /** The censored countries, in their list's order (a column each). */
    get curated() {
      return curated;
    },
    /** Everywhere, then the censored countries. */
    get tabs() {
      return tabs;
    },
    get names() {
      return names;
    },
    /** Every country's order read so far. */
    get orders() {
      return views;
    },
    get ranks() {
      return ranks;
    },
    get problems() {
      return problems;
    },
    /** Lists, their SNIs and the countries are all known (nothing country-shaped is drawn before). */
    get loading() {
      return (
        config.isPending || families.isPending || (details.pending && details.details.length === 0)
      );
    },
  };
}
export type SnisReader = ReturnType<typeof snisReader>;
