/**
 * The Overview's Action needed list, read once and shared by everything that
 * counts problems: the Overview (its panel, its badge, its verdict) and the
 * Servers top bar's fleet chip. Both hand in their BackendFeed reports (each
 * renders one BackendFeed per observable backend; the queries share one cache),
 * so both merge the very same rows and show the same `summary.total`.
 *
 *   rows      every row, most urgent first (overviewModel.ts `mergeAttention`)
 *   groups    one per line of the list, "For later" left out (`groupRows`)
 *   summary   the count by severity (fleetModel.ts `actionSummary`)
 *   ready     every source answered at least once (the chip waits for it)
 *   incomplete  a contributing source is unavailable or out of date
 */
import { attentionQuery, countryViewSummaryQuery, providersQuery } from '@client/lib/edgesApi';
import { observeAlerts, useAcknowledgments } from './acknowledgments.svelte';
import { actionQueue, overviewAlert } from './alerts';
import { observationSummary, type Observation } from '../overview/dataAge';
import { actionSummary, type ActionSummary } from '../overview/fleetModel';
import {
  mergeAttention,
  splitLater,
  type BackendInput,
  type OverviewGroup,
  type OverviewRow,
} from '../overview/overviewModel';

export interface ActionNeeded {
  readonly rows: OverviewRow[];
  readonly groups: OverviewGroup[];
  readonly acknowledged: OverviewRow[];
  readonly summary: ActionSummary;
  readonly ready: boolean;
  readonly incomplete: boolean;
}

/**
 * `reports`: the BackendFeed reports so far; `expected`: how many backends
 * report (until all have, the list is not `ready`).
 */
export function actionNeededReader(
  reports: () => readonly {
    input: BackendInput;
    observation: Observation;
    pending: boolean;
    missing: string[];
  }[],
  expected: () => number,
  backendListReady?: () => boolean,
): ActionNeeded {
  const attention = attentionQuery();
  const countries = countryViewSummaryQuery();
  const providers = providersQuery();

  const rows = $derived(
    mergeAttention({
      // A failed read shows inline in Action needed; its stale items are not listed.
      edge: attention.isError ? [] : (attention.data?.items ?? []),
      backends: reports().map((r) => r.input),
      countries: countries.data?.countries ?? [],
      providers: providers.data?.accounts ?? [],
      now: Date.now(),
    }),
  );
  // One per line of Action needed: a kind on three nodes is one line. "For later" is not counted.
  const prefs = useAcknowledgments();
  const queue = $derived(actionQueue(rows, prefs()));
  const groups = $derived(queue.groups);

  // Only the persistent top bar observes the full feeds. The page, node and
  // backend views may be filtered or unmount during navigation.
  if (backendListReady) {
    const live = $derived(splitLater(rows).now);
    for (const source of ['edge', 'country', 'provider', 'servers', 'snis'] as const) {
      observeAlerts(
        () => source,
        () => {
          const query =
            source === 'edge'
              ? attention
              : source === 'country'
                ? countries
                : source === 'provider'
                  ? providers
                  : null;
          if (query) {
            if (!query.data || query.isError || query.isFetching) return null;
          } else if (
            !backendListReady() ||
            reports().length !== expected() ||
            reports().some((r) => r.pending || r.missing.length || r.input.readFailed)
          )
            return null;
          return live.filter((row) => row.source === source).map(overviewAlert);
        },
      );
    }
  }
  const summary = $derived(actionSummary(groups.map((g) => g.severity)));

  return {
    get rows() {
      return rows;
    },
    get acknowledged() {
      return queue.acknowledged;
    },
    get groups() {
      return groups;
    },
    get summary() {
      return summary;
    },
    get ready() {
      return (
        !attention.isPending &&
        !countries.isPending &&
        !providers.isPending &&
        reports().length >= expected() &&
        !reports().some((r) => r.pending)
      );
    },
    get incomplete() {
      const age = observationSummary(
        reports().map((r) => r.observation),
        Date.now(),
      );
      return (
        attention.isError ||
        providers.isError ||
        countries.isError ||
        reports().some((r) => r.missing.length) ||
        age.partial ||
        age.stale
      );
    },
  };
}
