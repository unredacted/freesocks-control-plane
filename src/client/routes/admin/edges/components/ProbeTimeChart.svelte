<script lang="ts">
  /**
   * "Results over time" (Countries -> Reachability, and the technical
   * overview): every outside check by when it was asked, one stacked bar per
   * bucket (hourly on short ranges, daily otherwise). "Failed by country" is
   * the headline view: a country whose bar grows is where addresses stopped
   * answering. "Reached and failed" shows both instead. Colors are assigned per
   * country in a fixed order (the same `--viz-sN` slots the other admin charts
   * use), so a country keeps its hue across ranges. The counts are networks:
   * one per vantage that answered. Words live in probes/reachWords.ts.
   *
   * Props: `range` (optional, bindable). Unbound, the chart owns its range and
   * starts on the trailing 7 days; a page that keeps the range in its URL binds
   * it instead (Reachability does).
   */
  import { BarChart } from 'layerchart';
  import ChartColumn from '@lucide/svelte/icons/chart-column';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { countryName } from '@client/lib/countries';
  import InlineError from '../../../../components/InlineError.svelte';
  import AdminRangePicker from '../../AdminRangePicker.svelte';
  import { apiErrorMessage } from '../../../../lib/errors';
  import { probeSummaryQuery, type ProbeRange } from '../../../../lib/edgesApi';
  import { VIZ_PALETTE } from '../../../../lib/telemetryViz';
  import Card from '../../servers/ui/Card.svelte';
  import Chip from '../../servers/ui/Chip.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatTiles from '../../servers/ui/StatTiles.svelte';
  import { INTERNAL_COUNTRY, PROBE_SOURCE_LABELS } from '../probes/matrix';
  import {
    CHART_VIEWS,
    chartSeriesLabel,
    chartTiles,
    failedShare,
    reachCountry,
    type ChartView,
  } from '../probes/reachWords';

  interface Props {
    range?: ProbeRange;
  }
  let { range = $bindable({ kind: 'window', windowMs: 7 * 86_400_000 }) }: Props = $props();
  const summary = probeSummaryQuery(() => range);
  let view = $state<ChartView>('country');

  const nameOf = (code: string) => reachCountry(code, (c) => countryName(c, 'en'));

  const countries = $derived.by(() => {
    const d = summary.data;
    if (!d) return [] as string[];
    // Configured order = alphabetical here; the App check ('XX') stays last.
    return d.byCountry
      .map((c) => c.country)
      .filter((c) => c !== INTERNAL_COUNTRY)
      .concat(d.byCountry.some((c) => c.country === INTERNAL_COUNTRY) ? [INTERNAL_COUNTRY] : []);
  });
  const rows = $derived.by(() => {
    const d = summary.data;
    if (!d) return [];
    const hourly = d.bucketMs < 86_400_000;
    return d.buckets.map((b) => ({
      label: new Date(b.start).toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        ...(hourly ? { hour: 'numeric' } : {}),
      }),
      ok: b.ok,
      fail: b.fail,
      ...Object.fromEntries(countries.map((c) => [c, b.byCountry[c]?.fail ?? 0])),
    }));
  });
  const series = $derived(
    view === 'country'
      ? countries.slice(0, VIZ_PALETTE.length).map((c, i) => ({
          key: c,
          label: nameOf(c),
          color: `var(--viz-s${i + 1})`,
        }))
      : [
          { key: 'fail', label: chartSeriesLabel('fail'), color: 'var(--viz-s8)' },
          { key: 'ok', label: chartSeriesLabel('ok'), color: 'var(--viz-s3)' },
        ],
  );
  const fmtDay = (ms: number) =>
    new Date(ms).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
  const tally = (fail: number, ok: number) => {
    const share = failedShare(fail, ok);
    return `${fail} failed, ${ok} reached${share ? ` · ${share}` : ''}`;
  };
</script>

<Card label="Results over time" icon={ChartColumn}>
  <div class="flex flex-wrap items-center gap-2 px-4 pb-3 sm:px-[18px]">
    {#each CHART_VIEWS as v (v.id)}
      <Chip label={v.label} pressed={view === v.id} onclick={() => (view = v.id)} />
    {/each}
    <div class="ms-auto"><AdminRangePicker bind:range /></div>
  </div>
  <div class="border-border/70 border-t">
    {#if summary.isPending}
      <div class="p-4 sm:px-[18px]"><Skeleton class="h-40 w-full" /></div>
    {:else if summary.isError}
      <div class="p-4 sm:px-[18px]"><InlineError message={apiErrorMessage(summary.error)} /></div>
    {:else if summary.data}
      {@const s = summary.data}
      <p class="text-muted-foreground m-0 px-4 pt-3 pb-1 text-xs sm:px-[18px]">
        Every outside check by when it was asked, {fmtDay(s.sinceMs)} to {fmtDay(s.untilMs)}.
      </p>
      <StatTiles stats={chartTiles(s.totals)} />
      <div class="border-border/70 space-y-4 border-t px-4 py-4 text-sm sm:px-[18px]">
        {#if s.totals.runs > 0 && series.length > 0}
          <div class="viz-telemetry h-64 w-full">
            <BarChart
              data={rows}
              x="label"
              {series}
              seriesLayout="stack"
              stackPadding={2}
              legend
              props={{ xAxis: { ticks: 8 }, yAxis: { ticks: 4 } }}
            />
          </div>
        {:else}
          <p class="text-muted-foreground m-0">No finished run in this range.</p>
        {/if}
        {#if s.byCountry.length > 0}
          <div class="grid gap-4 md:grid-cols-2">
            <section aria-label="By country">
              <h3
                class="text-muted-foreground mb-2 text-[11.5px] font-bold tracking-[0.07em] uppercase"
              >
                By country
              </h3>
              <ul class="space-y-1">
                {#each s.byCountry as c (c.country)}
                  <li class="flex items-center justify-between gap-2 text-[13px]">
                    <span class="flex min-w-0 items-center gap-2 font-medium">
                      {#if c.country !== INTERNAL_COUNTRY}<Flag code={c.country} decorative />{/if}
                      <span class="truncate">{nameOf(c.country)}</span>
                    </span>
                    <span class="text-muted-foreground shrink-0 text-xs tabular-nums">
                      {tally(c.fail, c.ok)}
                    </span>
                  </li>
                {/each}
              </ul>
            </section>
            <section aria-label="By source">
              <h3
                class="text-muted-foreground mb-2 text-[11.5px] font-bold tracking-[0.07em] uppercase"
              >
                By source
              </h3>
              <ul class="space-y-1">
                {#each s.bySource as c (c.source)}
                  <li class="flex items-center justify-between gap-2 text-[13px]">
                    <span class="font-medium">{PROBE_SOURCE_LABELS[c.source] ?? c.source}</span>
                    <span class="text-muted-foreground shrink-0 text-xs tabular-nums">
                      {c.runs}
                      {c.runs === 1 ? 'run' : 'runs'} · {tally(c.fail, c.ok)}
                    </span>
                  </li>
                {/each}
              </ul>
            </section>
          </div>
        {/if}
        {#if s.truncated}
          <p class="text-warning m-0 text-xs">
            Only the newest 5k runs are counted. Narrow the range for exact numbers.
          </p>
        {/if}
      </div>
    {/if}
  </div>
</Card>
