<script lang="ts">
  import { tick } from 'svelte';
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { countryName } from '@client/lib/countries';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import type {
    CountryViewSummaryResponse,
    CountryViewResponse,
    ProbeHistoryResponse,
  } from '@shared/contracts/edges';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
  import RunHistory from '../probes/RunHistory.svelte';
  import CountryPager from './CountryPager.svelte';
  import CountryPicker from './CountryPicker.svelte';
  import { checkCoverage } from './coverage';
  import { ADDRESS_STATE } from './countryWords';
  import {
    cellCounts,
    MATRIX_ROWS,
    matrixMore,
    networksChecked,
    type WaysMatrix,
  } from './countriesWords';

  interface Props {
    matrix: WaysMatrix;
    summary: CountryViewSummaryResponse;
    ordered: CountryViewSummaryResponse['countries'];
    selected: string;
    visible: string[];
    failed: boolean;
    views: CountryViewResponse[];
    history?: ProbeHistoryResponse;
    loading: boolean;
  }
  let { matrix, summary, ordered, selected, visible, views, history, loading, failed }: Props =
    $props();
  let waiting = $state(false);
  $effect(() => {
    if (!loading) {
      waiting = false;
      return;
    }
    const timer = setTimeout(() => (waiting = true), 2000);
    return () => clearTimeout(timer);
  });
  const all = searchParam('all');
  const target = searchParam('target');
  const codes = $derived(ordered.map((c) => c.country));
  const showAll = $derived(all.value === '1');
  const rows = $derived(showAll ? matrix.rows : matrix.rows.slice(0, MATRIX_ROWS));
  const more = $derived(matrixMore(matrix.rows.length, showAll));
  const countries = $derived(
    ordered.map((c) => {
      const view = views.find((v) => v.country === c.country);
      return {
        // The summary may predate these cells. Never count a missing view as zero.
        counts: view ? cellCounts(matrix, c.country) : null,
        href: edgesPaths.country(c.country) + (showAll ? '?all=1' : ''),
        code: c.country,
        name: countryName(c.country, 'en') || c.country,
        hasTime: c.probes.sources.some((source) => source.lastAt),
        coverage: checkCoverage(
          c.probes,
          summary.sources,
          summary.switches.probes,
          summary.generatedAt,
        ),
        networks: networksChecked(view),
        bars: history?.countries.find((h) => h.country === c.country)?.bars,
        risk: view?.totals?.originsAtRisk ?? c.totals.originsAtRisk,
      };
    }),
  );
  const openRow = $derived(matrix.rows.find((r) => 'edge:' + r.id === target.value));
  const current = $derived(countries.find((c) => c.code === selected)!);
  const pickCountry = (country: string) => setSearchParams({ country, target: null, source: null });
  const off = $derived(!summary.switches.probes);
  const fresh = $derived(
    ordered.filter((c) => c.probes.asked && c.probes.sources.some((s) => s.fresh)).length,
  );
  const checked = $derived(Math.max(0, ...matrix.rows.map((r) => r.lastAt ?? 0)));
  const historyHref = (code: string, key: string) =>
    edgesPaths.countries() +
    '?' +
    new URLSearchParams({
      country: code,
      target: key,
      ...(showAll ? { all: '1' } : {}),
    });
  async function open(event: MouseEvent, code: string, key: string) {
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    setSearchParams({ country: code, target: key, source: null });
    await tick();
    document.getElementById('run-history')?.focus();
  }
</script>

{#if target.value}
  <div class="mb-4">
    <RunHistory
      targetKey={target.value}
      country={selected}
      addressHint={openRow?.address}
      evidence={openRow?.cells[selected]?.label}
      onClose={() => setSearchParams({ target: null, source: null })}
    />
  </div>
{/if}
<section aria-label="Address evidence" class="@container/results space-y-2.5">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <h2 class="font-display text-lg font-bold">Address evidence</h2>
    <Link
      href={off ? edgesPaths.settings({ field: 'probe.enabled' }) : edgesPaths.reachability()}
      class="text-primary text-[13px] font-medium hover:underline"
    >
      {#if off}<StatusPill kind="warn" label="Scheduled checks off" />
      {:else if !summary.sources.length}<StatusPill kind="warn" label="No source enabled" />
      {:else}{fresh} of {codes.length} countries with recent answers →{/if}
    </Link>
  </div>
  <div class="space-y-2 @min-[768px]/results:hidden">
    <CountryPicker {codes} {selected} onPick={pickCountry} />
    <div
      class="text-muted-foreground flex flex-wrap items-center justify-between gap-x-2 text-[13px]"
      aria-live="polite"
    >
      {#if !off}<span>
          {current.coverage.label}{#if current.hasTime}
            · {current.coverage.age}{/if}
        </span>{/if}
      <Link
        class="text-primary inline-flex min-h-9 items-center font-medium hover:underline"
        href={current.href}
      >
        Open {current.name} →
      </Link>
    </div>
    {#if matrix.rows.length}
      <p class="text-muted-foreground text-xs">
        {matrix.rows.length} published here · Select a result for sources and history.
      </p>
    {/if}
    {#if current.risk}<p class="text-warning text-sm">
        Every published address is blocked on at least one node.
      </p>{/if}
    {#if current.bars}<CheckBars
        states={current.bars}
        height={16}
        label={current.name + ', last 24 hours'}
      />{/if}
  </div>
  <p class="text-muted-foreground hidden text-[13px] @min-[768px]/results:block">
    {#if matrix.rows.length}
      {matrix.rows.length} published in this comparison{#if checked}
        · Latest check {relativeTime(checked, summary.generatedAt)}{/if} · Select a result for sources
      and history.
    {/if}
  </p>
  <div class="hidden @min-[768px]/results:block">
    <CountryPager {codes} {selected} onPick={pickCountry} />
  </div>
  {#if loading}
    <p role="status" class="text-muted-foreground text-sm">
      Loading address evidence…{#if waiting}
        After several comparisons, new results can take up to a minute.{/if}
    </p>
  {/if}
  {#if loading && !matrix.rows.length}
    <Skeleton class="h-24 w-full rounded-xl" />
  {:else}
    <div
      class="bg-card rounded-xl border @min-[768px]/results:max-h-[65vh] @min-[768px]/results:overflow-y-auto @min-[768px]/results:scroll-pt-36"
    >
      <table
        class="w-full border-separate border-spacing-0 text-[13px] table-fixed [overflow-wrap:anywhere]"
      >
        <thead class="sticky top-0 z-20 @max-[768px]/results:hidden">
          <tr>
            <th
              scope="col"
              class="bg-card w-48 @min-[896px]/results:w-64 border-b px-4 py-3 text-start"
            >
              Published address
              <span class="text-muted-foreground block font-normal">Blocked first</span>
            </th>
            {#each countries.filter((c) => visible.includes(c.code)) as c (c.code)}
              <th scope="col" class="bg-card border-b px-2 py-3 font-normal">
                <Link
                  href={c.href}
                  class="text-primary inline-flex items-center gap-1.5 font-semibold hover:underline"
                >
                  <Flag code={c.code} decorative />{c.name} · {c.code}
                </Link>
                <span class="text-muted-foreground mt-1 block text-xs">
                  {#if !c.counts}
                    <span class="block">{loading ? 'Loading' : 'No data'}</span>
                  {:else if c.counts.bad || c.counts.other}
                    <span class="text-foreground block">
                      {[
                        c.counts.bad ? `${c.counts.bad} blocked` : '',
                        c.counts.other ? `${c.counts.other} unknown` : '',
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </span>
                  {/if}
                  {[
                    c.risk ? 'Node at risk' : '',
                    !off && c.coverage.label,
                    !off && c.hasTime && c.coverage.age,
                    c.networks && `${c.networks} networks checked`,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
                {#if c.bars}<CheckBars
                    states={c.bars}
                    height={14}
                    label={c.name + ', last 24 hours'}
                    class="mx-auto mt-1 max-w-32 [&>div]:gap-px [&_i]:min-w-px"
                  />{/if}
              </th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each rows as r (r.id)}
            <tr class="[&:not(:last-child)>*]:border-b">
              <th
                scope="row"
                class="bg-card px-3 py-2.5 text-start [overflow-wrap:anywhere] @min-[768px]/results:px-4"
              >
                <span class="block text-sm font-semibold">{r.address}</span>
                <Link
                  href={edgesPaths.node(r.nodeSlug)}
                  class="text-muted-foreground text-xs font-normal hover:underline"
                >
                  {r.node}
                </Link>
                <span class="text-muted-foreground text-xs font-normal">
                  · {r.transport}
                </span>
              </th>
              {#each visible as c (c)}
                {@const cell = r.cells[c]}
                {@const key = 'edge:' + r.id}
                <td
                  class={`px-1 text-center @max-[768px]/results:w-[8.5rem] ${c === selected ? '' : '@max-[768px]/results:hidden'}`}
                >
                  {#if cell}
                    <Link
                      href={historyHref(c, key)}
                      data-run-target={key}
                      data-country={c}
                      aria-label={`${r.address}, ${countryName(c, 'en') || c}, ${cell.label}. Run history`}
                      class="focus-visible:ring-ring/60 inline-flex min-h-11 max-w-full items-center justify-center rounded-md outline-none hover:underline focus-visible:ring-2"
                      onclick={(event) => open(event, c, key)}
                    >
                      <StatusPill kind={ADDRESS_STATE[cell.state]} label={cell.label} />
                    </Link>
                  {:else}
                    <span class="text-muted-foreground text-xs">
                      {loading ? 'Loading' : 'No data'}
                    </span>
                  {/if}
                </td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !failed && rows.length === 0}
        <p class="text-muted-foreground p-4 text-sm">
          No published addresses in this selection. Open a country to review its settings.
        </p>
      {/if}
    </div>
    {#if more}
      <div class="flex items-center gap-2 text-sm">
        {more.shown} ·
        <button
          class="text-primary min-h-11 font-medium hover:underline"
          onclick={() => (all.value = showAll ? '' : '1')}
        >
          {more.button}
        </button>
      </div>
    {/if}
  {/if}
  {#if matrix.rows.length}
    <p class="text-muted-foreground text-[13px]">
      “Not known” means there is too little evidence to decide.
    </p>
  {/if}
</section>
