<script lang="ts">
  /**
   * Reachability's matrix: every address FCP watches (rows, grouped and worst
   * first, reachWords.ts) against each checked country, FCP's own connect check last, and when it was last checked. Pick a
   * row (its address) to open its runs (`openTarget`); tick rows and Probe
   * now asks for a fresh round. With `country`, only that country's column,
   * and each row gains its 24-hour bars from there.
   *
   * Props:
   *   country?: string | null                one country (its page's Reachability tab)
   *   openTarget?: string | null             the row whose runs are open (`edge:<id>` ...)
   *   onOpenTarget?: (key: string, code: string | null) => void
   */
  import { tick } from 'svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import CountryPager from '../countries/CountryPager.svelte';
  import { countryColumns } from '../countries/countryColumns';
  import CountryPicker from '../countries/CountryPicker.svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';

  import Grid from '@lucide/svelte/icons/grid-3x3';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { countryName } from '@client/lib/countries';
  import { cn } from '@client/lib/utils';
  import {
    invalidateProbes,
    probeHistoryQuery,
    probeMatrixQuery,
    requestProbes,
  } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { relativeTime } from '../lib/time';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { ADDRESS_STATE } from '../countries/countryWords';
  import { INTERNAL_COUNTRY, matrixColumns, probeRequestSummary, skipNotes } from './matrix';
  import {
    APP_CHECK,
    FCP_COLUMN,
    REACH_EMPTY,
    probeButton,
    reachCell,
    reachGroups,
    targetName,
    targetWhere,
  } from './reachWords';

  interface Props {
    country?: string | null;
    openTarget?: string | null;
    onOpenTarget?: (key: string, code: string | null) => void;
  }
  let { country = null, openTarget = null, onOpenTarget }: Props = $props();

  const qc = useQueryClient();
  const matrix = probeMatrixQuery();
  const history = probeHistoryQuery();
  const columns = $derived(
    matrixColumns(matrix.data?.countries ?? [], country).filter((c) => c !== INTERNAL_COUNTRY),
  );
  const picked = searchParam('country');
  const selectedCode = $derived(
    country ?? (columns.includes(picked.value) ? picked.value : columns[0]),
  );
  const page = $derived(countryColumns(columns, selectedCode));
  const pickCountry = (country: string) => setSearchParams({ country, target: null, source: null });
  let header = $state<HTMLTableSectionElement>();
  const groups = $derived(reachGroups(matrix.data?.targets ?? [], columns, country));
  const missing = $derived(
    groups.some((g) =>
      g.targets.some((t) =>
        [...page.visible, INTERNAL_COUNTRY].some(
          (c) => !t.reachability.byCountry.some((x) => x.country === c),
        ),
      ),
    ),
  );
  const rowCount = $derived(groups.reduce((n, g) => n + g.targets.length, 0));
  /** One country's 24-hour bars per row (its page's tab only). */
  const barsOf = $derived.by(() => {
    const out = new Map<string, readonly ('ok' | 'warn' | 'bad' | 'none')[]>();
    if (!country) return out;
    for (const t of history.data?.targets ?? []) {
      const c = t.countries.find((x) => x.country === country);
      if (c) out.set(`${t.targetKind}:${t.targetRef}`, c.bars);
    }
    return out;
  });

  let selected = $state<Set<string>>(new Set());
  function toggle(key: string, on: boolean) {
    const next = new Set(selected);
    if (on) next.add(key);
    else next.delete(key);
    selected = next;
  }
  /** Why a row was left out of the last request, in words, by key. */
  let notes = $state<Record<string, string>>({});

  const probeNow = createMutation(() => ({
    mutationFn: (keys: string[]) => requestProbes(keys),
    onSuccess: (res, keys) => {
      selected = new Set();
      for (const key of keys) delete notes[key];
      notes = { ...notes, ...skipNotes(res.skipped) };
      invalidateProbes(qc);
    },
  }));

  let addressOpener = $state<string | null>(null);
  function openAddress(key: string) {
    // On narrow screens the address belongs to the visible country. On desktop
    // the shared row label opens every country, as it did before cell links.
    const single = header?.getClientRects().length === 0;
    return open(key, country ?? (single ? (selectedCode ?? null) : null), true);
  }

  /** Open a row’s runs and move keyboard focus into the history. */
  async function open(key: string, code: string | null, fromAddress = false) {
    addressOpener = fromAddress ? key : null;
    onOpenTarget?.(key, code);
    await tick();
    document.getElementById('run-history')?.focus();
  }
</script>

{#snippet unchecked()}
  <span class="text-muted-foreground" title="Not checked" aria-hidden="true">·</span>
  <span class="sr-only">Not checked</span>
{/snippet}

<Card
  label={country ? 'Addresses from here' : 'Outside checks'}
  icon={Grid}
  class="@container/results"
  count={rowCount || null}
>
  {#snippet right()}
    {#if rowCount}
      <Button
        size="sm"
        class="max-sm:min-h-11"
        disabled={selected.size === 0 || probeNow.isPending}
        onclick={() => probeNow.mutate([...selected])}
      >
        {probeNow.isPending ? 'Requesting…' : probeButton(selected.size)}
      </Button>
    {/if}
  {/snippet}
  {#if matrix.isPending}
    <div class="px-4 pb-4 sm:px-[18px]"><Skeleton class="h-24 w-full" /></div>
  {:else if matrix.isError}
    <div class="px-4 pb-4 sm:px-[18px]">
      <AdminListState error={matrix.error} onRetry={() => void matrix.refetch()} />
    </div>
  {:else if rowCount === 0}
    <p class="text-muted-foreground border-border/70 border-t px-4 py-4 text-sm sm:px-[18px]">
      {country
        ? 'No results from this country yet. Review the sources and which countries they check.'
        : REACH_EMPTY}
    </p>
  {:else}
    <div class="text-muted-foreground space-y-2 px-4 pb-3 text-[13px]">
      <p>
        Select a result for history. Probe now checks all configured countries.
        {#if missing}<span class="whitespace-nowrap">· Not checked</span>{/if}
      </p>
      {#if probeNow.isError}<p role="alert" class="text-destructive">
          {edgeErrorMessage(probeNow.error)}
        </p>
      {:else if probeNow.data}<p role="status" class="text-foreground">
          {probeRequestSummary(probeNow.data)}
        </p>{/if}
    </div>
    {#if !country && selectedCode}
      {#if page.previous || page.next}
        <div class="hidden px-4 pb-3 @min-[768px]/results:block">
          <CountryPager codes={columns} selected={selectedCode} onPick={pickCountry} />
        </div>
      {/if}
      <div class="px-3 pb-3 @min-[768px]/results:hidden">
        <CountryPicker codes={columns} selected={selectedCode} onPick={pickCountry} />
      </div>
    {/if}
    <div
      class="border-border/70 relative border-t @min-[768px]/results:overflow-y-auto @min-[768px]/results:max-h-[65vh] @min-[768px]/results:scroll-pt-12"
    >
      <table
        class="w-full table-fixed border-separate border-spacing-0 text-[13px] @max-[768px]/results:block"
      >
        <thead bind:this={header} class="bg-card sticky top-0 z-20 @max-[768px]/results:hidden">
          <tr class="text-muted-foreground text-[11.5px] font-semibold tracking-[0.05em] uppercase">
            <th class="bg-card w-11 px-3 py-2"><span class="sr-only">Pick</span></th>
            <th class="bg-card w-44 @min-[896px]/results:w-56 px-2 py-2 text-start font-semibold">
              Address
            </th>
            {#each page.visible as c (c)}
              <th class="min-w-28 px-2 py-2 text-center">
                <Flag code={c} class="align-middle" decorative />
                {c}
              </th>
            {/each}
            <th class="px-2 py-2 text-center font-semibold" title={FCP_COLUMN}>
              {APP_CHECK}
            </th>
          </tr>
        </thead>
        {#each groups as g (g.kind)}
          <tbody class="@max-[768px]/results:block">
            <tr class="@max-[768px]/results:block">
              <th
                colspan={page.visible.length + 3}
                scope="colgroup"
                class="@max-[768px]/results:block bg-muted text-muted-foreground border-border/70 border-t px-3 py-1.5 text-start text-[11.5px] font-semibold"
              >
                {g.label}
                {#if g.note}<span class="font-normal"> · {g.note}</span>{/if}
              </th>
            </tr>
            {#each g.targets as t (t.key)}
              {@const isOpen = openTarget === t.key}
              <tr
                class={cn(
                  '@max-[768px]/results:grid @max-[768px]/results:grid-cols-[2.5rem_minmax(0,1fr)_7.25rem] @max-[768px]/results:items-center @max-[768px]/results:py-1 @max-[768px]/results:border-t @min-[768px]/results:[&>td]:border-t',
                  isOpen && 'bg-accent/40',
                  !t.enabled && 'opacity-80',
                )}
              >
                <td
                  class="bg-card text-center align-middle @max-[768px]/results:flex @max-[768px]/results:justify-center @min-[768px]/results:min-w-11"
                >
                  <Checkbox
                    aria-label={`Pick ${targetName(t)}`}
                    class="relative after:absolute after:-inset-3.5"
                    disabled={probeNow.isPending}
                    checked={selected.has(t.key)}
                    onCheckedChange={(v) => toggle(t.key, v === true)}
                  />
                </td>
                <td
                  class="bg-card min-w-0 px-1 py-2 align-middle [overflow-wrap:anywhere] @min-[768px]/results:px-2"
                >
                  {#if onOpenTarget}
                    <button
                      type="button"
                      class="focus-visible:ring-ring/50 block min-h-11 max-w-full rounded-sm text-primary sm:min-h-6 text-start outline-none hover:underline focus-visible:ring-3"
                      data-run-target={t.key}
                      data-run-opener={addressOpener === t.key ? 'address' : undefined}
                      aria-expanded={isOpen}
                      onclick={() => openAddress(t.key)}
                    >
                      <span class="block font-mono text-[12.5px] break-all">{targetName(t)}</span>
                    </button>
                  {:else}
                    <span class="block font-mono text-[12.5px] break-all">{targetName(t)}</span>
                  {/if}
                  <span class="text-muted-foreground block text-[12px]">
                    {targetWhere(t)}
                  </span>
                  {#if country}
                    {#if barsOf.get(t.key)}
                      <CheckBars
                        states={barsOf.get(t.key)!}
                        height={16}
                        label="Last 24 hours"
                        class="mt-1 max-w-32 [&>div]:gap-px [&_i]:min-w-px"
                      />
                    {:else}
                      <span class="text-muted-foreground block text-xs">No checks today</span>
                    {/if}
                  {/if}
                  {#if t.reachability.updatedAt}
                    <span class="text-muted-foreground block text-xs tabular-nums">
                      Last check {relativeTime(t.reachability.updatedAt)}
                    </span>
                  {/if}
                  <span class="text-muted-foreground block text-xs @min-[768px]/results:hidden">
                    {APP_CHECK} · {#if t.reachability.byCountry.some((x) => x.country === INTERNAL_COUNTRY)}{reachCell(
                        t,
                        INTERNAL_COUNTRY,
                      ).label}{:else}{@render unchecked()}{/if}
                  </span>
                  {#if notes[t.key]}
                    <span class="text-warning block text-[12px]">Last request: {notes[t.key]}</span>
                  {/if}
                </td>
                {#each [...page.visible, INTERNAL_COUNTRY] as c (c)}
                  {@const cell = reachCell(t, c)}
                  {@const result = t.reachability.byCountry.find((x) => x.country === c)}
                  {@const label = c === INTERNAL_COUNTRY ? APP_CHECK : countryName(c, 'en') || c}
                  <td
                    class={cn(
                      'px-1 text-center align-middle',
                      c !== selectedCode && '@max-[768px]/results:hidden',
                    )}
                  >
                    {#if c === INTERNAL_COUNTRY}
                      {#if result}<StatusPill
                          kind={ADDRESS_STATE[cell.state]}
                          label={cell.label}
                        />{:else}{@render unchecked()}{/if}
                    {:else}
                      <button
                        type="button"
                        data-run-target={t.key}
                        data-country={c}
                        aria-label={`${targetName(t)}, ${label}, ${cell.label}. Run history`}
                        aria-expanded={isOpen && c === (country ?? picked.value)}
                        class="inline-flex min-h-11 min-w-11 max-w-full flex-col items-center justify-center rounded-md text-xs hover:underline focus-visible:ring-2"
                        onclick={() => open(t.key, c)}
                      >
                        <span class="font-semibold @min-[768px]/results:hidden">{c}</span>
                        {#if result}
                          <StatusPill
                            kind={ADDRESS_STATE[cell.state]}
                            label={cell.label}
                            class="@max-[768px]/results:text-[11px]"
                          />
                          <span class="text-muted-foreground text-[11px]">
                            {relativeTime(result.lastAt)}
                          </span>
                        {:else}{@render unchecked()}{/if}
                      </button>
                    {/if}
                  </td>
                {/each}
              </tr>
            {/each}
          </tbody>
        {/each}
      </table>
    </div>
  {/if}
</Card>
