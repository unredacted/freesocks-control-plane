<script lang="ts">
  /**
   * Reachability's matrix: every address FCP watches (rows, grouped and worst
   * first, reachWords.ts) against every country the outside checks ask (a dot
   * each), FCP's own connect check last, and when it was last checked. Pick a
   * row (its address) to open its runs (`openTarget`); tick rows and Probe
   * now asks for a fresh round. With `country`, only that country's column,
   * and each row gains its 24-hour bars from there.
   *
   * Props:
   *   country?: string | null                one country (its page's Reachability tab)
   *   openTarget?: string | null             the row whose runs are open (`edge:<id>` ...)
   *   onOpenTarget?: (key: string | null) => void
   */
  import { tick } from 'svelte';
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
  import CellDot from './CellDot.svelte';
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
    onOpenTarget?: (key: string | null) => void;
  }
  let { country = null, openTarget = null, onOpenTarget }: Props = $props();

  const qc = useQueryClient();
  const matrix = probeMatrixQuery();
  const history = probeHistoryQuery();
  const columns = $derived(matrixColumns(matrix.data?.countries ?? [], country));
  const groups = $derived(reachGroups(matrix.data?.targets ?? [], columns, country));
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

  /** Open a row’s runs and move keyboard focus into the history. */
  async function open(key: string) {
    const next = openTarget === key ? null : key;
    onOpenTarget?.(next);
    if (!next) return;
    await tick();
    document.getElementById('run-history')?.focus();
  }
</script>

<Card
  label={country ? 'Addresses from here' : 'Countries and addresses'}
  icon={Grid}
  class="max-sm:[&_[data-slot=card-head]]:flex-wrap max-sm:[&_[data-slot=card-head]>div]:min-w-fit"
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
        Open an address for run history or select addresses to check again from all configured
        countries.
      </p>
      {#if probeNow.isError}<p role="alert" class="text-destructive">
          {edgeErrorMessage(probeNow.error)}
        </p>
      {:else if probeNow.data}<p role="status" class="text-foreground">
          {probeRequestSummary(probeNow.data)}
        </p>{/if}
    </div>
    <div class="border-border/70 relative overflow-x-auto border-t">
      <table class="w-full border-collapse text-[13px]">
        <thead>
          <tr class="text-muted-foreground text-[11.5px] font-semibold tracking-[0.05em] uppercase">
            <th class="w-10 px-3 py-2"><span class="sr-only">Pick</span></th>
            <th class="px-2 py-2 text-start font-semibold">Address</th>
            {#each columns as c (c)}
              <th class="px-2 py-2 text-center">
                <Flag code={c} class="align-middle" decorative />
                {c}
              </th>
            {/each}
            <th class="px-2 py-2 text-center font-semibold whitespace-nowrap" title={FCP_COLUMN}>
              {APP_CHECK}
            </th>
          </tr>
        </thead>
        {#each groups as g (g.kind)}
          <tbody>
            <tr>
              <th
                colspan={columns.length + 3}
                scope="colgroup"
                class="bg-muted/40 text-muted-foreground border-border/70 border-t px-3 py-1.5 text-start text-[11.5px] font-semibold"
              >
                {g.label}
                {#if g.note}<span class="font-normal"> · {g.note}</span>{/if}
              </th>
            </tr>
            {#each g.targets as t (t.key)}
              {@const isOpen = openTarget === t.key}
              <tr
                class={cn(
                  'border-border/70 border-t',
                  isOpen && 'bg-accent/40',
                  !t.enabled && 'opacity-80',
                )}
              >
                <td class="min-w-11 text-center align-middle">
                  <Checkbox
                    aria-label={`Pick ${targetName(t)}`}
                    class="relative after:absolute after:-inset-3.5"
                    disabled={probeNow.isPending}
                    checked={selected.has(t.key)}
                    onCheckedChange={(v) => toggle(t.key, v === true)}
                  />
                </td>
                <td class="max-w-[19rem] min-w-[9rem] px-2 py-2 align-middle">
                  {#if onOpenTarget}
                    <button
                      type="button"
                      class="focus-visible:ring-ring/50 block min-h-11 max-w-full rounded-sm text-primary sm:min-h-6 text-start outline-none hover:underline focus-visible:ring-3"
                      data-run-target={t.key}
                      aria-expanded={isOpen}
                      onclick={() => open(t.key)}
                    >
                      <span class="block font-mono text-[12.5px] break-all">{targetName(t)}</span>
                    </button>
                  {:else}
                    <span class="block font-mono text-[12.5px] break-all">{targetName(t)}</span>
                  {/if}
                  <span class="text-muted-foreground block truncate text-[12px]">
                    {targetWhere(t)}
                  </span>
                  {#if country}
                    {#if barsOf.get(t.key)}
                      <CheckBars
                        states={barsOf.get(t.key)!}
                        height={16}
                        label="Last 24 hours"
                        class="mt-1 w-32 [&>div]:gap-px [&_i]:min-w-px"
                      />
                    {:else}
                      <span class="text-muted-foreground block text-xs">No checks today</span>
                    {/if}
                  {/if}
                  <span class="text-muted-foreground block text-xs tabular-nums">
                    {t.reachability.updatedAt
                      ? `Last check ${relativeTime(t.reachability.updatedAt)}`
                      : 'Never checked'}
                  </span>
                  {#if notes[t.key]}
                    <span class="text-warning block text-[12px]">Last request: {notes[t.key]}</span>
                  {/if}
                </td>
                {#each [...columns, INTERNAL_COUNTRY] as c (c)}
                  {@const cell = reachCell(t, c)}
                  <td class="px-2 py-2 text-center align-middle">
                    <span class="inline-flex flex-col items-center gap-1 text-xs whitespace-nowrap">
                      <CellDot
                        state={cell.state}
                        label={cell.label}
                        title={c === INTERNAL_COUNTRY ? APP_CHECK : countryName(c, 'en')}
                      />
                      <span aria-hidden="true">{cell.label}</span>
                    </span>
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
