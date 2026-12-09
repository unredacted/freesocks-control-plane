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
  import { toast } from 'svelte-sonner';
  import Grid from '@lucide/svelte/icons/grid-3x3';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Skeleton } from '@client/components/ui/skeleton';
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
    onSuccess: (res) => {
      selected = new Set();
      notes = { ...notes, ...skipNotes(res.skipped) };
      invalidateProbes(qc);
      if (res.runIds.length === 0 && res.skipped.length > 0)
        toast.warning(probeRequestSummary(res));
      else toast.success(probeRequestSummary(res));
    },
    onError: (err: unknown) =>
      toast.error('The probe request was refused', { description: edgeErrorMessage(err) }),
  }));

  /** Open (or close) a row's runs; below the side-by-side width, bring them into view. */
  async function open(key: string) {
    const next = openTarget === key ? null : key;
    onOpenTarget?.(next);
    if (!next) return;
    await tick();
    document
      .getElementById('run-history')
      ?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
</script>

<Card
  label={country ? 'Addresses from here' : 'Countries and addresses'}
  icon={Grid}
  count={rowCount || null}
>
  {#snippet right()}
    <Button
      size="sm"
      disabled={selected.size === 0 || probeNow.isPending}
      onclick={() => probeNow.mutate([...selected])}
    >
      {probeButton(selected.size)}
    </Button>
  {/snippet}
  {#if matrix.isPending}
    <div class="px-4 pb-4 sm:px-[18px]"><Skeleton class="h-24 w-full" /></div>
  {:else if matrix.isError}
    <div class="px-4 pb-4 sm:px-[18px]">
      <AdminListState error={matrix.error} onRetry={() => void matrix.refetch()} />
    </div>
  {:else if rowCount === 0}
    <p class="text-muted-foreground border-border/70 border-t px-4 py-4 text-sm sm:px-[18px]">
      {REACH_EMPTY}
    </p>
  {:else}
    <div class="border-border/70 relative overflow-x-auto border-t">
      <table class="w-full border-collapse text-[13px]">
        <thead>
          <tr class="text-muted-foreground text-[11.5px] font-semibold tracking-[0.05em] uppercase">
            <th class="w-10 px-3 py-2"><span class="sr-only">Pick</span></th>
            <th class="px-2 py-2 text-start font-semibold">Address</th>
            {#if country}
              <th class="px-2 py-2 text-start font-semibold">Last 24 hours</th>
            {/if}
            {#each columns as c (c)}
              <th class="px-2 py-2 text-center"><Flag code={c} class="align-middle" /></th>
            {/each}
            <th class="px-2 py-2 text-center font-semibold whitespace-nowrap" title={FCP_COLUMN}>
              {APP_CHECK}
            </th>
            <th class="px-3 py-2 text-end font-semibold">Last check</th>
          </tr>
        </thead>
        {#each groups as g (g.kind)}
          <tbody>
            <tr>
              <th
                colspan={columns.length + (country ? 5 : 4)}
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
                <td class="px-3 py-2 align-middle">
                  <Checkbox
                    aria-label={`Pick ${targetName(t)}`}
                    checked={selected.has(t.key)}
                    onCheckedChange={(v) => toggle(t.key, v === true)}
                  />
                </td>
                <td class="max-w-[22rem] min-w-[12rem] px-2 py-2 align-middle">
                  {#if onOpenTarget}
                    <button
                      type="button"
                      class="focus-visible:ring-ring/50 block max-w-full rounded-sm text-start outline-none hover:underline focus-visible:ring-3"
                      aria-expanded={isOpen}
                      onclick={() => open(t.key)}
                    >
                      <span class="block truncate font-mono text-[12.5px]">{targetName(t)}</span>
                    </button>
                  {:else}
                    <span class="block truncate font-mono text-[12.5px]">{targetName(t)}</span>
                  {/if}
                  <span class="text-muted-foreground block truncate text-[12px]">
                    {targetWhere(t)}
                  </span>
                  {#if notes[t.key]}
                    <span class="text-warning block text-[12px]">Last request: {notes[t.key]}</span>
                  {/if}
                </td>
                {#if country}
                  <td class="px-2 py-2 align-middle">
                    {#if barsOf.get(t.key)}
                      <CheckBars states={barsOf.get(t.key)!} height={16} class="w-40" />
                    {:else}
                      <span class="text-muted-foreground text-[12px]">No checks today</span>
                    {/if}
                  </td>
                {/if}
                {#each [...columns, INTERNAL_COUNTRY] as c (c)}
                  {@const cell = reachCell(t, c)}
                  <td class="px-2 py-2 text-center align-middle">
                    <CellDot state={cell.state} label={cell.label} />
                  </td>
                {/each}
                <td
                  class="text-muted-foreground px-3 py-2 text-end align-middle whitespace-nowrap tabular-nums"
                >
                  {t.reachability.updatedAt ? relativeTime(t.reachability.updatedAt) : 'Never'}
                </td>
              </tr>
            {/each}
          </tbody>
        {/each}
      </table>
    </div>
  {/if}
</Card>
