<script lang="ts">
  /**
   * "Ways in by country": every way in (an address in use) against every
   * censored country, a dot each, worst row first (countriesWords.ts
   * `waysMatrix`, the same count as the cards above). The first `MATRIX_ROWS`
   * rows show, and the head says so ("8 of 9 shown · Show all", `?all=1`). Each way in names its
   * node (its page); a flag column opens that country. Scrolls sideways on a
   * phone, the address column held in place.
   *
   * Props:
   *   matrix: WaysMatrix
   *   loading?: boolean      a country's view is still loading
   */
  import Waypoints from '@lucide/svelte/icons/waypoints';
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { countryName } from '@client/lib/countries';
  import { searchParam } from '@client/lib/urlState.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import CellDot from '../probes/CellDot.svelte';
  import { edgesPaths } from '../lib/routes';
  import { countryRuns } from './countryLinks';
  import { relativeTime } from '../lib/time';
  import { MATRIX_EMPTY, MATRIX_ROWS, matrixMore, type WaysMatrix } from './countriesWords';

  interface Props {
    matrix: WaysMatrix;
    loading?: boolean;
  }
  let { matrix, loading = false }: Props = $props();

  const all = searchParam('all');
  const showAll = $derived(all.value === '1');
  const rows = $derived(showAll ? matrix.rows : matrix.rows.slice(0, MATRIX_ROWS));
  const more = $derived(matrixMore(matrix.rows.length, showAll));
</script>

<Card label="Ways in by country" icon={Waypoints} count={matrix.rows.length || null}>
  {#snippet right()}
    {#if more}
      <span class="tabular-nums">{more.shown}</span>
      <span aria-hidden="true">·</span>
      <button
        type="button"
        class="text-primary focus-visible:ring-ring/50 rounded-sm font-medium outline-none hover:underline focus-visible:ring-3"
        onclick={() => (all.value = showAll ? '' : '1')}
      >
        {more.button}
      </button>
    {:else}
      <span>worst first</span>
    {/if}
  {/snippet}
  {#if loading && matrix.rows.length === 0}
    <div class="px-4 pb-4 sm:px-[18px]"><Skeleton class="h-24 w-full" /></div>
  {:else if matrix.rows.length === 0}
    <p class="text-muted-foreground border-border/70 border-t px-4 py-4 text-sm sm:px-[18px]">
      {MATRIX_EMPTY}
    </p>
  {:else}
    <p class="text-muted-foreground m-0 px-4 pb-3 text-[13px]">
      Select a result to see checks from that country. Not known means there is too little evidence
      to decide.
    </p>
    <div class="border-border/70 relative overflow-x-auto border-t">
      <table class="w-full border-collapse text-[13px]">
        <thead>
          <tr class="text-muted-foreground text-[11.5px] font-semibold tracking-[0.05em] uppercase">
            <th class="bg-card sticky start-0 px-4 py-2 text-start font-semibold sm:px-[18px]">
              Way in
            </th>
            <th class="hidden px-2 py-2 text-start font-semibold md:table-cell">Node</th>
            {#each matrix.countries as c (c)}
              <th class="px-2 py-2 text-center">
                <Link
                  href={edgesPaths.country(c)}
                  class="focus-visible:ring-ring/50 inline-flex rounded-sm outline-none focus-visible:ring-3"
                  aria-label={countryName(c, 'en')}
                >
                  <Flag code={c} decorative />
                </Link>
              </th>
            {/each}
            <th class="px-4 py-2 text-end font-semibold sm:px-[18px]">Last check</th>
          </tr>
        </thead>
        <tbody>
          {#each rows as r (r.id)}
            <tr class="border-border/70 border-t">
              <td
                class="bg-card sticky start-0 max-w-[9rem] sm:max-w-[16rem] px-4 py-2 sm:px-[18px]"
              >
                <span class="block truncate font-mono text-[12.5px]" title={r.address}>
                  {r.address}
                </span>
                <span class="text-muted-foreground block truncate text-[12px]">{r.transport}</span>
                <Link
                  href={edgesPaths.node(r.nodeSlug)}
                  class="text-primary block truncate font-mono text-xs md:hidden"
                >
                  {r.node}
                </Link>
              </td>
              <td class="hidden px-2 py-2 whitespace-nowrap md:table-cell">
                <Link
                  href={edgesPaths.node(r.nodeSlug)}
                  class="font-mono text-[12.5px] underline-offset-2 hover:underline"
                >
                  {r.node}
                </Link>
              </td>
              {#each matrix.countries as c (c)}
                {@const cell = r.cells[c]}
                <td class="px-1 text-center">
                  {#if cell}
                    <Link
                      href={countryRuns(c, `edge:${r.id}`)}
                      aria-label={`${r.address}, ${countryName(c, 'en')}, ${cell.label}. Run history`}
                      class="inline-flex min-h-11 items-center gap-2 rounded px-1 text-xs whitespace-nowrap hover:underline"
                    >
                      <CellDot state={cell.state} label={cell.label} />
                      {cell.label}
                    </Link>
                  {:else}
                    <CellDot state="none" label="Not read yet" />
                  {/if}
                </td>
              {/each}
              <td
                class="text-muted-foreground px-4 py-2 text-end whitespace-nowrap tabular-nums sm:px-[18px]"
              >
                {r.lastAt ? relativeTime(r.lastAt) : 'Never'}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</Card>
