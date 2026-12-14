<script lang="ts">
  /**
   * The Run step's first checks from each country, drawn like the node page's
   * Checks table: one row per transport (where its addresses are, when the
   * run fronts from more than one place), one column per checked country with
   * its flag, and in each cell a dot and a word (runWords `runCountryTable`).
   *
   * Props: table (RunCountryTable)
   */
  import { countryName } from '@client/lib/countries';
  import Flag from '../../servers/ui/Flag.svelte';
  import ResponsiveTable from '../../servers/ui/ResponsiveTable.svelte';
  import VerdictCell from '../../servers/ui/VerdictCell.svelte';
  import type { RunCountryTable } from './runWords';

  let { table }: { table: RunCountryTable } = $props();
</script>

<section class="space-y-1.5 pt-1.5" aria-label="From each country">
  <p class="text-sm font-medium">From each country</p>
  <div class="rounded-md border" data-slot="run-country-table">
    <ResponsiveTable class="border-collapse text-[13.5px]" stacked={table.countries.length > 4}>
      <thead>
        <tr class="text-muted-foreground text-left text-[11.5px] font-semibold">
          <th class="px-3 py-2 font-semibold">Transport</th>
          {#each table.countries as cc (cc)}
            <th class="px-3 py-2 font-semibold max-sm:px-2" title={countryName(cc, 'en')}>
              <span class="inline-flex items-center gap-1.5">
                <Flag code={cc} decorative />
                <span>{countryName(cc, 'en')}</span>
              </span>
            </th>
          {/each}
        </tr>
      </thead>
      <tbody>
        {#each table.rows as r (r.listenerKey)}
          <tr class="border-border/70 border-t align-middle">
            <td data-label="Transport" data-wide class="px-3 py-2">
              <b class="font-semibold">{r.name}</b>
              {#if r.where}
                <span class="text-muted-foreground/80 ms-1 font-mono text-xs">
                  {r.where}
                </span>
              {/if}
            </td>
            {#each table.countries as cc (cc)}
              <td data-label={countryName(cc, 'en')} class="px-3 py-2 max-sm:px-2">
                {#if r.cells[cc]}
                  <VerdictCell
                    verdict={r.cells[cc]}
                    title={`${countryName(cc, 'en')}\n${r.cells[cc].title}`}
                  />
                {:else}
                  <VerdictCell verdict={null} />
                {/if}
              </td>
            {/each}
          </tr>
        {/each}
      </tbody>
    </ResponsiveTable>
  </div>
</section>
