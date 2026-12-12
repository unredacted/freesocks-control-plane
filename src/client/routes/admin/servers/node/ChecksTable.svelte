<script lang="ts">
  /**
   * The checks of a node as a table: one row per transport (its name, where it
   * listens and its last 24 hours as bars), then FCP's app check and each
   * country, each as the newest verdict (lib/nodeOverview.ts `checkRows`).
   * The Overview shows the first few countries; the Checks tab all of them.
   *
   * Props: rows (CheckRow[]), countries (the columns, in order)
   */
  import { countryName } from '@client/lib/countries';
  import CheckBars from '../ui/CheckBars.svelte';
  import Flag from '../ui/Flag.svelte';
  import VerdictCell from '../ui/VerdictCell.svelte';
  import type { CheckRow } from '../lib/nodeOverview';

  let { rows, countries }: { rows: readonly CheckRow[]; countries: readonly string[] } = $props();
</script>

<ul class="m-0 list-none divide-y border-t p-0 sm:hidden">
  {#each rows as row (row.tag)}
    <li class="px-4 py-3 [overflow-wrap:anywhere]">
      <div class="text-sm font-semibold">
        {row.name} <span class="text-muted-foreground font-mono text-xs">{row.where}</span>
      </div>
      <CheckBars states={row.bars} height={14} class="my-2" label={`${row.name}, last 24 hours`} />
      <dl class="m-0 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 text-xs">
        <dt>App check</dt>
        <dd class="m-0"><VerdictCell verdict={row.app} /></dd>
        {#each countries as cc (cc)}
          <dt>{countryName(cc, 'en')}</dt>
          <dd class="m-0"><VerdictCell verdict={row.countries[cc] ?? null} /></dd>
        {/each}
      </dl>
    </li>
  {/each}
</ul>
<div class="hidden overflow-x-auto border-t sm:block">
  <table class="w-full border-collapse text-[13.5px]">
    <thead>
      <tr class="text-muted-foreground text-left text-[11.5px] font-semibold">
        <th class="w-[38%] px-3 py-2 ps-4 font-semibold whitespace-nowrap sm:ps-[18px]">
          Transport · last 24 hours
        </th>
        <th class="px-3 py-2 font-semibold whitespace-nowrap">App check</th>
        {#each countries as cc (cc)}
          <th class="px-3 py-2 font-semibold whitespace-nowrap">
            <span class="inline-flex items-center gap-1.5">
              <Flag code={cc} decorative />{countryName(cc, 'en')}
            </span>
          </th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#each rows as r (r.tag)}
        <tr class="border-border/70 border-t align-middle">
          <td class="min-w-[180px] px-3 py-2.5 ps-4 sm:ps-[18px]">
            <b class="font-semibold">{r.name}</b>
            <span class="text-muted-foreground/80 ms-1 font-mono text-xs">{r.where}</span>
            <CheckBars
              states={r.bars}
              height={16}
              class="mt-1.5"
              label={`${r.name}, last 24 hours`}
            />
          </td>
          <td class="px-3 py-2.5"><VerdictCell verdict={r.app} /></td>
          {#each countries as cc (cc)}
            <td class="px-3 py-2.5">
              {#if cc in r.countries}
                <VerdictCell verdict={r.countries[cc]} />
              {:else}
                <span class="text-muted-foreground/80 text-xs">not checked</span>
              {/if}
            </td>
          {/each}
        </tr>
      {/each}
    </tbody>
  </table>
</div>
