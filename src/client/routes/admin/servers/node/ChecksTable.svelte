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
  import { cn } from '@client/lib/utils';
  import CheckBars from '../ui/CheckBars.svelte';
  import Flag from '../ui/Flag.svelte';
  import type { UiTone } from '../ui/parts';
  import type { CheckRow } from '../lib/nodeOverview';

  let { rows, countries }: { rows: readonly CheckRow[]; countries: readonly string[] } = $props();

  const TONE_TEXT: Record<UiTone, string> = {
    ok: 'text-foreground',
    warn: 'text-warning',
    bad: 'text-destructive',
    info: 'text-info',
    muted: 'text-muted-foreground',
  };
  const TONE_DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
</script>

{#snippet verdict(v: { tone: UiTone; word: string } | null | undefined)}
  {#if v}
    <span
      class={cn(
        'inline-flex items-center gap-1.5 font-mono text-[12.5px] font-medium whitespace-nowrap',
        TONE_TEXT[v.tone],
      )}
    >
      <span class={cn('size-2 rounded-full', TONE_DOT[v.tone])} aria-hidden="true"></span>{v.word}
    </span>
  {:else}
    <span
      class="text-muted-foreground inline-flex items-center gap-1.5 font-mono text-[12.5px] whitespace-nowrap"
    >
      <span class="bg-muted-status size-2 rounded-full" aria-hidden="true"></span>not checked
    </span>
  {/if}
{/snippet}

<div class="overflow-x-auto border-t">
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
          <td class="px-3 py-2.5">{@render verdict(r.app)}</td>
          {#each countries as cc (cc)}
            <td class="px-3 py-2.5">
              {#if cc in r.countries}
                {@render verdict(r.countries[cc])}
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
