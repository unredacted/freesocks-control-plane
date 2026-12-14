<script lang="ts" module>
  import type { WayEntry } from '../lib/waysWords';

  export interface AddressTableRow {
    entry: WayEntry;
    since: string;
  }
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { countryName } from '@client/lib/countries';
  import { cn } from '@client/lib/utils';
  import Flag from '../ui/Flag.svelte';
  import { WAY_STATES, type WayTone } from '../lib/waysWords';

  interface Props {
    rows: readonly AddressTableRow[];
    selected: string | null;
    onSelect: (id: string) => void;
    inventory?: string;
    panel: Snippet;
    children?: Snippet;
  }
  let { rows, selected, onSelect, inventory, panel, children }: Props = $props();
  const published = $derived(
    rows.filter(({ entry }) => entry.state === 'in_use' || entry.state === 'replacing'),
  );
  const other = $derived(
    rows.filter(({ entry }) => entry.state === 'spare' || entry.state === 'retiring'),
  );
  const spares = $derived(other.filter(({ entry }) => entry.state === 'spare').length);
  const retiring = $derived(other.length - spares);
  let expanded = $state(false);
  const otherSelected = $derived(other.some(({ entry }) => entry.id === selected));
  $effect(() => {
    if (otherSelected) expanded = true;
  });

  const DOT: Record<WayTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    idle: 'bg-muted-status',
  };
</script>

<div data-testid="every-address" class="space-y-3">
  <div class="flex items-center justify-between gap-2">
    <h3 class="text-[17px] font-bold">Published addresses</h3>
    <span
      class="bg-muted text-muted-foreground shrink-0 rounded-md px-2 py-1 text-xs font-semibold tabular-nums"
    >
      {published.length} published
    </span>
  </div>
  {#if published.length}
    {#if inventory}<p class="text-muted-foreground text-[13px]">{inventory}</p>{/if}
    <div class="bg-well divide-border/70 divide-y overflow-hidden rounded-xl border">
      {@render list(published)}
      {@render children?.()}
    </div>
  {/if}
  {#if other.length}
    <details bind:open={expanded} class="bg-well group overflow-hidden rounded-xl border">
      <summary
        class="hover:bg-accent/40 flex cursor-pointer list-none items-center justify-between gap-2 px-4 py-3 text-sm focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring [&::-webkit-details-marker]:hidden"
      >
        <span>
          <b class="block font-semibold">
            {[
              spares ? `${spares} ${spares === 1 ? 'spare' : 'spares'}` : null,
              retiring ? `${retiring} retiring` : null,
            ]
              .filter(Boolean)
              .join(' · ')}
          </b>
          <span class="text-muted-foreground text-[13px]">Review other addresses</span>
        </span>
        <ChevronRight class="size-4 group-open:rotate-90" aria-hidden="true" />
      </summary>
      <div class="divide-border/70 divide-y border-t">
        {@render list(other)}
      </div>
    </details>
  {/if}
</div>

{#snippet list(group: AddressTableRow[])}
  {#each group as { entry, since } (entry.id)}
    {@const open = entry.id === selected}
    <div data-address={entry.id}>
      <button
        type="button"
        aria-expanded={open}
        onclick={() => onSelect(entry.id)}
        class={cn(
          'hover:bg-accent/40 flex w-full items-center gap-3 px-4 py-3 text-start text-sm focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring',
          open && 'bg-primary/5',
        )}
      >
        <span class="min-w-0 flex-1 [overflow-wrap:anywhere]">
          <b class="block font-bold">{entry.address}</b>
          <span class="text-muted-foreground text-[13px]">{entry.title}</span>
          {#if entry.state && entry.state !== 'in_use'}
            <span class="text-muted-foreground block text-xs font-medium">
              {WAY_STATES[entry.state].label} · {since}
            </span>
          {/if}
        </span>
        {#if entry.seen.some((s) => s.tone !== 'idle')}
          <span class="hidden max-w-[40%] flex-wrap items-center gap-x-2 gap-y-1 sm:flex">
            {#each entry.seen as s (s.country)}
              {@const label = countryName(s.country, 'en') + ' · ' + s.label}
              <span class="inline-flex items-center gap-1" title={label}>
                <Flag code={s.country} decorative />
                <span class={cn('size-2 rounded-full', DOT[s.tone])} aria-hidden="true"></span>
                <span class="sr-only">{label}</span>
              </span>
            {/each}
          </span>
        {/if}
        {#if entry.state === 'in_use'}
          <span class="text-muted-foreground hidden text-xs tabular-nums sm:block">
            Published {since} ago
          </span>
        {/if}
        <span class="text-primary inline-flex items-center text-[13px] font-semibold">
          {open ? 'Close' : 'Details'}<ChevronRight
            class={cn('size-4', open && 'rotate-90')}
            aria-hidden="true"
          />
        </span>
      </button>
      {#if open}{@render panel()}{/if}
    </div>
  {/each}
{/snippet}
