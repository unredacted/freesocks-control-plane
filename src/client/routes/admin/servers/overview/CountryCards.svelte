<script lang="ts">
  import Link from '@client/components/Link.svelte';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import CheckBars from '../ui/CheckBars.svelte';
  import Flag from '../ui/Flag.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import type { CountryCard } from './fleetModel';

  let { cards, historyOpen }: { historyOpen: boolean; cards: readonly CountryCard[] } = $props();
  const uid = $props.id();
  const noAddresses = $derived(cards.every((c) => c.total === 0));
</script>

<section aria-labelledby={uid} class="bg-popover min-w-0 overflow-hidden rounded-2xl border">
  <div class="px-4 py-3 sm:px-5">
    <h2 id={uid} class="text-base font-semibold">Country checks</h2>
    {#if noAddresses}
      <p class="text-muted-foreground mt-1 text-[13px]">No provider addresses to check yet.</p>
    {/if}
  </div>
  <ul class="divide-y border-t">
    {#each cards as c (c.code)}
      <li>
        <Link
          href={c.href}
          title={c.summary}
          class="hover:bg-accent/50 focus-visible:ring-ring block px-4 py-3.5 outline-none focus-visible:ring-2 focus-visible:ring-inset sm:px-5"
        >
          <span class="flex flex-wrap items-center gap-2">
            <Flag code={c.code} size="md" decorative />
            <span class="me-auto text-sm font-medium wrap-anywhere">{c.name}</span>
            {#if !noAddresses}
              <StatusPill kind={c.pill.kind} label={c.total ? c.pill.label : 'No addresses'} />
            {/if}
            <ChevronRight class="text-muted-foreground size-4" aria-hidden="true" />
          </span>
          {#if c.total && (historyOpen || c.pill.kind !== 'ok') && (c.reachable > 0 || c.pill.kind !== 'muted')}
            <span class="text-muted-foreground mt-1 block text-xs">
              {c.reachable} of {c.total}
              {c.total === 1 ? 'address' : 'addresses'} reachable
            </span>
          {/if}
          {#if historyOpen && c.bars?.some((mark) => mark !== 'none')}
            <CheckBars
              states={c.bars}
              height={14}
              label={c.name + ', last 24 hours'}
              class="mt-2"
            />
          {/if}
        </Link>
      </li>
    {/each}
  </ul>
</section>
