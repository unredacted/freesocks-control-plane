<script lang="ts">
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Link from '@client/components/Link.svelte';
  import { serversPaths } from '../lib/routes';
  import { edgesPaths } from '../../edges/lib/routes';
  import { commonNodeHint, type CountryCard, type NodeLine, type Stat } from './fleetModel';

  let {
    lines,
    cards,
    traffic,
    partial,
    onFront,
  }: {
    lines: NodeLine[];
    cards: CountryCard[];
    traffic?: Stat;
    partial: boolean;
    onFront?: () => void;
  } = $props();
  const diagnosis = $derived(commonNodeHint(lines));
  const row =
    'hover:bg-accent/50 focus-visible:ring-ring flex items-center justify-between gap-2 px-4 py-3 focus-visible:ring-2 focus-visible:ring-inset';
</script>

<section class="min-w-0">
  <div class="mb-2 flex items-center justify-between gap-2">
    <h2 class="text-base font-semibold">Fleet</h2>
    {#if onFront}<button
        class="text-primary min-h-7 text-[13px] font-medium hover:underline"
        onclick={onFront}
      >
        Front a node
      </button>{/if}
  </div>
  <div class="bg-popover divide-y overflow-hidden rounded-xl border text-sm">
    <Link href={serversPaths.nodes()} class={row}>
      <span>
        <b>Nodes</b>
        <span class="text-muted-foreground mt-0.5 block text-[13px]">
          {lines.length} listed{partial ? ' · Partial' : ''} · View status and history
        </span>
        {#if diagnosis}<span class="mt-1 block text-[13px]">{diagnosis}</span>{/if}
      </span>
      <ChevronRight class="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
    </Link>
    {#if cards.length}
      <Link href={edgesPaths.countries()} class={row}>
        <span>
          <b>Country checks</b>
          <span class="text-muted-foreground mt-0.5 block text-[13px]">
            {cards.every((c) => !c.total)
              ? 'No provider addresses to check yet.'
              : 'Compare results by country'}
          </span>
        </span>
        <ChevronRight class="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
      </Link>
    {/if}
    {#if traffic}
      <div class="px-4 py-3">
        <b>{traffic.label}</b>
        <p class="text-muted-foreground mt-0.5 text-[13px]">
          {traffic.value ?? 'Unknown'}
          {traffic.unit ?? ''}{traffic.value !== null
            ? ' · ' + (traffic.qualifier ?? 'Since 00:00 UTC')
            : ''}
        </p>
      </div>
    {/if}
  </div>
</section>
