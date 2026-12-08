<script lang="ts">
  /**
   * How each censored country sees the fleet: one card per country
   * (fleetModel.ts `countryCards`, worst first) with its flag, a pill
   * ("1 blocked", "Reachable", "Not checked"), one line on its ways in and the
   * last 24 hours of checks from there over every node. A card opens the
   * country's page.
   *
   * Props:
   *   cards: CountryCard[]
   */
  import Link from '@client/components/Link.svelte';
  import CheckBars from '../ui/CheckBars.svelte';
  import Flag from '../ui/Flag.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import type { CountryCard } from './fleetModel';

  let { cards }: { cards: readonly CountryCard[] } = $props();
  const uid = $props.id();
</script>

<section aria-labelledby={`${uid}-h`}>
  <h2 id={`${uid}-h`} class="sr-only">Censored countries</h2>
  <ul class="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
    {#each cards as c (c.code)}
      <li class="flex">
        <Link
          href={c.href}
          class="bg-card text-card-foreground hover:bg-accent/60 focus-visible:ring-ring/50 flex w-full min-w-0 flex-col gap-1.5 rounded-xl border px-3.5 py-3 outline-none focus-visible:ring-3"
        >
          <span class="flex min-w-0 items-center gap-2 font-bold">
            <Flag code={c.code} decorative />
            <span class="truncate">{c.name}</span>
            <StatusPill kind={c.pill.kind} label={c.pill.label} class="ms-auto shrink-0" />
          </span>
          <span class="text-muted-foreground text-[12.5px]">{c.summary}</span>
          <CheckBars states={c.bars ?? []} height={16} label={`${c.name}, last 24 hours`} />
        </Link>
      </li>
    {/each}
  </ul>
</section>
