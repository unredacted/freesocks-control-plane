<script lang="ts">
  /**
   * The Countries tab's sub-views as a row of chips under the tab bar:
   *
   *   Countries | Reachability | Country lists
   *
   * Reachability is the checks from outside (the old Probes tab); Country lists
   * are the community lists FCP follows per country.
   *
   * Props:
   *   current: 'countries' | 'reachability' | 'lists'
   */
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import { edgesPaths } from '../lib/routes';

  interface Props {
    current: 'countries' | 'reachability' | 'lists';
  }
  let { current }: Props = $props();

  const links = [
    { id: 'countries', label: 'Countries', href: edgesPaths.countries() },
    { id: 'reachability', label: 'Reachability', href: edgesPaths.reachability() },
    { id: 'lists', label: 'Country lists', href: edgesPaths.lists() },
  ] as const;
</script>

<nav aria-label="Countries" class="-mt-2 mb-5 flex flex-wrap gap-1 sm:gap-2">
  {#each links as l (l.id)}
    <Link
      href={l.href}
      aria-current={current === l.id ? 'page' : undefined}
      class={cn(
        'focus-visible:ring-ring/50 inline-flex min-h-11 items-center rounded-full px-2 sm:min-h-8 sm:px-3 text-[13px] font-semibold whitespace-nowrap outline-none focus-visible:ring-3',
        current === l.id
          ? 'bg-primary/15 text-primary'
          : 'bg-muted text-muted-foreground hover:text-foreground',
      )}
    >
      {l.label}
    </Link>
  {/each}
</nav>
