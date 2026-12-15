<script lang="ts">
  /**
   * The country page's tab bar: Overview | Addresses | SNIs | Reachability |
   * Preferences, and "More" with Country lists and Checks from here (./sections.ts).
   * Each is a link to `?tab=` on the same page (a search-only change: the page
   * is not remounted). A tab under More shows as the bar's last item while it
   * is open. On phones one menu lists all sections.
   *
   * Props:
   *   code: string               the country
   *   current: CountryTab
   *   counts?: Partial<Record<CountryTab, { n: number; tone?: 'muted' | 'warn' | 'bad' }>>
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Link from '@client/components/Link.svelte';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { cn } from '@client/lib/utils';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { router } from '@client/stores/router.svelte';
  import CountBadge from '../../servers/ui/CountBadge.svelte';
  import { countrySection } from './countryLinks';
  import { COUNTRY_MORE, COUNTRY_TABS, countryTabLabel, type CountryTab } from './sections';

  interface Props {
    code: string;
    current: CountryTab;
    counts?: Partial<Record<CountryTab, { n: number; tone?: 'muted' | 'warn' | 'bad' }>>;
  }
  let { code, current, counts = {} }: Props = $props();

  const all = searchParam('all');
  const href = (id: CountryTab) => countrySection(code, id, all.value === '1');
  const moreOpen = $derived(COUNTRY_MORE.find((t) => t.id === current) ?? null);
  const TAB =
    'focus-visible:ring-ring/50 -mb-px hidden sm:inline-flex min-h-11 shrink-0 items-center gap-1.5 border-b-2 text-sm outline-none focus-visible:ring-3';
  const ON = 'border-foreground text-foreground font-medium';
  const OFF = 'text-muted-foreground hover:text-foreground border-transparent';
</script>

<nav
  aria-label="Country"
  class="border-border mb-4 flex flex-wrap items-center gap-x-4 sm:gap-x-5 sm:border-b"
>
  <DropdownMenu.Root>
    <DropdownMenu.Trigger
      class="border-input bg-card flex min-h-11 w-full items-center justify-between rounded-lg border px-3 text-sm font-semibold sm:hidden"
    >
      {countryTabLabel(current)}
      <ChevronDown class="size-4" aria-hidden="true" />
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="start">
      {#each [...COUNTRY_TABS, ...COUNTRY_MORE] as t (t.id)}
        <DropdownMenu.Item class="min-h-11" onSelect={() => router.navigate(href(t.id))}>
          {t.label}{current === t.id ? ' ✓' : ''}
        </DropdownMenu.Item>
      {/each}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
  {#each COUNTRY_TABS as t (t.id)}
    {@const c = counts[t.id]}
    <Link
      href={href(t.id)}
      aria-current={current === t.id ? 'page' : undefined}
      class={cn(TAB, current === t.id ? ON : OFF)}
    >
      {t.label}
      {#if c && c.n > 0}<CountBadge count={c.n} tone={c.tone} />{/if}
    </Link>
  {/each}
  {#if moreOpen}
    <Link href={href(moreOpen.id)} aria-current="page" class={cn(TAB, ON)}>{moreOpen.label}</Link>
  {/if}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger class={cn(TAB, OFF)}>
      More
      <ChevronDown class="size-3.5" aria-hidden="true" />
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="start">
      {#each COUNTRY_MORE as t (t.id)}
        <DropdownMenu.Item onSelect={() => router.navigate(href(t.id))}>
          {t.label}
        </DropdownMenu.Item>
      {/each}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
</nav>
