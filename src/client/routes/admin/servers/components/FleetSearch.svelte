<script lang="ts">
  /**
   * The Servers search (opened from the top bar, or ⌘K / Ctrl+K): type part of
   * a node's name, a censored country or an address (host or IP), pick a hit
   * with the arrows and Enter, or click it. Nodes and addresses open the node's
   * page, a country its Countries page. Matching: fleetModel.ts `searchFleet`.
   *
   * Props:
   *   open: boolean (bindable)
   *   fleet: Fleet             lib/fleet.svelte.ts
   */
  import Search from '@lucide/svelte/icons/search';
  import * as Dialog from '@client/components/ui/dialog';
  import { router } from '@client/stores/router.svelte';
  import { cn } from '@client/lib/utils';
  import Flag from '../ui/Flag.svelte';
  import { searchFleet, type SearchHit } from '../overview/fleetModel';
  import type { Fleet } from '../lib/fleet.svelte';

  interface Props {
    open: boolean;
    fleet: Fleet;
  }
  let { open = $bindable(false), fleet }: Props = $props();

  const uid = $props.id();
  let query = $state('');
  let input = $state<HTMLInputElement | null>(null);
  let active = $state(0);
  const hits = $derived(
    searchFleet(query, { rows: fleet.rows, nodes: fleet.nodes, countries: fleet.countries }),
  );
  const KIND_WORDS: Record<SearchHit['kind'], string> = {
    node: 'Nodes',
    country: 'Countries',
    address: 'Addresses',
  };
  const groups = $derived(
    (['node', 'country', 'address'] as const)
      .map((kind) => ({ kind, hits: hits.filter((h) => h.kind === kind) }))
      .filter((g) => g.hits.length > 0),
  );

  $effect(() => {
    if (!open) {
      query = '';
      active = 0;
    }
  });
  $effect(() => {
    void query;
    active = 0;
  });

  function go(hit: SearchHit | undefined) {
    if (!hit) return;
    open = false;
    router.navigate(hit.href);
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      active = hits.length ? (active + 1) % hits.length : 0;
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      active = hits.length ? (active - 1 + hits.length) % hits.length : 0;
    } else if (e.key === 'Enter') {
      e.preventDefault();
      go(hits[active]);
    }
  }
</script>

<Dialog.Root bind:open>
  <Dialog.Content
    class="top-[18%] translate-y-0 gap-0 p-0 sm:max-w-lg"
    showCloseButton={false}
    onOpenAutoFocus={(e) => {
      e.preventDefault();
      input?.focus();
    }}
  >
    <Dialog.Title class="sr-only">Search Servers</Dialog.Title>
    <div class="flex items-center gap-2 border-b px-3">
      <Search class="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
      <input
        class="placeholder:text-muted-foreground h-11 min-w-0 flex-1 bg-transparent text-sm outline-none"
        placeholder="Search nodes, countries, addresses"
        aria-label="Search nodes, countries, addresses"
        role="combobox"
        aria-expanded={hits.length > 0}
        aria-controls={`${uid}-list`}
        aria-activedescendant={hits[active] ? `${uid}-${active}` : undefined}
        autocomplete="off"
        spellcheck="false"
        bind:this={input}
        bind:value={query}
        onkeydown={onKey}
      />
    </div>
    <div
      id={`${uid}-list`}
      role="listbox"
      aria-label="Results"
      class="max-h-[50vh] overflow-y-auto p-1.5"
    >
      {#if !query.trim()}
        <p class="text-muted-foreground px-2.5 py-3 text-[13px]">
          A node's name, a censored country, or an address (host or IP).
        </p>
      {:else if hits.length === 0}
        <p class="text-muted-foreground px-2.5 py-3 text-[13px]">
          Nothing matches "{query.trim()}".
        </p>
      {:else}
        {#each groups as g (g.kind)}
          <div role="group" aria-label={KIND_WORDS[g.kind]}>
            <div class="text-muted-foreground px-2.5 pt-2 pb-1 text-[11px] font-semibold uppercase">
              {KIND_WORDS[g.kind]}
            </div>
            {#each g.hits as hit (hit.key)}
              {@const i = hits.indexOf(hit)}
              <div
                id={`${uid}-${i}`}
                role="option"
                aria-selected={i === active}
                tabindex="-1"
                class={cn(
                  'flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm',
                  i === active && 'bg-accent',
                )}
                onmousemove={() => (active = i)}
                onclick={() => go(hit)}
                onkeydown={(e) => e.key === 'Enter' && go(hit)}
              >
                {#if hit.countryCode}
                  <Flag code={hit.countryCode} decorative />
                {:else}
                  <span class="inline-block w-[18px]" aria-hidden="true"></span>
                {/if}
                <span
                  class={cn('min-w-0 truncate', hit.kind !== 'country' && 'font-mono text-[13px]')}
                >
                  {hit.label}
                </span>
                {#if hit.hint}
                  <span class="text-muted-foreground ms-auto truncate text-xs">{hit.hint}</span>
                {/if}
              </div>
            {/each}
          </div>
        {/each}
      {/if}
    </div>
  </Dialog.Content>
</Dialog.Root>
