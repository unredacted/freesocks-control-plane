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
  import { tick } from 'svelte';
  import X from '@lucide/svelte/icons/x';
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
    trigger?: HTMLButtonElement;
  }
  let { open = $bindable(false), fleet, trigger }: Props = $props();

  const uid = $props.id();
  let query = $state('');
  let input = $state<HTMLInputElement | null>(null);
  let active = $state(0);
  let list: HTMLDivElement;
  let previous: HTMLElement | null;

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
    if (list) list.scrollTop = 0;
  });

  function go(hit: SearchHit | undefined) {
    if (!hit) return;
    open = false;
    router.navigate(hit.href);
  }

  function revealSelection() {
    if (open) list?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
  }

  function watchSize(element: HTMLDivElement) {
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(revealSelection);
    observer.observe(element);
    return { destroy: () => observer.disconnect() };
  }

  function onKey(e: KeyboardEvent) {
    if (e.isComposing) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      active = hits.length ? (active + 1) % hits.length : 0;
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      active = hits.length ? (active - 1 + hits.length) % hits.length : 0;
    } else if (e.key === 'Enter') {
      e.preventDefault();
      go(hits[active]);
      return;
    } else return;
    void tick().then(revealSelection);
  }
</script>

<Dialog.Root bind:open>
  <Dialog.Content
    class="top-[8dvh] sm:top-[15dvh] translate-y-0 grid-cols-1 gap-0 p-0 sm:max-w-lg"
    showCloseButton={false}
    onOpenAutoFocus={(e) => {
      e.preventDefault();
      previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      input?.focus();
    }}
    onCloseAutoFocus={(e) => {
      e.preventDefault();
      const origin = previous?.isConnected && previous !== document.body ? previous : trigger;
      origin?.focus({ preventScroll: true });
    }}
  >
    <Dialog.Title class="sr-only">Search Servers</Dialog.Title>
    <div class="flex items-center gap-2 border-b ps-4 pe-1">
      <Search class="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
      <input
        class="placeholder:text-muted-foreground h-12 min-w-0 flex-1 bg-transparent text-base outline-none sm:text-sm"
        placeholder="Search Servers"
        aria-label="Search nodes, countries, addresses"
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={hits.length > 0}
        aria-controls={`${uid}-list`}
        aria-activedescendant={hits[active] ? `${uid}-${active}` : undefined}
        autocomplete="off"
        spellcheck="false"
        bind:this={input}
        bind:value={query}
        onkeydown={onKey}
      />
      <Dialog.Close
        aria-label="Close search"
        class="text-muted-foreground hover:bg-muted focus-visible:ring-ring/50 grid size-11 shrink-0 cursor-pointer place-items-center rounded-lg focus-visible:ring-2"
      >
        <X class="size-4" aria-hidden="true" />
      </Dialog.Close>
    </div>
    <div
      bind:this={list}
      use:watchSize
      id={`${uid}-list`}
      role="listbox"
      aria-label="Results"
      class="max-h-[min(55dvh,calc(78dvh-4rem))] overflow-y-auto overscroll-contain p-1.5"
    >
      {#if !query.trim()}
        <p class="text-muted-foreground px-2.5 py-3 text-[13px]">
          Type part of a node name, country, hostname or IP address.
        </p>
      {:else if hits.length === 0}
        <p role="status" class="text-muted-foreground px-2.5 py-3 text-[13px]">
          {fleet.pending
            ? 'Loading servers…'
            : 'No matches. Try a shorter name or part of an address.'}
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
                  'flex min-h-11 cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm [overflow-wrap:anywhere]',
                  i === active && 'bg-primary/10 ring-primary/30 ring-1 ring-inset',
                )}
                onmousemove={() => (active = i)}
                onmousedown={(e) => e.preventDefault()}
                onclick={() => go(hit)}
                onkeydown={(e) => e.key === 'Enter' && go(hit)}
              >
                <Flag code={hit.countryCode} decorative />
                <span class="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-0.5">
                  <span class={cn('min-w-0', hit.kind !== 'country' && 'font-mono text-[13px]')}>
                    {hit.label}
                  </span>
                  {#if hit.hint}
                    <span class="text-muted-foreground min-w-0 text-xs sm:ms-auto">{hit.hint}</span>
                  {/if}
                </span>
              </div>
            {/each}
          </div>
        {/each}
      {/if}
    </div>
    <div
      class="text-muted-foreground hidden items-center gap-4 border-t px-4 py-2 text-xs sm:flex"
      aria-hidden="true"
    >
      <span>↑ ↓ Move</span><span>Enter Open</span><span class="ms-auto">Esc Close</span>
    </div>
  </Dialog.Content>
</Dialog.Root>
