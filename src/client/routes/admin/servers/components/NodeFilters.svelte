<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import ArrowDownUp from '@lucide/svelte/icons/arrow-down-up';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Link from '@client/components/Link.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import { serversPaths } from '../lib/routes';
  import Search from '@lucide/svelte/icons/search';
  import X from '@lucide/svelte/icons/x';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Input } from '@client/components/ui/input';
  import { setSearchParams } from '@client/lib/urlState.svelte';
  import Chip from '../ui/Chip.svelte';
  import {
    COLUMN_LABELS,
    FILTER_LABELS,
    LAYERS,
    LAYER_LABELS,
    NODE_COLUMNS,
    NODE_FILTERS,
    NODE_SORTS,
    type NodeSort,
    TECH_FILTERS,
    type NodeColumn,
    type NodeFilter,
    type LayerFilter,
  } from '../lib/nodesTable';

  interface Props {
    query: string;
    instances: readonly { slug: string; name: string }[];
    backend: string | null;
    show: NodeFilter;
    layer: LayerFilter;
    counts: Record<NodeFilter, number>;
    technical: boolean;
    sort: NodeSort;
    onSort: (sort: NodeSort) => void;
    hidden: NodeColumn[];
    toggleColumn: (column: NodeColumn) => void;
  }
  let {
    query = $bindable(),
    instances,
    backend,
    show,
    layer,
    counts,
    technical,
    sort,
    onSort,
    hidden,
    toggleColumn,
  }: Props = $props();
  const sortLabels = { worst: 'Status', name: 'Name', online: 'Online' };
  const quick = ['all', 'attention'] as const;
  const states = $derived([...NODE_FILTERS.slice(2), ...(technical ? TECH_FILTERS : [])]);
  const select = (f: NodeFilter) => setSearchParams({ show: f === 'all' ? null : f });
  const applied = $derived([
    ...(backend
      ? [{ key: 'backend', label: instances.find((i) => i.slug === backend)?.name ?? backend }]
      : []),
    ...(states.includes(show) ? [{ key: 'show', label: FILTER_LABELS[show] }] : []),
    ...(layer !== 'all' ? [{ key: 'layer', label: LAYER_LABELS[layer] }] : []),
  ]);

  // Never intercept typing in another field, the global search or a modal.
  function focusSearch(e: KeyboardEvent) {
    if (e.key !== '/' || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || e.isComposing)
      return;
    if (
      e.target instanceof Element &&
      e.target.closest(
        'input, textarea, select, [contenteditable], [role="textbox"], [role="menu"], [role="dialog"]',
      )
    )
      return;
    if (document.querySelector('[aria-modal="true"]')) return;
    e.preventDefault();
    document.getElementById('node-filter')?.focus();
  }
  const menuClass =
    'w-60 max-w-[calc(100vw-2rem)] max-h-[min(75dvh,var(--bits-dropdown-menu-content-available-height))] overflow-y-auto max-sm:[&_[data-slot=dropdown-menu-item]]:min-h-11';
</script>

<svelte:window onkeydown={focusSearch} />

{#snippet choice(label: string, selected: boolean, choose: () => void, count?: number)}
  <DropdownMenu.Item role="menuitemcheckbox" aria-checked={selected} onSelect={choose}>
    <Check class={selected ? 'size-4' : 'size-4 opacity-0'} aria-hidden="true" />
    <span class="min-w-0 [overflow-wrap:anywhere]">{label}</span>
    {#if count !== undefined}<span class="text-muted-foreground ms-auto font-mono text-xs">
        {count}
      </span>{/if}
  </DropdownMenu.Item>
{/snippet}

<div class="flex min-w-0 items-center gap-2 sm:gap-3">
  <div class="relative min-w-0 flex-1">
    <Search
      class="text-muted-foreground pointer-events-none hidden sm:block absolute start-2.5 top-1/2 size-4 -translate-y-1/2"
      aria-hidden="true"
    />
    <Input
      id="node-filter"
      aria-label="Find a node"
      aria-keyshortcuts="/"
      type="search"
      placeholder="Find a node"
      autocomplete="off"
      spellcheck={false}
      class="h-10 rounded-md bg-popover dark:bg-card sm:ps-8 sm:text-sm"
      bind:value={query}
      onkeydown={(event) => {
        if (event.key === 'Escape' && query) {
          event.preventDefault();
          query = '';
        }
      }}
    />
    {#if !query}<kbd
        class="text-muted-foreground pointer-events-none absolute end-2 top-1/2 hidden -translate-y-1/2 rounded border px-1.5 text-xs sm:block"
        aria-hidden="true"
      >
        /
      </kbd>{/if}
  </div>
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button
          {...props}
          variant="outline"
          class="h-10 rounded-md border bg-popover dark:bg-card max-sm:px-2 max-sm:text-[13px]"
          title="Filters"
        >
          Filters
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end" class={menuClass}>
      {#if instances.length > 1 || backend}
        <DropdownMenu.Group>
          <DropdownMenu.Label>Backend</DropdownMenu.Label>
          {@render choice('All backends', !backend, () => setSearchParams({ backend: null }))}
          {#each instances as i (i.slug)}
            {@render choice(i.name, backend === i.slug, () => setSearchParams({ backend: i.slug }))}
          {/each}
        </DropdownMenu.Group>
        <DropdownMenu.Separator />
      {/if}
      <DropdownMenu.Group>
        <DropdownMenu.Label>Show</DropdownMenu.Label>
        {#each states as f (f)}
          {@render choice(
            FILTER_LABELS[f],
            show === f,
            () => select(show === f ? 'all' : f),
            counts[f],
          )}
        {/each}
      </DropdownMenu.Group>
      {#if technical}
        <DropdownMenu.Separator />
        <DropdownMenu.Group>
          <DropdownMenu.Label>Layer</DropdownMenu.Label>
          {#each LAYERS as l (l)}
            {@render choice(LAYER_LABELS[l], layer === l, () =>
              setSearchParams({ layer: l === 'all' ? null : l }),
            )}
          {/each}
        </DropdownMenu.Group>
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button
          {...props}
          variant="outline"
          class="h-10 rounded-md border bg-popover dark:bg-card max-sm:px-2 max-sm:text-[13px]"
          title="View"
        >
          View
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end" class={menuClass}>
      {@render choice('Technical details', technical, () =>
        setSearchParams({ columns: technical ? null : 'technical' }),
      )}
      <DropdownMenu.Separator />
      <DropdownMenu.Group>
        <DropdownMenu.Label>Columns</DropdownMenu.Label>
        <p class="text-muted-foreground px-2 pb-1 text-xs">Shown when space and data allow.</p>
        {#each NODE_COLUMNS as c (c)}
          {@const on = !hidden.includes(c)}
          <DropdownMenu.Item
            role="menuitemcheckbox"
            aria-checked={on}
            closeOnSelect={false}
            onSelect={() => toggleColumn(c)}
          >
            <Check class={on ? 'size-4' : 'size-4 opacity-0'} aria-hidden="true" />
            {COLUMN_LABELS[c]}
          </DropdownMenu.Item>
        {/each}
      </DropdownMenu.Group>
      <DropdownMenu.Separator />
      {#each [{ label: 'Fleet overview', href: serversPaths.overview() }, { label: 'Reachability', href: edgesPaths.reachability() }] as destination (destination.href)}
        <DropdownMenu.Item>
          {#snippet child({ props })}
            <Link {...props} href={destination.href}>
              {destination.label}<ChevronRight class="ms-auto size-4" aria-hidden="true" />
            </Link>
          {/snippet}
        </DropdownMenu.Item>
      {/each}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
</div>
<div class="flex flex-wrap items-center justify-between gap-1.5">
  <div class="flex flex-wrap gap-1.5" role="group" aria-label="Filter nodes">
    {#each quick as f (f)}
      <Chip
        label={FILTER_LABELS[f]}
        count={counts[f]}
        tone={f === 'attention' && counts[f] > 0 ? 'warn' : 'muted'}
        pressed={show === f}
        onclick={() => select(f)}
        class="h-9 rounded-lg px-2.5 text-[13px] max-sm:px-2"
      />
    {/each}
  </div>
  <DropdownMenu.Root>
    <DropdownMenu.Trigger
      class="text-muted-foreground hover:bg-muted focus-visible:ring-ring flex min-h-11 items-center gap-1 rounded-md px-1 text-[13px] font-semibold focus-visible:ring-2 @[36rem]/nodes:hidden"
      aria-label={`Sort nodes by ${sortLabels[sort]}`}
    >
      <ArrowDownUp class="size-3.5" aria-hidden="true" />{sortLabels[sort]}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end" class={menuClass}>
      <DropdownMenu.Group>
        <DropdownMenu.Label>Sort nodes by</DropdownMenu.Label>
        {#each NODE_SORTS as key (key)}
          {@render choice(sortLabels[key], sort === key, () => onSort(key))}
        {/each}
      </DropdownMenu.Group>
    </DropdownMenu.Content>
  </DropdownMenu.Root>
</div>
{#if applied.length}
  <div class="flex flex-wrap items-center gap-1.5">
    {#each applied as filter (filter.key)}
      <button
        class="bg-primary/10 text-primary focus-visible:ring-ring inline-flex max-w-full items-center gap-2 rounded-lg px-2.5 py-1 text-xs font-semibold focus-visible:ring-2"
        type="button"
        aria-label={`Remove ${filter.key} filter, ${filter.label}`}
        onclick={() => setSearchParams({ [filter.key]: null })}
      >
        <span class="min-w-0 [overflow-wrap:anywhere]">
          {filter.key === 'backend' ? 'Backend · ' : ''}{filter.label}
        </span><X class="size-3.5 shrink-0" aria-hidden="true" />
      </button>
    {/each}
  </div>
{/if}
