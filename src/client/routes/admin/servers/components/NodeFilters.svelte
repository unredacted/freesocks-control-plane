<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import Columns from '@lucide/svelte/icons/columns-3';
  import ListFilter from '@lucide/svelte/icons/list-filter';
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
    hidden,
    toggleColumn,
  }: Props = $props();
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

<div class="flex flex-wrap items-center gap-2">
  <div class="flex gap-1.5" role="group" aria-label="Filter nodes">
    {#each quick as f (f)}
      <Chip
        label={FILTER_LABELS[f]}
        count={counts[f]}
        tone={f === 'attention' && counts[f] > 0 ? 'warn' : 'muted'}
        pressed={show === f}
        onclick={() => select(f)}
        class="h-8 px-3 text-[13px]"
      />
    {/each}
  </div>
  <div class="ms-auto flex min-w-0 items-center gap-1.5 max-sm:w-full">
    <div class="relative min-w-0 flex-1 sm:w-52">
      <Search
        class="text-muted-foreground pointer-events-none absolute start-2.5 top-1/2 size-4 -translate-y-1/2"
        aria-hidden="true"
      />
      <Input
        id="node-filter"
        aria-label="Find a node"
        aria-keyshortcuts="/"
        type="search"
        placeholder="Find a node"
        class="h-8 bg-popover dark:bg-card ps-8 sm:text-sm"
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
          <Button {...props} variant="outline" class="max-sm:w-11" title="Filters">
            <ListFilter aria-hidden="true" /><span class="max-sm:sr-only">Filters</span>
          </Button>
        {/snippet}
      </DropdownMenu.Trigger>
      <DropdownMenu.Content align="end" class={menuClass}>
        {#if instances.length > 1 || backend}
          <DropdownMenu.Group>
            <DropdownMenu.Label>Backend</DropdownMenu.Label>
            {@render choice('All backends', !backend, () => setSearchParams({ backend: null }))}
            {#each instances as i (i.slug)}
              {@render choice(i.name, backend === i.slug, () =>
                setSearchParams({ backend: i.slug }),
              )}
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
          <Button {...props} variant="ghost" class="max-sm:w-11" title="Columns">
            <Columns aria-hidden="true" /><span class="max-sm:sr-only">Columns</span>
          </Button>
        {/snippet}
      </DropdownMenu.Trigger>
      <DropdownMenu.Content align="end" class={menuClass}>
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
        <DropdownMenu.Separator />
        {@render choice('Technical details', technical, () =>
          setSearchParams({ columns: technical ? null : 'technical' }),
        )}
      </DropdownMenu.Content>
    </DropdownMenu.Root>
  </div>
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
