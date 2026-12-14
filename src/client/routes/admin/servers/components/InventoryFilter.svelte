<script lang="ts" generics="T">
  // The two account inventories are already loaded. Filter only display fields,
  // keeping configuration and the operator’s search text out of the URL.
  import type { Snippet } from 'svelte';
  import Search from '@lucide/svelte/icons/search';
  import { Input } from '@client/components/ui/input';
  import { Button } from '@client/components/ui/button';

  let {
    rows,
    noun,
    placeholder,
    fields,
    filters,
    children,
  }: {
    rows: readonly T[];
    noun: string;
    placeholder: string;
    fields: (row: T) => (string | null | undefined)[];
    filters: Record<string, (row: T) => boolean>;
    children: Snippet<[readonly T[], string]>;
  } = $props();

  let query = $state('');
  let filter = $state('');
  const needle = $derived(query.trim().toLowerCase());
  const active = $derived(!!(needle || filter));
  const matches = $derived(
    active
      ? rows.filter(
          (row) =>
            (!filter || filters[filter]?.(row)) &&
            (!needle || fields(row).some((value) => value?.toLowerCase().includes(needle))),
        )
      : rows,
  );
</script>

{#if rows.length > 4 || query || filter}
  <div class="mb-3 flex flex-wrap items-center gap-2 text-sm">
    <div class="relative min-w-0 flex-1 basis-64 sm:max-w-sm">
      <Search
        class="text-muted-foreground pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2"
        aria-hidden="true"
      />
      <Input
        type="search"
        class="min-h-9 ps-9"
        aria-label={`Search ${noun}`}
        {placeholder}
        bind:value={query}
      />
    </div>
    <select
      aria-label={`Filter ${noun}`}
      bind:value={filter}
      class="border-input bg-card min-h-9 max-w-full rounded-md border px-2"
    >
      <option value="">All {noun}</option>
      {#each Object.keys(filters) as label (label)}
        <option value={label}>{label}</option>
      {/each}
    </select>
    {#if active}
      <span role="status" class="text-muted-foreground text-[13px] tabular-nums">
        {matches.length ? `${matches.length} of ${rows.length}` : `No matching ${noun}`}
      </span>
      <Button
        variant="ghost"
        size="sm"
        onclick={() => {
          query = '';
          filter = '';
        }}
      >
        Clear filters
      </Button>
    {/if}
  </div>
{/if}
{#if matches.length}{@render children(matches, JSON.stringify([needle, filter]))}{/if}
