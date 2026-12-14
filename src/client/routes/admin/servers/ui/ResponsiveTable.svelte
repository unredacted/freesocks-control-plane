<script lang="ts">
  /**
   * Preserve one set of controls and headers. In a narrow panel each record
   * becomes a grid of labelled values. A matrix with a variable number of
   * columns can also request that layout at full width.
   */
  import type { Snippet } from 'svelte';
  import { cn } from '@client/lib/utils';

  let {
    children,
    stacked = false,
    class: className,
  }: {
    children: Snippet;
    stacked?: boolean;
    class?: string;
  } = $props();
</script>

<div class="@container/records min-w-0">
  <table
    class={cn(
      'records w-full text-sm [overflow-wrap:anywhere]',
      stacked
        ? 'block [&>thead]:sr-only'
        : '@max-[48rem]/records:block @max-[48rem]/records:[&>thead]:sr-only',
      className,
    )}
    class:stacked
  >
    {@render children()}
  </table>
</div>

<style>
  .records {
    --record-body: table-row-group;
    --record-row: table-row;
    --record-label: none;
  }
  .records.stacked {
    --record-body: block;
    --record-row: grid;
    --record-label: block;
  }
  @container records (width < 48rem) {
    .records {
      --record-body: block;
      --record-row: grid;
      --record-label: block;
    }
  }
  .records > :global(tbody) {
    display: var(--record-body);
  }
  .records > :global(tbody > tr) {
    display: var(--record-row);
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 8rem), 1fr));
    align-items: start;
  }
  .records > :global(tbody > tr > td) {
    min-width: 0;
    white-space: normal;
  }
  .records > :global(tbody > tr > td[colspan]),
  .records > :global(tbody > tr > td[data-wide]) {
    grid-column: 1 / -1;
  }
  .records > :global(tbody > tr > td[data-label])::before {
    content: attr(data-label);
    text-align: start;
    display: var(--record-label);
    margin-bottom: 0.25rem;
    color: var(--muted-foreground);
    font: 500 0.75rem/1.25 var(--font-sans);
  }
  .records :global([data-slot='badge']) {
    max-width: 100%;
    white-space: normal;
  }
</style>
