<script lang="ts" generics="Row">
  // The caller filters and sorts first. Start on the previously opened row when returning.
  import { tick, untrack, type Snippet } from 'svelte';
  import ChevronLeft from '@lucide/svelte/icons/chevron-left';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';

  let {
    rows,
    label,
    size = 12,
    initialIndex = 0,
    children,
  }: {
    rows: readonly Row[];
    label: string;
    size?: number;
    initialIndex?: number;
    children: Snippet<[Row[]]>;
  } = $props();

  let requested = $state(untrack(() => Math.floor(Math.max(initialIndex, 0) / size)));
  const last = $derived(Math.max(0, Math.ceil(rows.length / size) - 1));
  const page = $derived(Math.min(requested, last));
  const start = $derived(page * size);
  let top: HTMLDivElement;

  export function reveal(index: number) {
    if (index >= 0 && index < rows.length) void go(Math.floor(index / size));
  }

  async function go(to: number) {
    requested = to;
    await tick();
    if (!top?.isConnected) return;
    top.focus({ preventScroll: true });
    if (top.getBoundingClientRect().top < 60) top.scrollIntoView?.({ block: 'start' });
  }
</script>

<div
  bind:this={top}
  tabindex="-1"
  class="scroll-mt-16 outline-none"
  role="group"
  aria-label={label}
>
  {@render children(rows.slice(start, start + size))}
  {#if last > 0}
    <div
      class="text-muted-foreground flex flex-wrap items-center justify-end gap-2 border-t px-3 py-2 text-xs"
    >
      <span class="me-auto tabular-nums" role="status">
        {`${start + 1}–${Math.min(start + size, rows.length)} of ${rows.length} ${label}`}
      </span>
      <Button
        variant="outline"
        size="icon-sm"
        class="max-sm:size-11"
        aria-label={`Previous ${label}`}
        disabled={page === 0}
        onclick={() => go(page - 1)}
      >
        <ChevronLeft class="rtl:rotate-180" aria-hidden="true" />
      </Button>
      <Button
        variant="outline"
        size="icon-sm"
        class="max-sm:size-11"
        aria-label={`Next ${label}`}
        disabled={page === last}
        onclick={() => go(page + 1)}
      >
        <ChevronRight class="rtl:rotate-180" aria-hidden="true" />
      </Button>
    </div>
  {/if}
</div>
