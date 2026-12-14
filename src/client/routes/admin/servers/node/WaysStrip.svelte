<script lang="ts">
  /**
   * The ways in, in one row (lib/nodeOverview.ts `waysStrip`): Direct, Load
   * balancer, CDN and Exit, each with a dot (the Ways in tab's colours: in use
   * and reachable green, some blocked amber, none in use grey), its value and
   * one line under it.
   * On a phone the row becomes a stack. A cell with `href` links to where it
   * is changed (Ways in).
   *
   * Props: cells (WayCell[]), hrefOf?: (cell) => string | null
   */
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import type { WayCell } from '../lib/nodeOverview';
  import type { UiTone } from '../ui/parts';

  interface Props {
    cells: readonly WayCell[];
    hrefOf?: (cell: WayCell) => string | null;
  }
  let { cells, hrefOf }: Props = $props();

  // Omit unused address types, keeping unread or spare addresses visible.
  const visible = $derived(cells.filter((c) => !c.unused));
  const DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
</script>

{#if visible.length}
  <ul
    class="bg-border/70 grid list-none gap-px overflow-hidden rounded-xl border p-0 sm:grid-cols-[repeat(auto-fit,minmax(200px,1fr))]"
    aria-label="Ways in"
    data-testid="ways-strip"
  >
    {#each visible as c (c.key)}
      {@const href = hrefOf?.(c) ?? null}
      <li
        class="bg-popover flex min-w-0 flex-col gap-[3px] px-4 py-[11px]"
        data-testid={`way-${c.key}`}
      >
        <span class="text-muted-foreground text-[11.5px] font-bold tracking-[0.06em] uppercase">
          {c.title}
        </span>
        <span class="flex min-w-0 items-center gap-[7px] text-[13.5px] font-semibold">
          <span class={cn('size-2 shrink-0 rounded-full', DOT[c.tone])} aria-hidden="true"></span>
          <span class:sr-only={c.tone !== 'bad' && c.tone !== 'warn'}>{c.state}:</span>
          {#if href}
            <Link
              {href}
              class={cn(
                'text-primary min-w-0 [overflow-wrap:anywhere] hover:underline max-sm:inline-flex max-sm:min-h-11 max-sm:items-center',
                c.mono && 'font-mono text-[12.5px]',
              )}
            >
              {c.value}
            </Link>
          {:else}
            <span
              class={cn('min-w-0 truncate', c.mono && 'font-mono text-[12.5px]')}
              title={c.value}
            >
              {c.value}
            </span>
          {/if}
        </span>
        <span class="text-muted-foreground text-xs [overflow-wrap:anywhere]" title={c.sub}>
          {c.sub}
        </span>
      </li>
    {/each}
  </ul>
{/if}
