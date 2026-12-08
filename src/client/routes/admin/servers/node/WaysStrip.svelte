<script lang="ts">
  /**
   * The ways in, in one row (lib/nodeOverview.ts `waysStrip`): Direct, Load
   * balancer, CDN and Exit, each with a dot, its value and one line under it.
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

  const DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
  const WORD: Record<UiTone, string> = {
    ok: 'working',
    warn: 'a warning',
    bad: 'not working',
    info: 'in progress',
    muted: 'not in use',
  };
</script>

<ul
  class="bg-border/70 grid list-none gap-px overflow-hidden rounded-xl border p-0 sm:grid-cols-2 lg:grid-cols-4"
  aria-label="Ways in"
  data-testid="ways-strip"
>
  {#each cells as c (c.key)}
    {@const href = hrefOf?.(c) ?? null}
    <li class="bg-card flex min-w-0 flex-col gap-[3px] px-4 py-[11px]" data-testid={`way-${c.key}`}>
      <span class="text-muted-foreground text-[11.5px] font-bold tracking-[0.06em] uppercase">
        {c.title}
      </span>
      <span class="flex min-w-0 items-center gap-[7px] text-[13.5px] font-semibold">
        <span class={cn('size-2 shrink-0 rounded-full', DOT[c.tone])} aria-hidden="true"></span>
        <span class="sr-only">{WORD[c.tone]}:</span>
        {#if href}
          <Link
            {href}
            class={cn('min-w-0 truncate hover:underline', c.mono && 'font-mono text-[12.5px]')}
          >
            {c.value}
          </Link>
        {:else}
          <span class={cn('min-w-0 truncate', c.mono && 'font-mono text-[12.5px]')} title={c.value}>
            {c.value}
          </span>
        {/if}
      </span>
      <span class="text-muted-foreground truncate text-xs" title={c.sub}>{c.sub}</span>
    </li>
  {/each}
</ul>
