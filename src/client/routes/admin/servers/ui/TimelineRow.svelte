<script lang="ts">
  /**
   * One line of a node's history: its time, a dot in the event's tone, what
   * happened and who did it ("FCP", "admin · Sam", "Node role"). With
   * `onclick` the whole line is a button that opens the event's details.
   * Group lines under a TimelineDay.
   *
   * Props:
   *   time: string           "09:40", or a weekday for older lines ("Mon")
   *   timeTitle?: string     the time in full, on hover ("Yesterday, 09:40")
   *   tone?: UiTone          the dot (default ok)
   *   by?: string | null     who or what did it
   *   onclick?: () => void   open the details
   *   children: Snippet      what happened (a bold title and a muted fact)
   *   class?: string
   */
  import type { Snippet } from 'svelte';
  import { cn } from '@client/lib/utils';
  import type { UiTone } from './parts';

  interface Props {
    time: string;
    timeTitle?: string | null;
    tone?: UiTone;
    by?: string | null;
    onclick?: () => void;
    children: Snippet;
    class?: string;
  }
  let {
    time,
    timeTitle = null,
    tone = 'ok',
    by = null,
    onclick,
    children,
    class: className,
  }: Props = $props();

  const DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
  const look = $derived(
    cn(
      'border-border/70 grid w-full items-baseline gap-2.5 border-t px-4 py-[9px] text-start text-[13.5px] sm:px-[18px]',
      by
        ? 'grid-cols-[44px_10px_minmax(0,1fr)] sm:grid-cols-[52px_12px_minmax(0,1fr)_auto]'
        : 'grid-cols-[44px_10px_minmax(0,1fr)]',
      onclick &&
        'hover:bg-accent/60 focus-visible:ring-ring/50 cursor-pointer outline-none focus-visible:ring-3 focus-visible:ring-inset',
      className,
    ),
  );
</script>

{#snippet body()}
  <span
    class="text-muted-foreground/80 font-mono text-xs whitespace-nowrap tabular-nums"
    title={timeTitle ?? undefined}
  >
    {time}
  </span>
  <span class={cn('size-2 self-center rounded-full', DOT[tone])} aria-hidden="true"></span>
  <span class="min-w-0">
    {@render children()}
    {#if by}<span class="text-muted-foreground/80 block text-xs sm:hidden">{by}</span>{/if}
  </span>
  {#if by}<span class="text-muted-foreground/80 hidden text-xs whitespace-nowrap sm:block">
      {by}
    </span>{/if}
{/snippet}

{#if onclick}
  <button type="button" data-slot="timeline-row" class={look} {onclick}>{@render body()}</button>
{:else}
  <div data-slot="timeline-row" class={look}>{@render body()}</div>
{/if}
