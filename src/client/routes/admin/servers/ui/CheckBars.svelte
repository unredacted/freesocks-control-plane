<script lang="ts">
  /**
   * The last 24 hours of checks as 48 half-hour bars, oldest at the left:
   * green passed, amber failed on some networks, red failed, a short grey bar
   * where no check ran. Feed it the states (fitBars pads a short history at the
   * old end) or raw results through `bucketChecks` in parts.ts.
   *
   * A screen reader hears one sentence ("Last 24 hours: 46 passed, 2 failed on
   * some networks."); each bar says its age and state on hover.
   *
   * Props:
   *   states: CheckState[]   'ok' | 'warn' | 'bad' | 'none', oldest first
   *   count?: number         how many bars (default 48); they always span 24 hours, so
   *                          24 bars are hourly and each bar's hover age follows
   *   height?: number        in px (default 22; 16 inside a table cell, 34 in a detail card)
   *   axis?: boolean | string[]   labels under the bars: true = "24 h ago", "12 h", "now"
   *   label?: string         the summary's lead (default "Last 24 hours")
   *   class?: string
   */
  import { cn } from '@client/lib/utils';
  import { BAR_COUNT, BAR_SPAN_MS, barsSummary, barTitle, fitBars, type CheckState } from './parts';

  interface Props {
    states: readonly CheckState[];
    count?: number;
    height?: number;
    axis?: boolean | string[];
    label?: string;
    class?: string;
  }
  let {
    states,
    count = BAR_COUNT,
    height = 22,
    axis = false,
    label = 'Last 24 hours',
    class: className,
  }: Props = $props();

  const bars = $derived(fitBars(states, count));
  /** One bar's span: the 24 hours shared out over the bars drawn. */
  const spanMs = $derived((BAR_COUNT * BAR_SPAN_MS) / bars.length);
  const summary = $derived(barsSummary(bars, label));
  const labels = $derived(axis === true ? ['24 h ago', '12 h', 'now'] : axis || []);
  const LOOK: Record<CheckState, string> = {
    ok: 'bg-success h-full opacity-85',
    warn: 'bg-warning h-full',
    bad: 'bg-destructive h-full',
    none: 'bg-muted-status h-[35%] opacity-60',
  };
</script>

<div data-slot="check-bars" class={cn('min-w-0', className)}>
  <div
    class="flex items-end gap-[2px]"
    style:height={`${height}px`}
    role="img"
    aria-label={summary}
  >
    {#each bars as state, i (i)}
      <i
        class={cn('min-w-[2px] flex-1 rounded-[1.5px]', LOOK[state])}
        data-state={state}
        title={barTitle(i, bars.length, state, spanMs)}
      ></i>
    {/each}
  </div>
  {#if labels.length > 0}
    <div
      class="text-muted-foreground/80 mt-1 flex justify-between font-mono text-[11px]"
      aria-hidden="true"
    >
      {#each labels as l (l)}<span>{l}</span>{/each}
    </div>
  {/if}
</div>
