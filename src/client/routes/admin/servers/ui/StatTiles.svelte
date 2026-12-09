<script lang="ts" module>
  export interface Stat {
    /** "Online now", "Traffic today", "Keys on this node" */
    label: string;
    /** The big number, already formatted ("2,031", "412"); null draws a dash. */
    value: string | number | null;
    /** A unit after it, smaller ("GB", "of 9"). */
    unit?: string;
    /** One muted line under it ("peak 388 at 19:00"). */
    sub?: string;
  }
</script>

<script lang="ts">
  /**
   * Up to four numbers side by side, each with its name above, an optional
   * unit and one line under it. A number not known yet shows a dash, never 0.
   *
   * Props:
   *   stats: Stat[]
   *   class?: string
   */
  import { cn } from '@client/lib/utils';

  interface Props {
    stats: readonly Stat[];
    class?: string;
  }
  let { stats, class: className }: Props = $props();
</script>

<dl
  data-slot="stat-tiles"
  class={cn('m-0 grid', className)}
  style:grid-template-columns={`repeat(${Math.max(1, stats.length)}, minmax(0, 1fr))`}
>
  {#each stats as s (s.label)}
    <div class="px-4 pt-1 pb-3.5 sm:px-[18px]">
      <dt class="text-muted-foreground text-xs">{s.label}</dt>
      <dd class="m-0">
        <span
          class="font-display mt-0.5 block text-[22px] leading-tight font-bold tabular-nums sm:text-[26px]"
        >
          {s.value === null
            ? '–'
            : typeof s.value === 'number'
              ? s.value.toLocaleString('en')
              : s.value}
          {#if s.unit && s.value !== null}
            <small class="text-muted-foreground ms-1 font-sans text-[13px] font-medium">
              {s.unit}
            </small>
          {/if}
        </span>
        {#if s.sub}<span class="text-muted-foreground block text-xs">{s.sub}</span>{/if}
      </dd>
    </div>
  {/each}
</dl>
