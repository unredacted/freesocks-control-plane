<script lang="ts">
  /**
   * The day over a run of TimelineRows: "Today", "Monday", "3 December".
   *
   * Props:
   *   label: string
   *   class?: string
   */
  import { cn } from '@client/lib/utils';

  let { label, class: className }: { label: string; class?: string } = $props();
</script>

<div
  data-slot="timeline-day"
  class={cn(
    'text-muted-foreground/80 border-border/70 border-t px-4 pt-2.5 pb-1 text-[11.5px] font-bold tracking-[0.06em] uppercase first:border-t-0 sm:px-[18px]',
    className,
  )}
>
  {label}
</div>
