<script lang="ts">
  /**
   * A small count in a soft lozenge: beside a card's label, a tab's name or a
   * filter chip. `warn` / `bad` colour it when the count is of problems.
   *
   * Props:
   *   count: number
   *   tone?: 'muted' | 'warn' | 'bad'
   *   label?: string     what is counted, for a screen reader ("1 problem")
   *   class?: string
   */
  import { cn } from '@client/lib/utils';

  interface Props {
    count: number;
    tone?: 'muted' | 'warn' | 'bad';
    label?: string;
    class?: string;
  }
  let { count, tone = 'muted', label, class: className }: Props = $props();

  const LOOK = {
    muted: 'bg-muted text-muted-foreground',
    warn: 'bg-warning-soft text-warning',
    bad: 'bg-destructive/15 text-destructive',
  } as const;
</script>

<span
  data-slot="count-badge"
  class={cn(
    'inline-block rounded-full px-1.5 font-mono text-[11px] leading-[17px] font-semibold tabular-nums',
    LOOK[tone],
    className,
  )}
  aria-label={label}
>
  {count.toLocaleString('en')}
</span>
