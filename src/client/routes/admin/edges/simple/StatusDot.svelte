<script lang="ts">
  /**
   * One coloured dot (green / amber / red / blue / grey), in the status tokens
   * of globals.css. Decorative: the
   * sentence next to it carries the meaning, so it is hidden from readers.
   *
   * Props: dot: Dot; class?: string
   */
  import { cn } from '@client/lib/utils';
  import type { Dot } from './runStages';

  interface Props {
    dot: Dot;
    class?: string;
  }
  let { dot, class: className }: Props = $props();

  const COLOR: Record<Dot, string> = {
    green: 'bg-success-solid',
    amber: 'bg-warning-solid',
    red: 'bg-destructive',
    blue: 'bg-info-solid',
    grey: 'bg-muted-status',
  };
</script>

<span
  class={cn('inline-block size-2.5 shrink-0 rounded-full', COLOR[dot], className)}
  aria-hidden="true"
></span>
