<script lang="ts">
  /**
   * A node's load as three short steps: one lit is low, two medium, all three
   * high (then amber). No reading: three unlit steps. Says "Load low" (etc.)
   * to a screen reader and on hover.
   *
   * Props:
   *   level?: LoadLevel      0 not known, 1 low, 2 medium, 3 high
   *   fraction?: number | null    or a share from 0 to 1 (loadLevel in parts.ts)
   *   class?: string
   */
  import { cn } from '@client/lib/utils';
  import { LOAD_WORDS, loadLevel, type LoadLevel } from './parts';

  interface Props {
    level?: LoadLevel;
    fraction?: number | null;
    class?: string;
  }
  let { level, fraction, class: className }: Props = $props();

  const lit = $derived<LoadLevel>(level ?? loadLevel(fraction));
  const word = $derived(LOAD_WORDS[lit]);
</script>

<span
  data-slot="load-meter"
  data-level={lit}
  class={cn('inline-flex gap-[2px] align-middle', className)}
  role="img"
  aria-label={word}
  title={word}
>
  {#each [1, 2, 3] as step (step)}
    <i
      class={cn(
        'h-1 w-3 rounded-full',
        step > lit ? 'bg-muted-status' : lit === 3 ? 'bg-warning' : 'bg-primary',
      )}
    ></i>
  {/each}
</span>
