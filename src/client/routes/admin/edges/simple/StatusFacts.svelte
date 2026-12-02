<script lang="ts">
  /**
   * A status's facts (statusWords.ts), one per line at a readable size: a
   * small muted label and its sentence beside it (stacked on a phone).
   *
   * Props:
   *   facts: StatusFact[]
   *   class?: string    on the list
   */
  import { cn } from '@client/lib/utils';
  import type { StatusFact } from './statusWords';

  interface Props {
    facts: StatusFact[];
    class?: string;
  }
  let { facts, class: className }: Props = $props();
</script>

{#if facts.length > 0}
  <dl
    class={cn(
      'grid grid-cols-1 gap-y-1.5 text-sm sm:grid-cols-[max-content_1fr] sm:gap-x-4 sm:gap-y-1',
      className,
    )}
  >
    {#each facts as f (f.label)}
      <dt class="text-muted-foreground text-xs sm:pt-0.5">{f.label}</dt>
      <dd class="-mt-1 sm:mt-0">{f.text}</dd>
    {/each}
  </dl>
{/if}
