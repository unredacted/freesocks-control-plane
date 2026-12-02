<script lang="ts">
  /**
   * A status (statusWords.ts) as a short headline that always shows, with a
   * small disclosure that opens its facts below it (StatusFacts). A status
   * with no facts is just its headline, with no control.
   *
   * Props:
   *   status: StatusWords
   *   class?: string        on the outer block
   *   headlineClass?: string   on the headline line (size and tone)
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { slide } from 'svelte/transition';
  import { cn } from '@client/lib/utils';
  import StatusFacts from './StatusFacts.svelte';
  import type { StatusWords } from './statusWords';

  interface Props {
    status: StatusWords;
    class?: string;
    headlineClass?: string;
  }
  let { status, class: className, headlineClass = 'text-sm' }: Props = $props();

  const uid = $props.id();
  let open = $state(false);
</script>

<div class={className}>
  {#if status.facts.length === 0}
    <p class={headlineClass}>{status.headline}</p>
  {:else}
    <button
      type="button"
      class={cn(
        'hover:text-foreground focus-visible:ring-ring/50 -mx-1 inline-flex min-h-11 items-center gap-1 rounded-sm px-1 text-start outline-none focus-visible:ring-3 sm:min-h-0',
        headlineClass,
      )}
      aria-expanded={open}
      aria-controls={`${uid}-facts`}
      onclick={() => (open = !open)}
    >
      <span>{status.headline}</span>
      <ChevronDown
        class={cn(
          'text-muted-foreground size-4 shrink-0 transition-transform motion-reduce:transition-none',
          open && 'rotate-180',
        )}
        aria-hidden="true"
      />
    </button>
    {#if open}
      <div id={`${uid}-facts`} class="mt-1 mb-1 border-s ps-3" transition:slide={{ duration: 160 }}>
        <StatusFacts facts={status.facts} />
      </div>
    {/if}
  {/if}
</div>
