<script lang="ts">
  /**
   * A Servers card: the band surface, a hairline, 12px corners. Give it a
   * `label` and it draws its own CardHead; rows inside separate with a top
   * hairline (KvRow, ProblemRow, TimelineRow do this themselves); `foot` is a
   * muted last line ("All activity", a note).
   *
   * Props:
   *   label?: string                 the head's name (no head without it)
   *   icon?, count?, countTone?, level?, right?    passed to CardHead
   *   foot?: Snippet                 the muted last line
   *   children?: Snippet
   *   class?: string
   */
  import type { Component, Snippet } from 'svelte';
  import { cn } from '@client/lib/utils';
  import CardHead from './CardHead.svelte';

  interface Props {
    label?: string;
    icon?: Component<{ class?: string; 'aria-hidden'?: 'true' }>;
    count?: number | null;
    countTone?: 'muted' | 'warn' | 'bad';
    level?: 2 | 3 | 4;
    right?: Snippet;
    foot?: Snippet;
    children?: Snippet;
    class?: string;
  }
  let {
    label,
    icon,
    count = null,
    countTone,
    level,
    right,
    foot,
    children,
    class: className,
  }: Props = $props();

  const uid = $props.id();
</script>

<section
  data-slot="ui-card"
  class={cn('bg-card text-card-foreground overflow-hidden rounded-xl border', className)}
  aria-labelledby={label ? `${uid}-head` : undefined}
>
  {#if label}
    <CardHead id={`${uid}-head`} {label} {icon} {count} {countTone} {level} {right} />
  {/if}
  {@render children?.()}
  {#if foot}
    <div
      class="text-muted-foreground border-border/70 border-t px-4 py-2.5 text-[12.5px] sm:px-[18px]"
    >
      {@render foot()}
    </div>
  {/if}
</section>
