<script lang="ts">
  /**
   * The head of a Servers card: an icon tile, the card's name in small
   * capitals, an optional count and, at the right, a short status or a small
   * button. The name is a real heading (`level`, default h2) so a screen
   * reader can jump between cards.
   *
   * Props:
   *   label: string              "Action needed", "Checks", "The machine"
   *   icon?: Component           a lucide icon for the tile (no tile without it)
   *   count?: number | null      shown beside the label
   *   countTone?: 'muted' | 'warn' | 'bad'
   *   level?: 2 | 3 | 4          the heading level
   *   id?: string                the heading's id (for aria-labelledby on the card)
   *   right?: Snippet            right-hand slot: "2 min ago", a link, a small button
   *   class?: string
   */
  import type { Component, Snippet } from 'svelte';
  import { cn } from '@client/lib/utils';
  import CountBadge from './CountBadge.svelte';

  interface Props {
    label: string;
    icon?: Component<{ class?: string; 'aria-hidden'?: 'true' }>;
    count?: number | null;
    countTone?: 'muted' | 'warn' | 'bad';
    level?: 2 | 3 | 4;
    id?: string;
    right?: Snippet;
    class?: string;
  }
  let {
    label,
    icon: Icon,
    count = null,
    countTone = 'muted',
    level = 2,
    id,
    right,
    class: className,
  }: Props = $props();
</script>

<div
  data-slot="card-head"
  class={cn('flex min-h-[50px] flex-wrap items-center gap-2.5 px-4 py-3 sm:px-[18px]', className)}
>
  {#if Icon}
    <span
      class="bg-muted text-muted-foreground grid size-[26px] shrink-0 place-items-center rounded-[7px]"
      aria-hidden="true"
    >
      <Icon class="size-3.5" aria-hidden="true" />
    </span>
  {/if}
  <svelte:element
    this={`h${level}`}
    {id}
    class="text-muted-foreground m-0 min-w-0 [overflow-wrap:anywhere] font-sans text-[11.5px] font-bold tracking-[0.07em] uppercase"
  >
    {label}
  </svelte:element>
  {#if count !== null && count !== undefined}<CountBadge {count} tone={countTone} />{/if}
  {#if right}
    <div
      class="text-muted-foreground ms-auto flex min-w-0 max-w-full flex-wrap items-center gap-2 text-[12.5px]"
    >
      {@render right()}
    </div>
  {/if}
</div>
