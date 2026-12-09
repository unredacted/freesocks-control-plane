<script lang="ts">
  /**
   * One fact in a card: a muted name, its value, and an optional right-hand
   * part (a count, a copy button, a chevron). Rows stack with a hairline
   * between them, so a card of KvRows reads as a short table.
   *
   * Props:
   *   label: string           "CPU", "Address", "Set up by"
   *   icon?: Component        a small muted icon before the name
   *   keyWidth?: string       the name column (CSS length, default 120px; 96px in a side panel)
   *   strong?: boolean        the name is the point of the row (a mode): full colour, semibold
   *   hint?: string | null    one faint line under the name ("WebSocket through the CDN")
   *   right?: Snippet
   *   children?: Snippet      the value (none: the name takes the row, `right` ends it)
   *   class?: string
   */
  import type { Component, Snippet } from 'svelte';
  import { cn } from '@client/lib/utils';

  interface Props {
    label: string;
    icon?: Component<{ class?: string; 'aria-hidden'?: 'true' }>;
    keyWidth?: string;
    strong?: boolean;
    hint?: string | null;
    right?: Snippet;
    children?: Snippet;
    class?: string;
  }
  let {
    label,
    icon: Icon,
    keyWidth = '120px',
    strong = false,
    hint = null,
    right,
    children,
    class: className,
  }: Props = $props();

  const columns = $derived(
    [
      Icon ? '26px' : null,
      children ? keyWidth : 'minmax(0,1fr)',
      children ? 'minmax(0,1fr)' : null,
      right ? 'auto' : null,
    ]
      .filter(Boolean)
      .join(' '),
  );
</script>

<div
  data-slot="kv-row"
  class={cn(
    'border-border/70 grid items-center gap-2.5 border-t px-4 py-[9px] text-[13.5px] sm:px-[18px]',
    className,
  )}
  style:grid-template-columns={columns}
>
  {#if Icon}
    <span class="text-muted-foreground/80 grid place-items-center" aria-hidden="true">
      <Icon class="size-4" aria-hidden="true" />
    </span>
  {/if}
  <span class={cn('min-w-0', strong ? 'text-foreground font-semibold' : 'text-muted-foreground')}>
    {label}
    {#if hint}<span class="text-muted-foreground/80 block text-xs font-normal">{hint}</span>{/if}
  </span>
  {#if children}<span class="min-w-0">{@render children()}</span>{/if}
  {#if right}<span class="text-muted-foreground flex items-center gap-2">
      {@render right()}
    </span>{/if}
</div>
