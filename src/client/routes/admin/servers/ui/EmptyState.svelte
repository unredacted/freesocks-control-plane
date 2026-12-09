<script lang="ts">
  /**
   * What a page shows when it has nothing yet: one sentence for what is
   * missing, one for what having it unlocks, and one button.
   *
   * Props:
   *   title: string                         what is missing ("No backend yet")
   *   body?: string | null                  what it unlocks ("Add one and FCP gives out keys from its nodes.")
   *   action?: { label: string; href?: string; onclick?: () => void; disabled?: boolean } | null
   *   icon?: Component | null               a lucide icon above the title
   *   class?: string
   */
  import type { Component } from 'svelte';
  import Link from '@client/components/Link.svelte';
  import { Button, buttonVariants } from '@client/components/ui/button';
  import { cn } from '@client/lib/utils';

  interface Props {
    title: string;
    body?: string | null;
    action?: { label: string; href?: string; onclick?: () => void; disabled?: boolean } | null;
    icon?: Component | null;
    class?: string;
  }
  let { title, body = null, action = null, icon: Icon = null, class: className }: Props = $props();
</script>

<div
  data-slot="empty-state"
  class={cn(
    'flex flex-col items-center gap-2 rounded-xl border border-dashed px-4 py-9 text-center',
    className,
  )}
>
  {#if Icon}
    <span
      class="bg-muted text-muted-foreground mb-1 grid size-10 place-items-center rounded-[10px]"
      aria-hidden="true"
    >
      <Icon class="size-5" aria-hidden="true" />
    </span>
  {/if}
  <p class="font-display m-0 text-base font-bold">{title}</p>
  {#if body}<p class="text-muted-foreground m-0 max-w-prose text-sm">{body}</p>{/if}
  {#if action}
    {#if action.href && !action.disabled}
      <Link href={action.href} class={cn(buttonVariants(), 'mt-2')}>{action.label}</Link>
    {:else}
      <Button class="mt-2" onclick={action.onclick} disabled={action.disabled}>
        {action.label}
      </Button>
    {/if}
  {/if}
</div>
