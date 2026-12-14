<script lang="ts">
  /**
   * The closed "Advanced" part of a form: the fields most operators never
   * touch. Its button says how many of them differ from their defaults
   * ("Advanced (2 changed)"), so a change hidden in it is never a surprise.
   *
   * Props:
   *   changed?: number          fields under it that differ from their defaults (see changedCount)
   *   label?: string            default "Advanced"
   *   hint?: string | null      what is inside, after the label ("slug, location, priority")
   *   open?: boolean            (bindable) shown
   *   children: Snippet         the fields
   *   class?: string
   */
  import type { Snippet } from 'svelte';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import * as Collapsible from '@client/components/ui/collapsible';
  import { cn } from '@client/lib/utils';
  import { advancedFoldLabel } from './parts';

  interface Props {
    changed?: number;
    label?: string;
    hint?: string | null;
    open?: boolean;
    children: Snippet;
    class?: string;
  }
  let {
    changed = 0,
    label = 'Advanced',
    hint = null,
    open = $bindable(false),
    children,
    class: className,
  }: Props = $props();
</script>

<Collapsible.Root bind:open class={cn('rounded-lg border border-dashed', className)}>
  <Collapsible.Trigger
    data-slot="advanced-fold-trigger"
    class="group text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 flex min-h-10 w-full items-center gap-2 rounded-lg px-3 text-start text-sm outline-none focus-visible:ring-3"
  >
    <ChevronRight
      class="size-4 shrink-0 transition-transform group-data-[state=open]:rotate-90 rtl:rotate-180 rtl:group-data-[state=open]:rotate-90"
      aria-hidden="true"
    />
    <span class={cn(changed > 0 && 'text-foreground font-medium')}>
      {advancedFoldLabel(label, changed)}
    </span>
    {#if hint}<span class="min-w-0 [overflow-wrap:anywhere]">{hint}</span>{/if}
  </Collapsible.Trigger>
  <Collapsible.Content class="space-y-4 border-t border-dashed px-3 pt-3 pb-4">
    {@render children()}
  </Collapsible.Content>
</Collapsible.Root>
