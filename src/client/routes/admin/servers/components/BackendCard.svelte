<script lang="ts">
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import { cn } from '@client/lib/utils';
  import type { UiTone } from '../ui/parts';

  interface Props {
    name: string;
    words: { tone: UiTone; type: string; line: string; stale: boolean };
    attention?: number;
    selected?: boolean;
    onDetails: () => void;
    onAttention?: () => void;
    onSetUp?: (() => void) | null;
  }
  let {
    name,
    words,
    attention = 0,
    selected = false,
    onDetails,
    onAttention,
    onSetUp = null,
  }: Props = $props();

  const DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
  const DOT_WORD: Record<UiTone, string> = {
    ok: 'working',
    warn: 'needs a look',
    bad: 'has a problem',
    info: 'busy',
    muted: 'not in use',
  };
</script>

<article
  data-slot="backend-card"
  aria-label={`Backend ${name}`}
  class={cn(
    'flex flex-wrap items-center gap-x-3 gap-y-1 border-t px-3 py-2 sm:px-4',
    selected && 'bg-primary/5',
  )}
>
  <div class="flex min-w-0 flex-1 basis-48 max-sm:basis-full items-start gap-2">
    <span class={cn('mt-1.5 size-2 shrink-0 rounded-full', DOT[words.tone])} aria-hidden="true"
    ></span>
    <div class="min-w-0">
      <div class="flex flex-wrap items-baseline gap-x-2">
        <h3 class="text-sm font-semibold [overflow-wrap:anywhere]">
          {name}<span class="sr-only"> {DOT_WORD[words.tone]}</span>
        </h3>
        <span class="text-muted-foreground text-xs">{words.type}</span>
      </div>
      <p class={cn('text-muted-foreground text-xs', words.stale && 'text-warning')}>{words.line}</p>
    </div>
  </div>
  {#if attention > 0}
    <Button
      variant="ghost"
      size="sm"
      class="text-warning text-xs"
      onclick={onAttention}
      aria-label={`Show ${attention} ${attention === 1 ? 'node' : 'nodes'} needing action on ${name}`}
    >
      {attention} need{attention === 1 ? 's' : ''} action
    </Button>
  {/if}
  {#if onSetUp}
    <Button variant="outline" size="sm" onclick={onSetUp}>Continue setup</Button>
  {/if}
  <Button
    size="sm"
    variant="ghost"
    class="ms-auto"
    aria-label={`Details for ${name}`}
    onclick={onDetails}
  >
    Details <ChevronRight class="size-3.5 rtl:rotate-180" aria-hidden="true" />
  </Button>
</article>
