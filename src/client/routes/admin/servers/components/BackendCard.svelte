<script lang="ts">
  /**
   * One backend in the strip above the Nodes table: a dot, its name, its type
   * and node count ("Remnawave · 6 nodes"), one line ("read 2 min ago ·
   * changes from here on"), how many of its rows wait for someone, and a
   * Details button that opens its sheet (./BackendSheet.svelte). A backend
   * that is not set up yet also offers Set up, whatever the changes switch
   * says (the setup form turns it on after one line).
   *
   * Words: ../lib/nodesPageWords.ts `backendCardWords`.
   *
   * Props:
   *   name: string
   *   words: { tone, type, line, stale }     from backendCardWords
   *   attention?: number                    its rows that wait for someone
   *   selected?: boolean                    the table shows only its nodes
   *   onDetails: () => void
   *   onAttention?: () => void              its count: the table shows only those rows
   *   onSetUp?: (() => void) | null         shown while it is not set up
   */
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import { cn } from '@client/lib/utils';
  import CountBadge from '../ui/CountBadge.svelte';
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
  class={cn(
    'bg-card relative flex min-w-0 shrink-0 snap-start flex-col gap-1.5 rounded-xl border px-3.5 py-3 max-sm:w-[82%]',
    selected && 'border-primary/60 ring-primary/20 ring-2',
  )}
  data-slot="backend-card"
  aria-label={`Backend ${name}`}
>
  <div class="flex min-w-0 items-center gap-2">
    <span class={cn('size-2 shrink-0 rounded-full', DOT[words.tone])} aria-hidden="true"></span>
    <span class="sr-only">{DOT_WORD[words.tone]}:</span>
    <h3 class="m-0 min-w-0 truncate text-[14px] font-semibold" title={name}>{name}</h3>
    {#if attention > 0}
      <button
        type="button"
        class="focus-visible:ring-ring/50 rounded-full outline-none focus-visible:ring-3"
        title="Show its nodes that need action"
        aria-label={`${attention} ${attention === 1 ? 'node needs' : 'nodes need'} action: show them`}
        onclick={onAttention}
      >
        <CountBadge count={attention} tone="warn" />
      </button>
    {/if}
    <span class="text-muted-foreground ms-auto shrink-0 text-[12.5px] whitespace-nowrap">
      {words.type}
    </span>
  </div>
  <p
    class={cn('text-muted-foreground m-0 text-[12.5px]', words.stale && 'text-warning')}
    title={words.stale
      ? 'Backends are read every ten minutes; this one has fallen behind.'
      : undefined}
  >
    {words.line}
  </p>
  <div class="mt-0.5 flex flex-wrap items-center gap-1.5">
    {#if onSetUp}
      <Button size="sm" class="h-7 px-2.5 text-xs" onclick={onSetUp}>Set up</Button>
    {/if}
    <Button
      size="sm"
      variant="ghost"
      class="text-muted-foreground hover:text-foreground h-7 px-2 text-xs"
      onclick={onDetails}
    >
      Details
      <ChevronRight class="size-3.5 rtl:rotate-180" aria-hidden="true" />
    </Button>
  </div>
</article>
