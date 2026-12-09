<script lang="ts">
  /**
   * One verdict in a checks table: a coloured dot and a short word in mono
   * ("works", "blocked"), or "not checked" in grey when there is none. The
   * node page's Checks table and the Run step's country table both use it.
   *
   * Props: verdict ({ tone, word } | null), title? (a tooltip),
   *        dotOnPhone? (below the small breakpoint only the dot shows; the word stays for screen readers)
   */
  import { cn } from '@client/lib/utils';
  import type { UiTone } from './parts';

  let {
    verdict,
    title,
    dotOnPhone = false,
  }: {
    verdict: { tone: UiTone; word: string } | null | undefined;
    title?: string;
    dotOnPhone?: boolean;
  } = $props();

  const TONE_TEXT: Record<UiTone, string> = {
    ok: 'text-foreground',
    warn: 'text-warning',
    bad: 'text-destructive',
    info: 'text-info',
    muted: 'text-muted-foreground',
  };
  const TONE_DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
</script>

{#if verdict}
  <span
    class={cn(
      'inline-flex items-center gap-1.5 font-mono text-[12.5px] font-medium whitespace-nowrap',
      TONE_TEXT[verdict.tone],
    )}
    {title}
  >
    <span class={cn('size-2 shrink-0 rounded-full', TONE_DOT[verdict.tone])} aria-hidden="true"
    ></span><span class={cn(dotOnPhone && 'max-sm:sr-only')}>{verdict.word}</span>
  </span>
{:else}
  <span
    class="text-muted-foreground inline-flex items-center gap-1.5 font-mono text-[12.5px] whitespace-nowrap"
    {title}
  >
    <span class="bg-muted-status size-2 shrink-0 rounded-full" aria-hidden="true"></span><span
      class={cn(dotOnPhone && 'max-sm:sr-only')}
    >
      not checked
    </span>
  </span>
{/if}
