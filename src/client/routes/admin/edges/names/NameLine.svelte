<script lang="ts">
  /**
   * One name on the SNIs page, on one line: the name (a button that opens its
   * sheet), one status word with its dot, then the country chips and the
   * off-network chip. Nothing longer: the sheet holds the rest.
   *
   * Props:
   *   name        the SNI
   *   status      { word, dot } (Preferred and Usable), or
   *   reason      the one-word reason (Not usable)
   *   chips       country chips (lib/sniPageWords.ts countryChips)
   *   offNetwork  the off-network chip's words, or null
   *   list        the list's label, shown small after the name
   *   onOpen      open the sheet
   */
  import { cn } from '@client/lib/utils';
  import StatusDot from '../simple/StatusDot.svelte';
  import type { Chip, Status } from './lib/sniPageWords';

  interface Props {
    name: string;
    status?: Status | null;
    reason?: string | null;
    chips?: readonly Chip[];
    offNetwork?: string | null;
    list?: string | null;
    onOpen: () => void;
  }
  let {
    name,
    status = null,
    reason = null,
    chips = [],
    offNetwork = null,
    list = null,
    onOpen,
  }: Props = $props();

  const TONE: Record<Chip['tone'], string> = {
    works: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300',
    blocked: 'border-destructive/40 bg-destructive/10 text-destructive',
    suspect: 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300',
  };
  const MARK: Record<Chip['tone'], string> = { works: '✓', blocked: '✕', suspect: '?' };
</script>

<div class="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1">
  <button
    type="button"
    class="hover:text-primary focus-visible:ring-ring/50 min-w-0 truncate rounded-sm text-start font-mono text-sm underline-offset-4 outline-none hover:underline focus-visible:ring-3"
    onclick={onOpen}
    aria-haspopup="dialog"
  >
    {name}
  </button>
  {#if list}
    <span class="text-muted-foreground hidden text-xs sm:inline">{list}</span>
  {/if}
  {#if status}
    <span class="text-muted-foreground inline-flex items-center gap-1.5 text-xs">
      <StatusDot dot={status.dot} />{status.word}
    </span>
  {:else if reason}
    <span class="text-muted-foreground text-xs">{reason}</span>
  {/if}
  {#if chips.length > 0 || offNetwork}
    <span class="flex flex-wrap items-center gap-1">
      {#each chips as c (c.cc)}
        <span
          class={cn('rounded border px-1.5 text-[11px] leading-5 font-medium', TONE[c.tone])}
          title={c.label}
        >
          <span aria-hidden="true">{c.cc} {MARK[c.tone]}</span>
          <span class="sr-only">{c.label}</span>
        </span>
      {/each}
      {#if offNetwork}
        <span
          class="rounded border border-amber-500/40 bg-amber-500/10 px-1.5 text-[11px] leading-5 text-amber-800 dark:text-amber-300"
        >
          {offNetwork}
        </span>
      {/if}
    </span>
  {/if}
</div>
