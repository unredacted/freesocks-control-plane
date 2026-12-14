<script lang="ts">
  /**
   * The fleet in a few dots and words, for the top bar: one dot per node (up
   * to 12, worst last so a problem sits by its words), then "1 problem" in the
   * problem's colour, or "All working". With `href` it is a link to the list.
   *
   * Props:
   *   tones: UiTone[]        one per node (ok / warn / bad; info and muted count as not checked)
   *   words?: { label, tone }  what it says instead of counting the dots (the Servers
   *                          top bar passes the Action needed count, so the chip
   *                          and the Overview say the same number)
   *   href?: string
   *   class?: string
   */
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import { fleetWords, type UiTone } from './parts';

  interface Props {
    tones: readonly UiTone[];
    words?: { label: string; tone: UiTone };
    compactCount?: number;
    href?: string;
    class?: string;
  }
  let { tones, words: given, compactCount, href, class: className }: Props = $props();

  const MAX = 12;
  const RANK: Record<UiTone, number> = { muted: 0, info: 1, ok: 2, warn: 3, bad: 4 };
  const counts = $derived({
    ok: tones.filter((t) => t === 'ok').length,
    warn: tones.filter((t) => t === 'warn').length,
    bad: tones.filter((t) => t === 'bad').length,
    unknown: tones.filter((t) => t === 'info' || t === 'muted').length,
  });
  const words = $derived(given ?? fleetWords(counts));
  // The worst MAX, drawn best first: a problem's dot sits next to its words.
  const shown = $derived(
    [...tones]
      .sort((a, b) => RANK[b] - RANK[a])
      .slice(0, MAX)
      .reverse(),
  );
  const DOT: Record<UiTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-muted-status',
    muted: 'bg-muted-status',
  };
  const TEXT: Record<UiTone, string> = {
    ok: 'text-foreground',
    warn: 'text-warning',
    bad: 'text-destructive',
    info: 'text-muted-foreground',
    muted: 'text-muted-foreground',
  };
  const look = $derived(
    cn(
      'inline-flex items-center gap-2 rounded-lg border px-2.5 py-[5px] text-[12.5px] font-semibold whitespace-nowrap',
      TEXT[words.tone],
      href && 'hover:bg-accent focus-visible:ring-ring/50 outline-none focus-visible:ring-3',
      className,
    ),
  );
</script>

{#snippet inner()}
  {#if shown.length > 0}
    <span
      class={cn('flex gap-[3px]', compactCount !== undefined && 'max-sm:hidden')}
      aria-hidden="true"
    >
      {#each shown as t, i (i)}<i class={cn('size-1.5 rounded-full', DOT[t])}></i>{/each}
    </span>
  {/if}
  {#if compactCount !== undefined}
    <span class="flex items-center gap-1 sm:hidden" title={words.label}>
      <i class="size-2 rounded-full bg-current"></i>
      {#if compactCount > 0}{compactCount}{:else}<span
          class="max-w-14 text-center whitespace-normal text-xs"
        >
          {words.label}
        </span>{/if}
    </span>
  {/if}
  <span class={compactCount !== undefined ? 'hidden sm:inline' : undefined}>{words.label}</span>
{/snippet}

{#if href}
  <Link {href} class={look} data-slot="fleet-chip" aria-label={`Fleet: ${words.label}`}>
    {@render inner()}
  </Link>
{:else}
  <span class={look} data-slot="fleet-chip" role="status" aria-label={`Fleet: ${words.label}`}>
    {@render inner()}
  </span>
{/if}
