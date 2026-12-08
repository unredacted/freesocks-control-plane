<script lang="ts">
  /**
   * The Ways in diagram (lib/waysWords.ts): the checked countries on top, every
   * way in under them, the node at the bottom. A line from a country to a way in
   * is coloured by what that country sees of it; the open way in's lines are
   * drawn full, the others faint. With one country picked ("Seen from") only its
   * lines are drawn and each box is edged in its colour.
   *
   * The boxes are real buttons laid over an SVG of the lines (the SVG stretches
   * to the width, its strokes do not), so a way in opens with a click or a key.
   * Under 640 px the diagram becomes a list of the same ways in, one row each.
   *
   * Props:
   *   entries: WayEntry[]          in the order shown (orderEntries)
   *   countries: string[]          the checked countries, ISO codes
   *   selected: string | null      the open way in's id
   *   seen: string | null          the picked country (null: every country)
   *   node: { name, country }      the node's box
   *   onSelect: (id) => void
   *   onSeen: (country | null) => void
   */
  import { cn } from '@client/lib/utils';
  import { countryName } from '@client/lib/countries';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Flag from '../ui/Flag.svelte';
  import {
    curve,
    entryTone,
    LEGEND,
    spread,
    WAYS_WORDS,
    type WayEntry,
    type WayTone,
  } from '../lib/waysWords';

  interface Props {
    entries: readonly WayEntry[];
    countries: readonly string[];
    selected: string | null;
    seen: string | null;
    node: { name: string; country: string | null };
    onSelect: (id: string) => void;
    onSeen: (country: string | null) => void;
  }
  let { entries, countries, selected, seen, node, onSelect, onSeen }: Props = $props();

  const STROKE: Record<WayTone, string> = {
    ok: 'stroke-success',
    warn: 'stroke-warning',
    bad: 'stroke-destructive',
    idle: 'stroke-muted-status',
  };
  const DOT: Record<WayTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    idle: 'bg-muted-status',
  };
  const EDGE: Record<WayTone, string> = {
    ok: 'border-success',
    warn: 'border-warning',
    bad: 'border-destructive',
    idle: 'border-border',
  };
  const WORD: Record<WayTone, string> = {
    ok: 'reachable',
    warn: 'some networks',
    bad: 'blocked',
    idle: 'not checked yet',
  };

  // Rows of the diagram, in px of its 330 px height.
  const Y = { country: 50, entryTop: 158, entryBottom: 200, node: 282 } as const;
  const cx = $derived(spread(countries.length));
  const ex = $derived(spread(entries.length));
  // Many countries: the pills keep their flag and code only.
  const compact = $derived(countries.length > 6);

  interface Line {
    key: string;
    d: string;
    tone: WayTone;
    strong: boolean;
  }
  const lines = $derived.by(() => {
    const out: Line[] = [];
    countries.forEach((c, i) => {
      if (seen && seen !== c) return;
      entries.forEach((e, j) => {
        const s = e.seen.find((x) => x.country === c);
        out.push({
          key: `${c}:${e.id}`,
          d: curve(cx[i]!, Y.country, ex[j]!, Y.entryTop),
          tone: s?.tone ?? 'idle',
          strong: e.id === selected || !!seen,
        });
      });
    });
    // The open way in's lines over the others.
    return out.sort((a, b) => Number(a.strong) - Number(b.strong));
  });
</script>

<!-- The diagram (640 px and up) -->
<div
  class="relative hidden h-[330px] sm:block"
  role="group"
  aria-label={WAYS_WORDS.diagramLabel}
  data-testid="ways-diagram"
>
  <svg
    class="absolute inset-0 h-full w-full"
    viewBox="0 0 1000 330"
    preserveAspectRatio="none"
    aria-hidden="true"
  >
    <g fill="none" stroke-linecap="round">
      {#each lines as l (l.key)}
        <path
          d={l.d}
          class={STROKE[l.tone]}
          stroke-width={l.strong ? 4 : 3}
          opacity={l.strong ? 1 : 0.35}
          vector-effect="non-scaling-stroke"
        />
      {/each}
    </g>
    <g
      fill="none"
      class="stroke-muted-foreground"
      stroke-width="3"
      stroke-linecap="round"
      opacity="0.5"
    >
      {#each entries as e, j (e.id)}
        <path d={curve(ex[j]!, Y.entryBottom, 500, Y.node)} vector-effect="non-scaling-stroke" />
      {/each}
    </g>
  </svg>

  {#each countries as c, i (c)}
    {@const on = seen === c}
    <button
      type="button"
      class={cn(
        'bg-popover absolute top-4 flex h-[34px] -translate-x-1/2 items-center gap-2 rounded-full border px-3 text-[13px] whitespace-nowrap',
        on && 'border-primary ring-primary/30 ring-2',
      )}
      style:left={`${cx[i]! / 10}%`}
      aria-pressed={on}
      title={countryName(c, 'en')}
      onclick={() => onSeen(on ? null : c)}
    >
      <Flag code={c} decorative />
      <span>{compact ? c : countryName(c, 'en')}</span>
    </button>
  {/each}

  {#each entries as e, j (e.id)}
    {@const open = e.id === selected}
    {@const tone = entryTone(e, seen)}
    <button
      type="button"
      class={cn(
        'bg-card absolute flex h-[42px] -translate-x-1/2 flex-col items-center justify-center rounded-[10px] border px-2 text-center leading-tight',
        open ? 'bg-popover border-primary z-10 border-2 shadow-md' : 'opacity-85 hover:opacity-100',
        !open && seen && EDGE[tone],
        e.kind === 'direct' && !open && 'border-dashed',
      )}
      style:left={`${ex[j]! / 10}%`}
      style:top={`${Y.entryTop}px`}
      style:width={`min(180px, calc(${100 / entries.length}% - 12px))`}
      aria-pressed={open}
      aria-label={`${e.title}, ${e.address}: ${WORD[tone]}`}
      onclick={() => onSelect(e.id)}
    >
      <span class="w-full truncate text-[12.5px] font-bold">{e.title}</span>
      <span class="text-muted-foreground w-full truncate font-mono text-[11px]">{e.address}</span>
    </button>
  {/each}

  <div
    class="bg-primary text-primary-foreground absolute left-1/2 flex h-[38px] -translate-x-1/2 items-center gap-2 rounded-full px-5 font-mono text-[13.5px] font-semibold"
    style:top={`${Y.node}px`}
  >
    {#if node.country}<Flag code={node.country} decorative />{/if}
    <span class="max-w-[220px] truncate">{node.name}</span>
  </div>
</div>

<!-- The same ways in as a list (under 640 px) -->
<ul class="m-0 list-none divide-y p-0 sm:hidden" aria-label={WAYS_WORDS.head}>
  {#each entries as e (e.id)}
    {@const tone = entryTone(e, seen)}
    <li>
      <button
        type="button"
        class={cn(
          'grid min-h-11 w-full grid-cols-[10px_minmax(0,1fr)_auto] items-center gap-3 px-4 py-2.5 text-start',
          e.id === selected && 'bg-accent/60',
        )}
        aria-pressed={e.id === selected}
        onclick={() => onSelect(e.id)}
      >
        <span class={cn('size-2 rounded-full', DOT[tone])} aria-hidden="true"></span>
        <span class="min-w-0">
          <span class="block truncate text-sm font-semibold">{e.title}</span>
          <span class="text-muted-foreground block truncate font-mono text-xs">
            {e.address}<span class="sr-only">: {WORD[tone]}</span>
          </span>
        </span>
        <ChevronRight class="text-muted-foreground size-4" aria-hidden="true" />
      </button>
    </li>
  {/each}
</ul>

{#if countries.length > 0}
  <ul
    class="text-muted-foreground m-0 hidden list-none flex-wrap gap-x-4 gap-y-1 px-4 pb-3 text-xs sm:flex sm:px-[18px]"
    aria-label="What the colours mean"
  >
    {#each LEGEND as l (l.tone)}
      <li class="flex items-center gap-1.5">
        <span class={cn('h-[3px] w-4 rounded-full', DOT[l.tone])} aria-hidden="true"></span>
        {l.label}
      </li>
    {/each}
  </ul>
{:else}
  <p class="text-muted-foreground m-0 px-4 pb-3 text-xs sm:px-[18px]">{WAYS_WORDS.noCountries}</p>
{/if}
