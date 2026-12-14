<script lang="ts">
  /**
   * The Ways in diagram (lib/waysWords.ts): the checked countries on top, every
   * way in under them, the node at the bottom. A line from a country to a way in
   * is coloured by what that country sees of it; the open way in's lines are
   * drawn full, the others faint. With one country picked ("Seen from") only its
   * lines are drawn and each box is edged in its colour.
   *
   * The two SVGs sit between grid rows so a long label can grow vertically.
   * If either row would be crowded, the same buttons wrap into a country
   * picker and a list of routes, keeping focus and selection across resizes.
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
  import { flagSvg } from '../ui/flags';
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

  // A single worst result can be misleading when countries disagree. In
  // the list, show the split until the operator picks a country.
  function results(entry: WayEntry, tone: WayTone) {
    if (diagram || seen || entry.seen.every((s) => s.tone === tone)) {
      return LEGEND.filter((l) => l.tone === tone);
    }
    return LEGEND.flatMap(({ tone, label }) => {
      const count = entry.seen.filter((s) => s.tone === tone).length;
      return count ? [{ tone, label: `${label} (${count})` }] : [];
    });
  }

  // Measure the space inside the disclosure, which also changes with the sidebar.
  // Allow a flag and code per country, and room for a two-line address card.
  const MIN_WIDTH = 600;
  let width = $state(MIN_WIDTH);
  function watchWidth(element: HTMLDivElement) {
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry) width = entry.contentRect.width;
    });
    observer.observe(element);
    return { destroy: () => observer.disconnect() };
  }
  const diagram = $derived(
    width >= Math.max(MIN_WIDTH, countries.length * 88, entries.length * 176),
  );
  const compact = $derived(countries.length > 6 || (diagram && width < countries.length * 144));
  const cx = $derived(spread(countries.length));
  const ex = $derived(spread(entries.length));
  const columns = (n: number) => `repeat(${n}, minmax(0, 1fr))`;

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
          d: curve(cx[i]!, 0, ex[j]!, 108),
          tone: s?.tone ?? 'idle',
          strong: e.id === selected || !!seen,
        });
      });
    });
    // The open way in's lines over the others.
    return out.sort((a, b) => Number(a.strong) - Number(b.strong));
  });
</script>

<div role="group" aria-label={WAYS_WORDS.diagramLabel} data-testid="ways-diagram">
  <!-- A fixed-height measuring element keeps changing row heights from retriggering the observer. -->
  <div use:watchWidth class="h-0" aria-hidden="true"></div>
  {#if countries.length > 0}
    <div
      class={cn('grid', diagram ? 'items-end justify-items-center pt-4' : 'gap-2 px-4 py-3')}
      style:grid-template-columns={diagram
        ? columns(countries.length)
        : compact
          ? 'repeat(auto-fill, minmax(min(100%, 72px), 1fr))'
          : 'repeat(auto-fill, minmax(min(100%, 128px), 1fr))'}
    >
      {#each countries as c (c)}
        {@const on = seen === c}
        {@const name = countryName(c, 'en')}
        <button
          type="button"
          class={cn(
            'bg-popover hover:bg-accent focus-visible:ring-ring flex items-center justify-center gap-2 rounded-full border text-[13px] focus-visible:ring-2',
            diagram
              ? 'min-h-[34px] min-w-11 max-w-[calc(100%-12px)] px-3 pointer-coarse:min-h-11'
              : 'min-h-11 px-2',
            on && 'border-primary ring-primary/30 ring-2',
          )}
          aria-pressed={on}
          aria-label={name}
          title={name}
          onclick={() => onSeen(on ? null : c)}
        >
          {#if !compact || flagSvg(c)}<Flag code={c} decorative />{/if}
          <span class="min-w-0 wrap-anywhere">{compact ? c : name}</span>
        </button>
      {/each}
    </div>

    {#if diagram}
      <svg
        class="block h-[108px] w-full"
        viewBox="0 0 1000 108"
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
      </svg>
    {/if}
  {/if}

  <ul
    class={cn('m-0 list-none p-0', diagram ? 'grid' : 'divide-y border-t')}
    style:grid-template-columns={diagram ? columns(entries.length) : undefined}
    aria-label={WAYS_WORDS.head}
  >
    {#each entries as e (e.id)}
      {@const open = e.id === selected}
      {@const tone = entryTone(e, seen)}
      {@const status = results(e, tone)}
      <li class={diagram ? 'flex justify-center px-1.5' : undefined}>
        <button
          type="button"
          class={cn(
            'focus-visible:ring-ring min-w-0 w-full items-center focus-visible:ring-2',
            diagram
              ? [
                  'bg-card flex min-h-[42px] max-w-[180px] justify-center rounded-[10px] border px-2 py-1 text-center leading-tight pointer-coarse:min-h-11',
                  open
                    ? 'bg-popover border-primary border-2 shadow-md'
                    : 'opacity-85 hover:opacity-100',
                  !open && seen && EDGE[tone],
                  e.kind === 'direct' && !open && 'border-dashed',
                ]
              : [
                  'hover:bg-accent/40 grid min-h-11 grid-cols-[minmax(0,1fr)_auto] gap-3 px-4 py-2.5 text-start focus-visible:ring-inset',
                  open && 'bg-primary/5',
                ],
          )}
          aria-pressed={open}
          aria-label={`${e.title}, ${e.address}: ${status.map((s) => s.label.toLowerCase()).join(', ')}`}
          onclick={() => onSelect(e.id)}
        >
          <span
            class={cn(
              'min-w-0',
              !diagram && 'flex flex-wrap items-center justify-between gap-x-3 gap-y-1',
            )}
          >
            <span class="min-w-0 wrap-anywhere">
              <span
                class={cn('block', diagram ? 'text-[12.5px] font-bold' : 'text-sm font-semibold')}
              >
                {e.title}
              </span>
              <span
                class={cn(
                  'text-muted-foreground block font-mono',
                  diagram ? 'text-[11px]' : 'text-xs',
                )}
              >
                {e.address}
              </span>
            </span>
            {#if !diagram}
              <span class="text-muted-foreground flex flex-wrap gap-x-3 gap-y-1 text-xs">
                {#each status as s (s.tone)}
                  <span class="flex items-center gap-1.5">
                    <span class={cn('size-2 shrink-0 rounded-full', DOT[s.tone])} aria-hidden="true"
                    ></span>
                    {s.label}
                  </span>
                {/each}
              </span>
            {/if}
          </span>
          {#if !diagram}
            <ChevronRight class="text-muted-foreground size-4" aria-hidden="true" />
          {/if}
        </button>
      </li>
    {/each}
  </ul>

  {#if diagram}
    <svg
      class="block h-[82px] w-full"
      viewBox="0 0 1000 82"
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <g
        fill="none"
        class="stroke-muted-foreground"
        stroke-width="3"
        stroke-linecap="round"
        opacity="0.5"
      >
        {#each entries as e, j (e.id)}
          <path d={curve(ex[j]!, 0, 500, 82)} vector-effect="non-scaling-stroke" />
        {/each}
      </g>
    </svg>
    <div
      class="bg-primary text-primary-foreground mx-auto mb-2.5 flex min-h-[38px] w-fit max-w-full items-center gap-2 rounded-full px-5 font-mono text-[13.5px] font-semibold"
    >
      {#if node.country}<Flag code={node.country} decorative />{/if}
      <span class="min-w-0 wrap-anywhere">{node.name}</span>
    </div>
  {/if}

  {#if countries.length === 0}
    <p class="text-muted-foreground m-0 px-4 py-3 text-xs sm:px-[18px]">{WAYS_WORDS.noCountries}</p>
  {:else if diagram}
    <ul
      class="text-muted-foreground m-0 flex list-none flex-wrap gap-x-4 gap-y-1 px-4 pb-3 text-xs sm:px-[18px]"
      aria-label="What the colours mean"
    >
      {#each LEGEND as l (l.tone)}
        <li class="flex items-center gap-1.5">
          <span class={cn('h-[3px] w-4 rounded-full', DOT[l.tone])} aria-hidden="true"></span>
          {l.label}
        </li>
      {/each}
    </ul>
  {/if}
</div>
