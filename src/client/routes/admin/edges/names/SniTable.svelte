<script lang="ts">
  /**
   * SNIs as rows (the SNIs view's groups, one SNI list's page): the SNI in
   * mono (a button that opens its sheet) with its list under it, ONE state
   * pill, then a cell per censored country under its flag: a symbol for what is
   * known there (green works, amber reported, red blocked, a dash when
   * nothing is), or the SNI's place in that country's order when it is
   * preferred there. On a phone or with many countries the cells wrap under the name.
   *
   * With `onReorder` the rows are a country's order: each has a drag handle
   * and Up / Down (the arrow keys on the handle do the same); a move is saved
   * at once as the whole order, rows slide to their place (none under
   * reduced motion) and focus stays on the control that moved.
   *
   * Props:
   *   rows         lib/snisModel.ts SniRow[]
   *   curated      the censored countries, in order (one column each)
   *   label        what the rows are, for a screen reader ("Usable")
   *   showList     the list's name under each SNI (off on a list's own page)
   *   backends?    delivery per backend on a shared list
   *   onOpen       open an SNI's sheet
   *   onReorder?   the new order, best first (Preferred only)
   *   spread?      places that share one priority (`edge.sni.preferSpread`): the
   *                rows of one band are drawn as a group that says they rotate
   *   action?      a Snippet<[SniRow]> at the row's end (one button, or a menu)
   */
  import type { Snippet } from 'svelte';
  import { tick } from 'svelte';
  import { flip } from 'svelte/animate';
  import { prefersReducedMotion } from 'svelte/motion';
  import Check from '@lucide/svelte/icons/check';
  import Ban from '@lucide/svelte/icons/ban';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import Minus from '@lucide/svelte/icons/minus';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronUp from '@lucide/svelte/icons/chevron-up';
  import GripVertical from '@lucide/svelte/icons/grip-vertical';
  import { Button } from '@client/components/ui/button';
  import { moved } from '@client/lib/countryPreferences';
  import { cn } from '@client/lib/utils';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import type { CountryCell, SniRow } from './lib/snisModel';
  import { listLine, movedTo, movedWords } from './lib/sniPageWords';
  import { bandsOf, tieGroups, tieWords } from './lib/ties';

  interface Props {
    rows: readonly SniRow[];
    curated: readonly string[];
    label: string;
    showList?: boolean;
    backends?: Snippet<[SniRow]>;
    onOpen: (name: string) => void;
    onReorder?: (names: string[]) => void;
    spread?: number;
    action?: Snippet<[SniRow]>;
  }
  let {
    rows,
    curated,
    label,
    showList = true,
    backends,
    onOpen,
    onReorder,
    spread = 1,
    action,
  }: Props = $props();

  // Ties: the rows of one band share one priority and rotate per member.
  const places = $derived(rows.map((r) => r.rank));
  const ties = $derived(tieGroups(places, spread));
  const bands = $derived(bandsOf(places, spread));
  const tiedBands = $derived(new Set(ties.flatMap((g) => (g ? [g.band] : []))));

  const ordered = $derived(!!onReorder);
  // Four columns fit alongside the reorder controls at 46rem. Beyond that,
  // pair each result with its flag in a wrapping row below the name.
  const stacked = $derived(curated.length > 4);
  const columns = $derived(stacked ? [] : curated);
  // Lead (handle + place), the SNI, its pill, a column per country, the action.
  const cols = $derived(
    [
      ordered ? '52px' : null,
      'minmax(128px,1fr)',
      backends ? 'minmax(0,12rem)' : 'minmax(154px,auto)',
      backends ? 'minmax(120px,1fr)' : null,
      ...columns.map(() => '34px'),
      action || ordered ? (backends ? '40px' : '104px') : null,
    ]
      .filter(Boolean)
      .join(' '),
  );

  // --- reordering --------------------------------------------------------------------------------
  let names = $derived(rows.map((r) => r.name));
  let said = $state('');
  function move(i: number, delta: -1 | 1) {
    const next = moved(names, i, delta);
    if (next.join('\n') === names.join('\n')) return;
    said = movedWords(names[i]!, i + delta + 1, names.length);
    onReorder?.(next);
  }
  let root = $state<HTMLElement | null>(null);
  let orderKey = $derived(names.join('\n'));
  let focusedBeforeReorder: HTMLElement | null = null;
  $effect.pre(() => {
    void orderKey;
    const active = document.activeElement;
    focusedBeforeReorder = active instanceof HTMLElement && root?.contains(active) ? active : null;
  });
  $effect(() => {
    void orderKey;
    const el = focusedBeforeReorder;
    focusedBeforeReorder = null;
    if (!el) return;
    void tick().then(() => {
      if (el.isConnected && document.activeElement !== el) el.focus({ preventScroll: true });
    });
  });
  let flipMs = $derived(prefersReducedMotion.current ? 0 : 200);
  let dragFrom = $state<number | null>(null);
  let dragOver = $state<number | null>(null);
  function drop(to: number) {
    const from = dragFrom;
    dragFrom = null;
    dragOver = null;
    if (from === null || from === to) return;
    said = movedWords(names[from]!, to + 1, names.length);
    onReorder?.(movedTo(names, from, to));
  }
  function onHandleKey(e: KeyboardEvent, i: number) {
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      move(i, -1);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      move(i, 1);
    }
  }

  const SYMBOL = { ok: Check, bad: Ban, warn: TriangleAlert, none: Minus };
  const COLOR = {
    ok: 'text-success',
    bad: 'text-destructive',
    warn: 'text-warning',
    none: 'text-muted-foreground/60',
  };
  const RANK: Record<CountryCell['tone'], string> = {
    ok: 'bg-success-soft text-success',
    warn: 'bg-warning-soft text-warning',
    bad: 'bg-destructive/15 text-destructive',
    none: 'bg-primary/15 text-primary',
  };
</script>

{#snippet cell(c: CountryCell, small: boolean)}
  {@const Icon = SYMBOL[c.tone]}
  <span
    class={cn('inline-flex items-center justify-center', small ? 'min-w-10 gap-1' : 'size-[22px]')}
    title={c.label}
  >
    {#if small}<Flag code={c.cc} size="sm" decorative />{/if}
    {#if c.rank}
      <span
        class={cn(
          'inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-full px-1 font-mono text-[11px] font-semibold tabular-nums',
          RANK[c.tone],
        )}
        aria-hidden="true"
      >
        {c.rank}
      </span>
    {:else}
      <Icon class={cn('size-3.5', COLOR[c.tone])} aria-hidden="true" />
    {/if}
    <span class="sr-only">{c.label}</span>
  </span>
{/snippet}

<div class="@container text-sm [overflow-wrap:anywhere]" role="table" aria-label={label}>
  <div
    role="row"
    class="text-muted-foreground hidden items-center gap-x-3 border-b px-4 py-2 text-[11px] font-semibold tracking-wide uppercase @min-[46rem]:grid"
    style:grid-template-columns={cols}
  >
    {#if ordered}<span role="columnheader">Order</span>{/if}
    <span role="columnheader">SNI</span>
    <span role="columnheader">State</span>
    {#if backends}<span role="columnheader">Backends in use</span>{/if}
    {#each columns as cc (cc)}
      <span role="columnheader" class="flex justify-center"><Flag code={cc} size="sm" /></span>
    {/each}
    {#if action || ordered}<span role="columnheader" class="sr-only">Actions</span>{/if}
  </div>
  <div bind:this={root} role="rowgroup" class="divide-y">
    {#each rows as r, i (r.name)}
      {@const tie = ties[i]}
      {@const tied = bands[i] !== null && tiedBands.has(bands[i]!)}
      <!-- A drop target only: the handle and the buttons are the controls. -->
      <!-- svelte-ignore a11y_interactive_supports_focus -->
      <div
        role="row"
        animate:flip={{ duration: flipMs }}
        data-tie-band={tied ? bands[i] : undefined}
        class={cn(
          'bg-card px-4 py-2 @min-[46rem]:py-2.5',
          tied && 'border-s-primary/50 border-s-4 ps-3',
          tied && !tie && 'border-t-border/40',
          dragOver === i && dragFrom !== i && 'ring-primary ring-2 ring-inset',
          dragFrom === i && 'opacity-50',
        )}
        ondragover={(e) => {
          if (!ordered || dragFrom === null) return;
          e.preventDefault();
          dragOver = i;
        }}
        ondrop={(e) => {
          if (!ordered) return;
          e.preventDefault();
          drop(i);
        }}
      >
        {#if tie}
          <span role="cell" class="text-primary mb-1.5 block text-xs font-medium">
            {tieWords(tie)}
          </span>
        {/if}
        <div
          class="grid grid-cols-12 items-center gap-y-1 @min-[46rem]:gap-x-3 @min-[46rem]:[grid-template-columns:var(--cols)]"
          style:--cols={cols}
        >
          {#if ordered}
            <span role="cell" class="hidden items-center gap-1 @min-[46rem]:flex">
              <span
                role="button"
                tabindex={0}
                draggable={true}
                aria-label={`Move ${r.name}: drag, or use the arrow keys`}
                class="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 hidden size-7 shrink-0 cursor-grab items-center justify-center rounded-sm outline-none focus-visible:ring-3 @min-[46rem]:flex"
                ondragstart={(e) => {
                  dragFrom = i;
                  e.dataTransfer?.setData('text/plain', r.name);
                  if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
                }}
                ondragend={() => {
                  dragFrom = null;
                  dragOver = null;
                }}
                onkeydown={(e) => onHandleKey(e, i)}
              >
                <GripVertical class="size-4" aria-hidden="true" />
              </span>
              <span
                class="bg-primary/15 text-primary inline-flex h-5 min-w-5 items-center justify-center rounded-full px-1 font-mono text-[11px] font-semibold tabular-nums"
              >
                {r.rank}
              </span>
            </span>
          {/if}
          <span role="cell" class="min-w-0 @max-[46rem]:col-span-7">
            {#if r.rank}
              <span
                class={cn(
                  'bg-primary/15 text-primary me-1.5 inline-flex h-5 min-w-5 items-center justify-center rounded-full px-1 align-middle font-mono text-[11px] font-semibold tabular-nums',
                  ordered && '@min-[46rem]:hidden',
                )}
                aria-hidden="true"
              >
                {r.rank}
              </span>
            {/if}
            <button
              type="button"
              class={cn(
                'focus-visible:ring-ring/50 max-w-full @max-[46rem]:min-h-11 break-all rounded-sm text-start text-primary font-medium align-middle font-mono text-[13px] outline-none hover:underline focus-visible:ring-3',
                r.rank ? 'inline-block max-w-[calc(100%-2rem)]' : 'block',
                ordered && '@min-[46rem]:block @min-[46rem]:max-w-full',
              )}
              data-sni-name={r.name}
              onclick={() => onOpen(r.name)}
            >
              {r.name}
            </button>
            {#if showList && r.page}
              <span class="text-muted-foreground block text-xs">{listLine(r.page.list)}</span>
            {/if}
          </span>
          <span role="cell" class="min-w-0 @max-[46rem]:col-span-5 @max-[46rem]:justify-self-end">
            <StatusPill kind={r.pill.kind} label={r.pill.label} />
          </span>
          {#if backends}
            <span
              role="cell"
              class="text-muted-foreground min-w-0 text-xs @max-[46rem]:col-span-9 @max-[46rem]:row-start-2"
            >
              <span class="@min-[46rem]:hidden">Backends in use · </span>
              {@render backends(r)}
            </span>
          {/if}
          {#if !stacked}
            {#each r.cells as c (c.cc)}
              <span role="cell" class="hidden justify-center @min-[46rem]:flex">
                {@render cell(c, false)}
              </span>
            {/each}
            {#if r.cells.length < curated.length}
              {#each curated.slice(r.cells.length) as cc (cc)}
                <span role="cell" class="hidden @min-[46rem]:block"></span>
              {/each}
            {/if}
          {/if}
          {#if action || ordered}
            <span
              role="cell"
              class={cn(
                'flex items-center justify-end gap-0.5 @max-[46rem]:col-end-13 @max-[46rem]:row-start-2 @max-[46rem]:-me-2',
                ordered ? '@max-[46rem]:col-start-6' : '@max-[46rem]:col-start-10',
              )}
            >
              {#if ordered}
                <Button
                  variant="ghost"
                  size="icon-sm"
                  class="@max-[46rem]:size-11 aria-disabled:opacity-50"
                  aria-label={`Move ${r.name} up`}
                  aria-disabled={i === 0}
                  onclick={() => move(i, -1)}
                >
                  <ChevronUp class="size-4" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  class="@max-[46rem]:size-11 aria-disabled:opacity-50"
                  aria-label={`Move ${r.name} down`}
                  aria-disabled={i === rows.length - 1}
                  onclick={() => move(i, 1)}
                >
                  <ChevronDown class="size-4" />
                </Button>
              {/if}
              {#if action}{@render action(r)}{/if}
            </span>
          {/if}
          {#if curated.length > 0}
            <span
              role="cell"
              class={cn(
                'flex flex-wrap gap-x-2 gap-y-1.5',
                stacked ? 'col-span-full mt-1' : '@min-[46rem]:hidden',
                !stacked &&
                  (backends
                    ? 'col-span-full'
                    : ordered
                      ? 'col-span-5'
                      : action
                        ? 'col-span-9'
                        : 'col-span-full'),
                backends || (stacked && (action || ordered))
                  ? '@max-[46rem]:row-start-3'
                  : 'row-start-2',
              )}
            >
              {#each r.cells as c (c.cc)}{@render cell(c, true)}{/each}
            </span>
          {/if}
        </div>
      </div>
    {/each}
  </div>
</div>
<p class="sr-only" aria-live="polite">{said}</p>
