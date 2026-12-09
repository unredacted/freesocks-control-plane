<script lang="ts">
  /**
   * SNIs as rows (the SNIs view's groups, one SNI list's page): the SNI in
   * mono (a button that opens its sheet) with its list under it, ONE state
   * pill, then a cell per censored country under its flag: a dot for what is
   * known there (green works, amber reported, red blocked, a hollow ring when
   * nothing is), or the SNI's place in that country's order when it is
   * preferred there. On a phone the cells sit under the name.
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
   *   onOpen       open an SNI's sheet
   *   onReorder?   the new order, best first (Preferred only)
   *   action?      a Snippet<[SniRow]> at the row's end (one button, or a menu)
   */
  import type { Snippet } from 'svelte';
  import { tick } from 'svelte';
  import { flip } from 'svelte/animate';
  import { prefersReducedMotion } from 'svelte/motion';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronUp from '@lucide/svelte/icons/chevron-up';
  import GripVertical from '@lucide/svelte/icons/grip-vertical';
  import { Button } from '@client/components/ui/button';
  import { moved } from '@client/lib/countryPreferences';
  import { cn } from '@client/lib/utils';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import type { CountryCell, SniRow } from './lib/snisModel';
  import { movedTo, movedWords } from './lib/sniPageWords';

  interface Props {
    rows: readonly SniRow[];
    curated: readonly string[];
    label: string;
    showList?: boolean;
    onOpen: (name: string) => void;
    onReorder?: (names: string[]) => void;
    action?: Snippet<[SniRow]>;
  }
  let { rows, curated, label, showList = true, onOpen, onReorder, action }: Props = $props();

  const ordered = $derived(!!onReorder);
  // Lead (handle + place), the SNI, its pill, a column per country, the action.
  const cols = $derived(
    [
      ordered ? '52px' : null,
      'minmax(0,1fr)',
      'minmax(96px,auto)',
      ...curated.map(() => '34px'),
      ordered && action ? '104px' : ordered ? '64px' : action ? '44px' : null,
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

  const DOT: Record<CountryCell['tone'], string> = {
    ok: 'bg-success-solid',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    none: 'border-muted-foreground/45 border bg-transparent',
  };
  const RANK: Record<CountryCell['tone'], string> = {
    ok: 'bg-success-soft text-success',
    warn: 'bg-warning-soft text-warning',
    bad: 'bg-destructive/15 text-destructive',
    none: 'bg-primary/15 text-primary',
  };
</script>

{#snippet cell(c: CountryCell, small: boolean)}
  <span
    class={cn('inline-flex items-center justify-center', small ? 'gap-1' : 'size-[22px]')}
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
      <span class={cn('size-2 rounded-full', DOT[c.tone])} aria-hidden="true"></span>
    {/if}
    <span class="sr-only">{c.label}</span>
  </span>
{/snippet}

<div class="text-sm" role="table" aria-label={label}>
  <div
    role="row"
    class="text-muted-foreground hidden items-center gap-x-3 border-b px-4 py-2 text-[11px] font-semibold tracking-wide uppercase sm:grid"
    style:grid-template-columns={cols}
  >
    {#if ordered}<span role="columnheader">Order</span>{/if}
    <span role="columnheader">SNI</span>
    <span role="columnheader">State</span>
    {#each curated as cc (cc)}
      <span role="columnheader" class="flex justify-center"><Flag code={cc} size="sm" /></span>
    {/each}
    {#if action || ordered}<span role="columnheader" class="sr-only">Actions</span>{/if}
  </div>
  <div bind:this={root} role="rowgroup" class="divide-y">
    {#each rows as r, i (r.name)}
      <!-- A drop target only: the handle and the buttons are the controls. -->
      <!-- svelte-ignore a11y_interactive_supports_focus -->
      <div
        role="row"
        animate:flip={{ duration: flipMs }}
        class={cn(
          'bg-card grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 px-4 py-2.5 sm:[grid-template-columns:var(--cols)]',
          dragOver === i && dragFrom !== i && 'ring-primary ring-2 ring-inset',
          dragFrom === i && 'opacity-50',
        )}
        style:--cols={cols}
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
        {#if ordered}
          <span role="cell" class="hidden items-center gap-1 sm:flex">
            <span
              role="button"
              tabindex={0}
              draggable={true}
              aria-label={`Move ${r.name}: drag, or use the arrow keys`}
              class="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 hidden size-7 shrink-0 cursor-grab items-center justify-center rounded-sm outline-none focus-visible:ring-3 sm:flex"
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
        <span role="cell" class="min-w-0 max-sm:row-span-2">
          {#if ordered}
            <span
              class="bg-primary/15 text-primary me-1.5 inline-flex h-5 min-w-5 items-center justify-center rounded-full px-1 align-middle font-mono text-[11px] font-semibold tabular-nums sm:hidden"
              aria-hidden="true"
            >
              {r.rank}
            </span>
          {/if}
          <button
            type="button"
            class={cn(
              'focus-visible:ring-ring/50 max-w-full truncate rounded-sm text-start align-middle font-mono text-[13px] outline-none hover:underline focus-visible:ring-3',
              ordered ? 'inline-block max-w-[calc(100%-2rem)] sm:block sm:max-w-full' : 'block',
            )}
            onclick={() => onOpen(r.name)}
          >
            {r.name}
          </button>
          {#if showList && r.page}
            <span class="text-muted-foreground block truncate text-xs">{r.page.list.label}</span>
          {/if}
        </span>
        <span role="cell" class="justify-self-end max-sm:self-start sm:justify-self-start">
          <StatusPill kind={r.pill.kind} label={r.pill.label} />
        </span>
        {#each r.cells as c (c.cc)}
          <span role="cell" class="hidden justify-center sm:flex">{@render cell(c, false)}</span>
        {/each}
        {#if r.cells.length < curated.length}
          {#each curated.slice(r.cells.length) as cc (cc)}
            <span role="cell" class="hidden sm:block"></span>
          {/each}
        {/if}
        {#if action || ordered}
          <span
            role="cell"
            class="flex items-center justify-end gap-0.5 max-sm:col-start-2 max-sm:-me-2 max-sm:self-end"
          >
            {#if ordered}
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Move ${r.name} up`}
                disabled={i === 0}
                onclick={() => move(i, -1)}
              >
                <ChevronUp class="size-4" />
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Move ${r.name} down`}
                disabled={i === rows.length - 1}
                onclick={() => move(i, 1)}
              >
                <ChevronDown class="size-4" />
              </Button>
            {/if}
            {#if action}{@render action(r)}{/if}
          </span>
        {/if}
        {#if curated.length > 0}
          <!-- On a phone the countries take the row's whole width, under the name and pill. -->
          <span role="cell" class="col-span-2 flex flex-wrap gap-x-2.5 gap-y-1 sm:hidden">
            {#each r.cells as c (c.cc)}{@render cell(c, true)}{/each}
          </span>
        {/if}
      </div>
    {/each}
  </div>
</div>
<p class="sr-only" aria-live="polite">{said}</p>
