<script lang="ts">
  /**
   * The Preferred group: one country's order, numbered. Each line has a drag
   * handle and Up / Down buttons (the arrow keys on the handle do the same).
   * A move is saved at once as the whole order (`onReorder`, which queues
   * a move made while a save runs); lines slide to
   * their place (none under reduced motion) and focus stays on the control
   * that moved, as in components/DeliveryPreference.svelte.
   *
   * Props:
   *   items       the order (lib/sniPageWords.ts PreferredItem)
   *   curated     the censored countries, for the chips
   *   onReorder   the new order, best first
   *   onOpen      open a name's sheet
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronUp from '@lucide/svelte/icons/chevron-up';
  import GripVertical from '@lucide/svelte/icons/grip-vertical';
  import { tick } from 'svelte';
  import { flip } from 'svelte/animate';
  import { prefersReducedMotion } from 'svelte/motion';
  import { Button } from '@client/components/ui/button';
  import { moved } from '@client/lib/countryPreferences';
  import { cn } from '@client/lib/utils';
  import NameLine from './NameLine.svelte';
  import {
    countryChips,
    movedTo,
    movedWords,
    offNetworkChip,
    type PreferredItem,
  } from './lib/sniPageWords';

  interface Props {
    items: readonly PreferredItem[];
    curated: readonly string[];
    onReorder: (names: string[]) => void;
    onOpen: (name: string) => void;
  }
  let { items, curated, onReorder, onOpen }: Props = $props();

  let names = $derived(items.map((i) => i.name));
  let said = $state('');

  function move(i: number, delta: -1 | 1) {
    const next = moved(names, i, delta);
    if (next.join('\n') === names.join('\n')) return;
    said = movedWords(names[i]!, i + delta + 1, names.length);
    onReorder(next);
  }

  // Keep focus through a reorder: a keyed #each moves a line by re-inserting
  // it, which drops focus from a button inside it.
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

  // Dragging by the handle: the line under the pointer is where it lands.
  let dragFrom = $state<number | null>(null);
  let dragOver = $state<number | null>(null);
  function drop(to: number) {
    const from = dragFrom;
    dragFrom = null;
    dragOver = null;
    if (from === null || from === to) return;
    said = movedWords(names[from]!, to + 1, names.length);
    onReorder(movedTo(names, from, to));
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
</script>

<ol bind:this={root} class="divide-y rounded-md border" aria-label="Preferred, in order">
  {#each items as item, i (item.name)}
    <li
      animate:flip={{ duration: flipMs }}
      class={cn(
        'bg-background flex items-center gap-2 px-2 py-1.5',
        dragOver === i && dragFrom !== i && 'ring-primary ring-2 ring-inset',
        dragFrom === i && 'opacity-50',
      )}
      ondragover={(e) => {
        if (dragFrom === null) return;
        e.preventDefault();
        dragOver = i;
      }}
      ondrop={(e) => {
        e.preventDefault();
        drop(i);
      }}
    >
      <span
        role="button"
        tabindex={0}
        draggable={true}
        aria-label={`Move ${item.name}: drag, or use the arrow keys`}
        class="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 flex size-7 shrink-0 cursor-grab items-center justify-center rounded-sm outline-none focus-visible:ring-3"
        ondragstart={(e) => {
          dragFrom = i;
          e.dataTransfer?.setData('text/plain', item.name);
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
      <span class="text-muted-foreground w-5 shrink-0 text-end text-xs tabular-nums">
        {item.rank}
      </span>
      <NameLine
        name={item.name}
        status={item.status}
        chips={item.page ? countryChips(item.page.row, curated) : []}
        offNetwork={item.page ? offNetworkChip(item.page.row) : null}
        onOpen={() => onOpen(item.name)}
      />
      <span class="flex shrink-0 items-center">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={`Move ${item.name} up`}
          disabled={i === 0}
          onclick={() => move(i, -1)}
        >
          <ChevronUp class="size-4" />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={`Move ${item.name} down`}
          disabled={i === items.length - 1}
          onclick={() => move(i, 1)}
        >
          <ChevronDown class="size-4" />
        </Button>
      </span>
    </li>
  {/each}
</ol>
<p class="sr-only" aria-live="polite">{said}</p>
