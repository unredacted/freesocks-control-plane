import { onDestroy } from 'svelte';
import { router } from '@client/stores/router.svelte';

// Only the router's existing opaque entry IDs cross the history boundary.
// A search may be an address, so keep it and the selected row in memory only.
interface Selection {
  detail: string;
  listHref: string;
  key: string;
  scroll: number;
  left: number;
  start: number;
  end: number;
}

const lists = new Map<string, { value: string; selection?: Selection }>();
const entry = (): string | undefined => history.state?.fsEntry;

export function nodeFilter() {
  const id = entry();
  const previous = id ? lists.get(id) : undefined;
  const filter = $state({ value: previous?.value ?? '' });
  let selected: Selection | undefined;
  if (id) {
    onDestroy(() => {
      // Forward can revisit the same detail without another row click.
      if (!selected && previous?.selection?.detail === entry()) selected = previous?.selection;
      lists.delete(id);
      if (!filter.value && !selected) return;
      if (lists.size >= 20) lists.delete(lists.keys().next().value!);
      lists.set(id, { value: filter.value, selection: selected });
    });
  }

  function open(href: string, key: string) {
    const input = document.querySelector<HTMLInputElement>('#node-filter');
    const position = {
      listHref: router.pathname + router.search,
      key,
      scroll: window.scrollY,
      left: document.querySelector('#node-results [data-slot="table-container"]')?.scrollLeft ?? 0,
      start: input?.selectionStart ?? 0,
      end: input?.selectionEnd ?? 0,
    };
    router.navigate(href);
    const detail = entry();
    if (detail) selected = { ...position, detail };
  }

  // Called once the rows exist, even for a cold remount after the router's
  // normal scroll restoration. A removed node falls back to the filter.
  function restore() {
    const saved = previous?.selection;
    if (!saved || id !== entry()) return;
    const input = document.querySelector<HTMLInputElement>('#node-filter');
    input?.setSelectionRange(saved.start, saved.end);
    const row = document.getElementById(`node-row-${saved.key}`);
    const scroller = row?.closest('[data-slot="table-container"]');
    if (scroller) scroller.scrollLeft = saved.left;
    const link = row?.querySelector<HTMLAnchorElement>('.node-name a');
    if (link) {
      link.focus({ preventScroll: true });
      window.scrollTo(0, saved.scroll);
    } else {
      input?.focus();
    }
  }

  return {
    filter,
    open,
    selectedKey: previous?.selection?.key,
    restore: previous?.selection ? restore : undefined,
  };
}

// Only a normal row navigation creates this association. A pasted URL, a
// reload or a new tab gets the usual Nodes link, never a blind history.back().
export function resultsBack() {
  const detail = entry();
  if (!detail) return;
  for (const { selection } of lists.values()) {
    if (selection?.detail !== detail) continue;
    return {
      href: selection.listHref,
      label: 'Back to results',
      onclick(event: MouseEvent) {
        if (
          event.defaultPrevented ||
          event.button !== 0 ||
          event.metaKey ||
          event.ctrlKey ||
          event.shiftKey ||
          event.altKey ||
          entry() !== detail
        )
          return;
        event.preventDefault();
        history.back();
      },
    };
  }
}
