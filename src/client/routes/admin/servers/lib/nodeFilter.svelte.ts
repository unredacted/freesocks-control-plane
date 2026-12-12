import { onDestroy } from 'svelte';

// The name filter can contain an address. Keep it out of URLs and persistent
// storage, like fleet search. Only Back/Forward to this list entry restores it.
const filters = new Map<string, string>();

export function nodeFilter() {
  const entry = history.state?.fsEntry as string | undefined;
  const filter = $state({ value: (entry && filters.get(entry)) || '' });
  if (entry) {
    filters.delete(entry);
    onDestroy(() => {
      if (!filter.value) return;
      if (filters.size >= 20) filters.delete(filters.keys().next().value!);
      filters.set(entry, filter.value);
    });
  }
  return filter;
}
