import type { QueryClient } from '@tanstack/svelte-query';

// Summary and detail share admin.edges.country-view (30 reads/minute by
// default). A quick tour of all 40 countries would exhaust it even with
// paging. Reserve a few reads for summaries and opening individual pages.
// The server still enforces the configured policy across tabs and clients.
const windows = new WeakMap<QueryClient, number[]>();

export async function waitForCountryRead(
  client: QueryClient,
  signal: AbortSignal,
  comparison = false,
): Promise<void> {
  const starts = windows.get(client) ?? [];
  windows.set(client, starts);
  const limit = comparison ? 25 : 30;
  while (true) {
    signal.throwIfAborted();
    const now = Date.now();
    while (starts.length && starts[0]! + 60_000 <= now) starts.shift();
    if (starts.length < limit) {
      starts.push(now);
      return;
    }
    // Query cancellation drops a page the operator has already left.
    await new Promise<void>((resolve) => {
      const timer = setTimeout(done, starts[0]! + 60_000 - now);
      function done() {
        clearTimeout(timer);
        signal.removeEventListener('abort', done);
        resolve();
      }
      signal.addEventListener('abort', done, { once: true });
    });
  }
}
