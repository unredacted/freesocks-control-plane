import type { QueryClient } from '@tanstack/svelte-query';
import { afterEach, expect, test, vi } from 'vitest';
import { waitForCountryRead } from './countryViewReads';

afterEach(() => {
  vi.useRealTimers();
});

test('rapid comparisons leave space for summary and detail, and obsolete pages stop waiting', async () => {
  vi.useFakeTimers();
  const client = {} as QueryClient;
  const { signal } = new AbortController();
  for (let i = 0; i < 25; i++) await waitForCountryRead(client, signal, true);
  const done = vi.fn();
  const pending = waitForCountryRead(client, signal, true).then(done);
  const cancelled = new AbortController();
  const oldPage = waitForCountryRead(client, cancelled.signal, true);
  cancelled.abort();
  await expect(oldPage).rejects.toMatchObject({ name: 'AbortError' });
  // The summary, individual detail pages and unrelated clients still have room.
  await waitForCountryRead(client, signal);
  await waitForCountryRead({} as QueryClient, signal, true);
  await vi.advanceTimersByTimeAsync(59_999);
  expect(done).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  await pending;
  expect(done).toHaveBeenCalledOnce();
  expect(vi.getTimerCount()).toBe(0);
});
