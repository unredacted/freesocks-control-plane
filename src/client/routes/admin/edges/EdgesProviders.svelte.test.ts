import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../testing/mountWithQuery';
import EdgesProviders from './EdgesProviders.svelte';

const accounts = Array.from({ length: 15 }, (_, i) => ({
  id: 'account-' + i,
  name: 'Demo ' + i,
  provider: 'upcloud',
  enabled: i !== 0,
  lastTestOkAt: '2026-12-01T00:00:00.000Z',
  lastTestError: null,
  locations: [
    { id: 'loc-' + i, label: i < 3 ? 'East' : 'West', enabled: true, qualified: i !== 1 },
  ],
  cost: null,
}));
vi.mock('@client/lib/edgesApi', async (original) => ({
  ...(await original<typeof import('@client/lib/edgesApi')>()),
  providersQuery: () => ({ data: { accounts } }),
  providersUsageQuery: () => ({ data: { accounts: [] } }),
}));

let app: ReturnType<typeof mountWithQuery> | undefined;
afterEach(() => {
  if (app) unmount(app);
  app = undefined;
  document.body.innerHTML = '';
});

test('account filters combine location and readiness while the fleet totals stay unchanged', async () => {
  window.matchMedia = vi
    .fn()
    .mockReturnValue({ matches: false, addEventListener() {}, removeEventListener() {} }) as never;
  router.navigate('/admin/servers/providers', { replace: true, scroll: false });
  app = mountWithQuery(new QueryClient(), EdgesProviders, {});
  flushSync();
  const search = document.querySelector<HTMLInputElement>('[aria-label="Search accounts"]')!;
  const filter = document.querySelector<HTMLSelectElement>('[aria-label="Filter accounts"]')!;
  const cards = () =>
    Array.from(document.querySelectorAll('[data-testid="account-card"] a:first-child'), (el) =>
      el.textContent?.trim(),
    );
  HTMLElement.prototype.scrollIntoView = vi.fn();
  expect(cards()).toHaveLength(12);
  document.querySelector<HTMLButtonElement>('[aria-label="Next accounts"]')!.click();
  await tick();
  expect(cards()).toHaveLength(3);
  search.value = 'EAST';
  search.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  expect(cards()).toEqual(['Demo 1', 'Demo 2', 'Demo 0']);
  filter.value = 'Needs attention';
  filter.dispatchEvent(new Event('change', { bubbles: true }));
  flushSync();
  expect(cards()).toEqual(['Demo 1']);
  expect(document.querySelector('[data-slot="page-meta"]')?.textContent).toContain('15 accounts');
  expect(document.body.textContent).toContain('1 of 15');
  Array.from(document.querySelectorAll('button'))
    .find((b) => b.textContent?.includes('Clear filters'))!
    .click();
  flushSync();
  expect(cards()).toHaveLength(12);
  expect(document.querySelector('[aria-label="Previous accounts"]')?.hasAttribute('disabled')).toBe(
    true,
  );
  expect(filter.value).toBe('');
  expect(search.value).toBe('');
});
