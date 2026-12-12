import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../testing/mountWithQuery';
import BackendsPage from './BackendsPage.svelte';

const backend = {
  id: 'one',
  name: 'Sample',
  slug: 'sample',
  backend: 'remnawave',
  config: { type: 'remnawave', baseUrl: 'https://sample.invalid', apiTokenSet: true },
  keyCount: 12,
  priority: 0,
  isActive: true,
  lastHealthOkAt: null,
};
vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminBackendServersQuery: () => ({ data: [backend] }),
  adminTiersQuery: () => ({ data: [] }),
  adminLoggingLastCheckQuery: () => ({ data: { lastCheck: null } }),
}));
vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  providersQuery: () => ({ data: { accounts: [] } }),
}));
vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  egressQuery: () => ({ isPending: true }),
  setupQuery: () => ({ isPending: true }),
}));

let app: ReturnType<typeof mountWithQuery> | undefined;
async function show(slug: string) {
  Element.prototype.scrollIntoView = vi.fn();
  window.matchMedia = vi
    .fn()
    .mockReturnValue({ matches: true, addEventListener() {}, removeEventListener() {} }) as never;
  router.navigate('/admin/servers/settings/backends?backend=' + slug, {
    replace: true,
    scroll: false,
  });
  app = mountWithQuery(new QueryClient(), BackendsPage, {});
  flushSync();
  await tick();
}
afterEach(() => {
  if (app) unmount(app);
  app = undefined;
  document.body.innerHTML = '';
});

test('backend links select the correct inventory row and preserve scope on the trip to Nodes', async () => {
  await show('sample');
  const card = document.getElementById('backend-sample')!;
  expect(card.className).toContain('ring-2');
  expect(card.scrollIntoView).toHaveBeenCalled();
  expect(card.querySelector('a')?.getAttribute('href')).toBe('/admin/servers/nodes?backend=sample');
  expect(card.textContent).toContain('12 keys');
});

test('a missing backend link can be cleared without hiding the inventory', async () => {
  await show('gone');
  expect(document.body.textContent).toContain('no longer listed');
  const clear = Array.from(document.querySelectorAll('button')).find((b) =>
    b.textContent?.includes('Clear selection'),
  );
  clear!.click();
  flushSync();
  expect(router.search).not.toContain('backend=');
  expect(document.getElementById('backend-sample')).not.toBeNull();
});

test('edit keeps stored credentials blank and validates the map pair before saving', async () => {
  await show('sample');
  document.querySelector<HTMLButtonElement>('#backend-sample button')!.click();
  await tick();
  flushSync();
  expect(document.querySelector<HTMLInputElement>('#srv-token')!.value).toBe('');
  const lat = document.querySelector<HTMLInputElement>('#srv-location-lat')!;
  lat.value = '40';
  lat.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  expect(document.body.textContent).toContain('Enter both map coordinates');
  expect(
    [...document.querySelectorAll('button')].find((b) => b.textContent?.includes('Save changes'))
      ?.disabled,
  ).toBe(true);
});
