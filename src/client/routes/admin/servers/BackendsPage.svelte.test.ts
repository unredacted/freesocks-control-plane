import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../testing/mountWithQuery';
import BackendsSettings from './BackendsSettings.svelte';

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
let rows = [backend];
let ready = false;
vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminBackendServersQuery: () => ({ data: rows }),
  adminTiersQuery: () => ({ data: [] }),
  adminLoggingLastCheckQuery: () => ({ data: { lastCheck: null } }),
}));
vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  providersQuery: () => ({ data: { accounts: [] } }),
}));
vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  serverSummaryQuery: () => ({
    data: {
      instances: rows.map((b) => ({ ...b, setUp: ready, observable: true, writable: true })),
    },
  }),
  egressQuery: () => ({ isPending: true }),
  resolverQuery: () => ({ isPending: true }),
  setupQuery: () => ({ isPending: true }),
}));

let app: ReturnType<typeof mountWithQuery> | undefined;
async function show(slug: string, tab = '') {
  Element.prototype.scrollIntoView = vi.fn();
  window.matchMedia = vi
    .fn()
    .mockReturnValue({ matches: true, addEventListener() {}, removeEventListener() {} }) as never;
  router.navigate(`/admin/servers/settings/backends?${tab ? `tab=${tab}&` : ''}backend=${slug}`, {
    replace: true,
    scroll: false,
  });
  app = mountWithQuery(new QueryClient(), BackendsSettings, {});
  flushSync();
  await tick();
}
afterEach(() => {
  if (app) unmount(app);
  app = undefined;
  document.body.innerHTML = '';
  rows = [backend];
  ready = false;
});

test('backend links select the correct inventory row and preserve scope on the trip to Nodes', async () => {
  await show('sample');
  const card = document.getElementById('backend-sample')!;
  expect(card.className).toContain('ring-2');
  expect(card.scrollIntoView).toHaveBeenCalled();
  expect(card.querySelector('a[href="/admin/setup?backend=sample"]')?.textContent?.trim()).toBe(
    'Continue setup',
  );
  expect(card.querySelector('a[href="/admin/servers/nodes?backend=sample"]')).toBeTruthy();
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

const tabLinks = () =>
  [...document.querySelectorAll<HTMLAnchorElement>('[data-testid="backends-tabs"] a')].map((a) => [
    a.textContent?.trim(),
    a.getAttribute('href'),
  ]);
const text = () => document.body.textContent ?? '';

test('Backends, Mode pools, Logging privacy, Egress routes and Node DNS are tabs of one page', async () => {
  rows = [];
  await show('');
  expect(tabLinks()).toEqual([
    ['Backends', '/admin/servers/settings/backends'],
    ['Mode pools', '/admin/servers/settings/backends?tab=pools'],
    ['Logging privacy', '/admin/servers/settings/backends?tab=logging'],
    ['Egress routes', '/admin/servers/settings/backends?tab=egress'],
    ['Node DNS', '/admin/servers/settings/backends?tab=resolver'],
  ]);
  expect(document.querySelector('a[href="/admin/setup"]')?.textContent?.trim()).toBe('Set up FCP');
  // What holds for every backend is a tab of its own, never under the list.
  expect(text()).not.toContain('Node logging privacy');
  document.querySelector<HTMLAnchorElement>('a[href$="tab=logging"]')!.click();
  flushSync();
  await tick();
  expect(router.search).toBe('?tab=logging');
  expect(text()).toContain('Node logging privacy');
  expect(document.querySelector('a[href="/admin/setup"]')).toBeNull();
  document.querySelector<HTMLAnchorElement>('a[href$="tab=egress"]')!.click();
  flushSync();
  await tick();
  expect(text()).toContain('Egress routes');
  expect(text()).not.toContain('Node logging privacy');
  expect(document.querySelector('[aria-current="page"]')?.textContent?.trim()).toBe(
    'Egress routes',
  );
  document.querySelector<HTMLAnchorElement>('a[href$="tab=resolver"]')!.click();
  flushSync();
  await tick();
  expect(router.search).toBe('?tab=resolver');
  expect(document.querySelector('[aria-current="page"]')?.textContent?.trim()).toBe('Node DNS');
});

test('Egress routes stays mounted behind the other tabs, so its draft survives a switch', async () => {
  rows = [];
  await show('', 'egress');
  const card = () =>
    [...document.querySelectorAll('[hidden]')].find((el) =>
      el.textContent?.includes('Egress routes'),
    );
  expect(card()).toBeUndefined();
  const egress = [...document.querySelectorAll('[data-slot="card-head"]')].find((el) =>
    el.textContent?.includes('Egress routes'),
  );
  document.querySelector<HTMLAnchorElement>('a[href$="tab=logging"]')!.click();
  flushSync();
  await tick();
  expect(card()).toBeTruthy();
  // The same element, not a new one: nothing was unmounted.
  expect(egress?.isConnected).toBe(true);
});

test('a tab link drops the other tab query and a ready panel links to Nodes', async () => {
  ready = true;
  await show('sample', 'logging');
  expect(text()).toContain('Node logging privacy');
  document.querySelector<HTMLAnchorElement>('[data-testid="backends-tabs"] a')!.click();
  flushSync();
  await tick();
  expect(router.search).toBe('');
  expect(document.querySelector('a[href*="/admin/setup"]')).toBeNull();
  expect(document.querySelector('a[href="/admin/servers/nodes?backend=sample"]')).toBeTruthy();
});

test('filters large inventories by slug and status and resets when a new backend is linked', async () => {
  rows = Array.from({ length: 6 }, (_, i) => ({
    ...backend,
    id: String(i),
    slug: 'pool-' + i,
    isActive: i !== 0,
  }));
  await show('pool-0');
  const search = document.querySelector<HTMLInputElement>('[aria-label="Search backends"]')!;
  const filter = document.querySelector<HTMLSelectElement>('[aria-label="Filter backends"]')!;
  const ids = () =>
    Array.from(document.querySelectorAll('[data-slot="backend-settings-card"]'), (el) => el.id);
  search.value = 'POOL-4';
  search.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  expect(ids()).toEqual(['backend-pool-4']);
  filter.value = 'Off';
  filter.dispatchEvent(new Event('change', { bubbles: true }));
  flushSync();
  expect(ids()).toEqual([]);
  expect(document.body.textContent).toContain('No matching backends');
  expect(router.search).toBe('?backend=pool-0');
  router.navigate('/admin/servers/settings/backends?backend=pool-2', {
    replace: true,
    scroll: false,
  });
  await tick();
  flushSync();
  expect(ids()).toHaveLength(6);
  expect(document.getElementById('backend-pool-2')!.className).toContain('ring-2');
});
