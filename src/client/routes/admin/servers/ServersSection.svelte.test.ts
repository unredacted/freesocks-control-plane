import { flushSync, mount, tick, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { edgesPaths } from '../edges/lib/routes';
import { serversPaths } from './lib/routes';
import ServersSection from './ServersSection.svelte';

// Exercise the actual route resolver, sidebar, drawer and router without mounting
// the data feeds or editors on the shared Edges pages.
vi.mock('../edges/EdgesPages.svelte', () => ({ default: () => {} }));
vi.mock('./components/ServersTopbar.svelte', () => ({ default: () => {} }));
vi.mock('./NodePage.svelte', () => ({ default: () => {} }));
vi.mock('./BackendsSettings.svelte', () => ({ default: () => {} }));
vi.mock('./ServersHome.svelte', () => ({ default: () => {} }));
vi.mock('./setup/setupAutoOpen.svelte', () => ({ useSetupAutoOpen: () => {} }));
vi.mock('@client/lib/queries', async (original) => ({
  ...(await original<typeof import('@client/lib/queries')>()),
  adminStatusQuery: () => ({ data: undefined }),
  configQuery: () => ({ data: undefined }),
}));
vi.mock('@client/lib/serversApi', async (original) => ({
  ...(await original<typeof import('@client/lib/serversApi')>()),
  serverSummaryQuery: () => ({ data: { instances: [{ slug: 'panel-a' }] } }),
}));

let app: ReturnType<typeof mount> | undefined;
afterEach(async () => {
  if (app) await unmount(app);
  app = undefined;
  vi.restoreAllMocks();
});

function render(href: string, desktop: boolean) {
  vi.spyOn(window, 'matchMedia').mockImplementation(
    (query) =>
      Object.assign(new EventTarget(), {
        media: query,
        matches: desktop || query.includes('reduced-motion'),
      }) as MediaQueryList,
  );
  router.navigate(href, { replace: true, scroll: false });
  app = mount(ServersSection, { target: document.body });
  flushSync();
}

const link = (href: string) => document.querySelector<HTMLAnchorElement>(`nav a[href="${href}"]`);
const current = () =>
  [...document.querySelectorAll('nav a[aria-current="page"]')].map((a) => a.textContent?.trim());
const groupLinks = (name: string) => {
  const trigger = [...document.querySelectorAll('nav[aria-label="Admin"] button')].find(
    (b) => b.textContent?.trim() === name,
  );
  const content = document.getElementById(trigger?.getAttribute('aria-controls') ?? '');
  return [...(content?.querySelectorAll('a') ?? [])].map((a) => a.getAttribute('href'));
};

test('Servers pages use the one admin sidebar, with a Servers group and one active entry', () => {
  render(edgesPaths.node('origin') + '?backend=panel-a', true);
  expect(document.querySelector('[data-slot="sheet-trigger"]')).toBeNull();
  // No second navigation: the sidebar is the admin one every page has.
  expect(
    [...document.querySelectorAll('aside nav')].map((n) => n.getAttribute('aria-label')),
  ).toEqual(['Admin']);
  expect(groupLinks('Servers')).toEqual([
    serversPaths.overview(),
    serversPaths.nodes({ backend: 'panel-a' }),
    edgesPaths.countries(),
    edgesPaths.names(),
    edgesPaths.providers(),
    edgesPaths.settings(),
    serversPaths.backends(),
  ]);
  expect(current()).toEqual(['Nodes']);
  expect(link('/admin/dashboard')).not.toBeNull();
  expect(link('/admin/users')).not.toBeNull();
  expect(document.querySelectorAll(`a[href="${serversPaths.overview()}"]`)).toHaveLength(1);
  for (const [href, entry] of [
    [edgesPaths.templates(), 'Providers'],
    [edgesPaths.provider('a1'), 'Providers'],
    [serversPaths.node('u1'), 'Nodes'],
    [edgesPaths.country('IR'), 'Countries'],
    [edgesPaths.reachability(), 'Countries'],
    [edgesPaths.family('f1'), 'SNIs'],
    [serversPaths.pools(), 'Backends'],
    [serversPaths.overview(), 'Overview'],
  ] as const) {
    router.navigate(href, { scroll: false });
    flushSync();
    expect(current(), href).toEqual([entry]);
  }
});

test('the labelled drawer uses the same routes and lets the editor guard navigation', async () => {
  const advanced = edgesPaths.settings({ group: 'snis' });
  render(advanced, false);
  const trigger = document.querySelector<HTMLButtonElement>('[data-slot="sheet-trigger"]')!;
  expect(trigger.textContent).toContain('Menu');
  expect(trigger.getAttribute('aria-label')).toBe('Menu for admin');
  expect(document.querySelector('aside')).toBeNull();
  trigger.click();
  await tick();
  expect(document.querySelector('[role="dialog"] nav[aria-label="Admin"]')).not.toBeNull();
  expect(current()).toEqual(['Settings']);
  const guard = vi.fn();
  const stop = router.beforeNavigate(guard);
  try {
    link(serversPaths.backends())!.click();
    await tick();
    expect(guard).toHaveBeenCalledOnce();
    expect(router.pathname + router.search).toBe(advanced);
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
  } finally {
    stop();
  }
});
