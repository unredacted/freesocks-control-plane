import { flushSync, mount, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { edgesPaths } from './edges/lib/routes';
import { serversPaths } from './servers/lib/routes';
import AdminLayout from './AdminLayout.svelte';

vi.mock('./servers/setup/setupAutoOpen.svelte', () => ({ useSetupAutoOpen: () => {} }));
vi.mock('@client/lib/queries', async (original) => ({
  ...(await original<typeof import('@client/lib/queries')>()),
  adminStatusQuery: () => ({ data: undefined }),
  configQuery: () => ({ data: undefined }),
}));

let app: ReturnType<typeof mount> | undefined;
afterEach(async () => {
  if (app) await unmount(app);
  app = undefined;
  vi.restoreAllMocks();
});

test('every admin page shows the Servers group in the same sidebar', () => {
  vi.spyOn(window, 'matchMedia').mockImplementation(
    (query) => Object.assign(new EventTarget(), { media: query, matches: true }) as MediaQueryList,
  );
  router.navigate('/admin/users', { replace: true, scroll: false });
  app = mount(AdminLayout, { target: document.body });
  flushSync();
  const hrefs = [...document.querySelectorAll('aside nav[aria-label="Admin"] a')].map((a) =>
    a.getAttribute('href'),
  );
  // Dashboard, then the Servers group in place of the old single Servers link.
  expect(hrefs.slice(0, 8)).toEqual([
    '/admin/dashboard',
    serversPaths.overview(),
    serversPaths.nodes(),
    edgesPaths.countries(),
    edgesPaths.names(),
    edgesPaths.providers(),
    edgesPaths.settings(),
    serversPaths.backends(),
  ]);
  expect(
    [...document.querySelectorAll('nav a[aria-current="page"]')].map((a) => a.textContent?.trim()),
  ).toEqual(['Users']);
});
