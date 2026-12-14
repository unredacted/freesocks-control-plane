import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import SetupPage from './SetupPage.svelte';

vi.hoisted(() => {
  window.matchMedia ??= ((media: string) => ({
    matches: false,
    media,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
  })) as never;
});

const backend = {
  slug: 'remnawave-primary',
  name: 'First',
  backend: 'remnawave',
  id: 'first',
  isActive: true,
  writable: true,
  observable: true,
};
let saved = false;
let managed = false;
let count = 0;
let checks = false;
let readyNames = 1;
let listEnabled = true;
const patches = vi.fn(async (_path: string, _body: unknown) => {
  checks = true;
  return { changedKeys: [] };
});
const family = () => ({
  slug: 'sample',
  label: 'Sample',
  enabled: listEnabled,
  formerSlugs: [],
  target: { address: 'site.example', port: 443 },
  counts: { ready: readyNames, waiting: 0, failing: 0 },
});
let state: 'failed' | 'ready' | null = null;
const mode = {
  name: 'Custom group',
  slug: 'freedom-ws',
  shape: { transport: 'ws', fronting: 'edge-l7' },
  acceptProxyProtocol: false,
  ws: { port: 8443, path: '/custom' },
};
const originDns = { accountId: 'dns', zoneId: 'zone' };
const posts = vi.fn(async (path: string, _body: unknown) => {
  if (path.endsWith('/start-list')) return { slug: 'sample', added: 1 };
  if (path.endsWith('/sni/families')) return {};
  if (path.endsWith('/cert')) return { ok: false, code: 'q_cert' };
  if (path.endsWith('/test-connection')) return { ok: true, keyCount: 0 };
  if (path.endsWith('/backend-servers')) {
    saved = true;
    return backend;
  }
  if (path.endsWith('/refresh')) return tree();
  if (path.endsWith('/manage-consent')) {
    managed = true;
    return { changedKeys: [] };
  }
  if (path.endsWith('/served-default')) return { served: false, changed: false, defaultMode: '' };
  if (path.endsWith('/setup'))
    return { exists: true, running: true, state: 'pending', modes: [mode] };
  throw new Error('Unexpected request');
});
function tree() {
  return { nodes: Array.from({ length: count }, () => ({ name: 'Sample' })), addresses: [] };
}
vi.mock('@client/lib/api', async (original) => ({
  ...(await original<typeof import('@client/lib/api')>()),
  apiClient: {
    get: async (path: string) => {
      if (path.endsWith('/servers/summary'))
        return {
          config: { 'manage.enabled': managed, 'manage.observe': managed },
          instances: saved ? [backend] : [],
        };
      if (path.endsWith('/setup'))
        return {
          exists: !!state,
          state,
          running: false,
          step: state === 'failed' ? 'profile' : null,
          code: 'servers.setup_failed',
          modes: state ? [mode] : [],
          profile: { name: 'Existing profile' },
          originDns,
          established: state === 'ready',
        };
      if (path.endsWith('/tree')) return tree();
      if (path.endsWith('/intents')) return { intents: [] };
      if (path.endsWith('/edges/summary'))
        return {
          relays: [
            {
              relay: {
                id: 'elsewhere',
                origin: { kind: 'panel-node', backendServerId: 'different' },
              },
            },
          ],
        };
      if (path.endsWith('/attention'))
        return {
          items: [],
          origins: [{ relayId: 'elsewhere', status: { kind: 'ok', published: 1 } }],
        };
      if (path.endsWith('/providers')) return { accounts: [] };
      if (path.endsWith('/sni/config'))
        return { config: { enabled: checks }, hunt: { enabled: false } };
      if (path.includes('/sni/families/')) return { family: family(), names: [] };
      if (path.endsWith('/families'))
        return {
          families: [family()],
        };
      if (path.endsWith('/connection-modes')) return { modes: [], families: [] };
      throw new Error('No fixture');
    },
    patch: (path: string, body: unknown) => patches(path, body),
    post: (path: string, body: unknown) => posts(path, body),
  },
}));
let app: ReturnType<typeof mountWithQuery> | undefined;
async function settle() {
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
}
async function show(search = '') {
  router.navigate('/admin/setup' + search, { replace: true });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, SetupPage, {} as never);
  await settle();
}
function button(label: string) {
  const b = [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);
  if (!b) throw new Error('Missing button ' + label);
  return b;
}
async function click(label: string) {
  button(label).click();
  await settle();
}
function type(suffix: string, value: string) {
  const input = document.querySelector<HTMLInputElement>('input[id$="-' + suffix + '"]')!;
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
}
afterEach(async () => {
  if (app) await unmount(app);
  app = undefined;
  document.body.innerHTML = '';
  saved = managed = false;
  state = null;
  count = 0;
  posts.mockClear();
  patches.mockClear();
  checks = false;
  readyNames = 1;
  listEnabled = true;
  backend.backend = 'remnawave';
  backend.writable = true;
});
describe('First-run backend setup', () => {
  test.each([true, false])(
    'saving respects the reviewed management choice (%s)',
    async (consent) => {
      await show();
      type('url', 'https://panel.example');
      type('token', 'sample-token');
      await click('Test connection');
      expect(posts).toHaveBeenCalledTimes(1);
      expect(saved).toBe(false);
      expect(document.body.textContent).not.toContain('sample-token');
      const checkbox = document.querySelector<HTMLInputElement>('[data-slot=manage-consent]')!;
      expect(checkbox.checked).toBe(true);
      if (!consent) checkbox.click();
      await click('Add backend');
      expect(managed).toBe(consent);
      expect(router.searchParams.get('step')).toBe('members');
      expect(router.search).not.toContain('sample-token');
      expect(document.querySelector('select[id$="-pick"]')).toBeNull();
      await click('Choose server names');
      expect(document.querySelector('select[id$="-pick"]')).toBeTruthy();
      document.querySelector<HTMLInputElement>('input[value="new"]')!.click();
      await settle();
      expect(document.querySelector('input[id$="-site"]')).toBeTruthy();
    },
  );
  test('an existing backend requires the exact slug before adoption', async () => {
    saved = true;
    count = 2;
    await show();
    type('typed', 'other');
    await settle();
    expect(button('Confirm adoption').disabled).toBe(true);
    type('typed', backend.slug);
    await settle();
    await click('Confirm adoption');
    expect(router.searchParams.get('adopt')).toBe('1');
    expect(posts).not.toHaveBeenCalled();
  });
  test('a stopped setup retries the saved request without substituting defaults', async () => {
    saved = managed = true;
    state = 'failed';
    await show();
    expect(document.body.textContent).toContain('Existing profile');
    await click('Try again');
    expect(posts).toHaveBeenCalledWith('/api/v1/admin/servers/' + backend.slug + '/setup', {
      profileName: 'Existing profile',
      modes: [mode],
      originDns,
      adopt: false,
    });
  });
  test('a ready backend with a node skips optional reach and finishes once', async () => {
    saved = managed = true;
    state = 'ready';
    count = 1;
    await show();
    expect(router.searchParams.get('step')).toBe('reach');
    await click('Skip for now');
    expect(router.searchParams.get('step')).toBe('done');
    expect(posts).not.toHaveBeenCalled();
    await click('Apply default');
    expect(posts).toHaveBeenCalledTimes(1);
    expect(posts.mock.calls[0]?.[0]).toMatch(/served-default$/);
  });

  test('route choices are reversible and never save or enable checks', async () => {
    saved = true;
    await show();
    const choose = (mode: string) =>
      document.querySelector<HTMLInputElement>('[data-mode="' + mode + '"] input')!.click();
    choose('freedom-ws');
    await settle();
    expect(router.searchParams.get('modes')).toContain('privacy-reality');
    expect(router.searchParams.get('modes')).toContain('freedom-ws');
    expect(document.querySelector('[data-slot=origin-dns]')).toBeNull();
    await click('Choose server names');
    await click('Back');
    choose('privacy-reality');
    await settle();
    await click('Choose DNS zone');
    expect(document.querySelector('[data-slot=origin-dns]')).toBeTruthy();
    expect(button('Review setup').disabled).toBe(true);
    await click('Back');
    choose('freedom-ws');
    await settle();
    expect(button('Continue').disabled).toBe(true);
    expect(posts).not.toHaveBeenCalled();
    expect(patches).not.toHaveBeenCalled();
  });
  test('reviewing a list preserves the draft and saves only on confirmation', async () => {
    saved = true;
    await show('?step=members&part=names');
    document.querySelector<HTMLInputElement>('input[value="new"]')!.click();
    await settle();
    type('site', 'site.example');
    const names = document.querySelector('textarea')!;
    names.value = 'A.example, a.example';
    names.dispatchEvent(new Event('input', { bubbles: true }));
    await click('Review list');
    expect(document.body.textContent).toContain('Turn on SNI checks for all lists');
    await click('Back');
    expect(document.querySelector('textarea')?.value).toBe('A.example, a.example');
    await click('Review list');
    expect(posts).not.toHaveBeenCalled();
    expect(patches).not.toHaveBeenCalled();
    await click('Save and check');
    expect(patches).toHaveBeenCalledWith('/api/v1/admin/edges/sni/config', { enabled: true });
    expect(posts).toHaveBeenCalledWith(
      '/api/v1/admin/edges/sni/start-list',
      expect.objectContaining({ targetAddress: 'site.example', names: ['a.example'] }),
    );
    expect(router.searchParams.get('list')).toBe('sample');
    await click('Review setup');
    expect(router.searchParams.get('step')).toBe('setup');
    expect(posts).toHaveBeenCalledTimes(1);
  });
  test('a kept list waits for explicit consent and an active passing name', async () => {
    saved = true;
    readyNames = 0;
    await show('?step=members&list=sample');
    expect(patches).not.toHaveBeenCalled();
    await click('Enable checks');
    expect(patches).toHaveBeenCalledTimes(1);
    expect(button('Review setup').disabled).toBe(true);
    expect(posts).not.toHaveBeenCalled();
  });
  test('a saved list can advance after explicitly enabling checks without saving it again', async () => {
    saved = true;
    await show('?step=members&list=sample');
    await click('Enable checks');
    expect(button('Review setup').disabled).toBe(false);
    await click('Review setup');
    expect(router.searchParams.get('step')).toBe('setup');
    expect(patches).toHaveBeenCalledTimes(1);
    expect(posts).not.toHaveBeenCalled();
  });
  test('a disabled list in an old URL cannot advance', async () => {
    saved = checks = true;
    listEnabled = false;
    await show('?step=members&list=sample');
    expect(button('Review setup').disabled).toBe(true);
  });
  test('discovery explains both switches and retains the saved list on failure', async () => {
    saved = true;
    await show('?step=members&part=names');
    document.querySelector<HTMLInputElement>('input[value="new"]')!.click();
    await settle();
    type('site', 'site.example');
    await click('Find names');
    expect(document.body.textContent).toContain('Turn on name discovery');
    expect(posts).not.toHaveBeenCalled();
    expect(patches).not.toHaveBeenCalled();
    await click('Save and find');
    expect(patches).toHaveBeenCalledWith('/api/v1/admin/edges/sni/config', {
      enabled: true,
      hunt: { enabled: true },
    });
    expect(posts.mock.calls.map(([path]) => path)).toEqual([
      '/api/v1/admin/edges/sni/families',
      '/api/v1/admin/edges/sni/hunt/families/first-site-example/cert',
    ]);
    expect(router.searchParams.get('list')).toBe('first-site-example');
    expect(document.querySelector('[role=alert]')).toBeTruthy();
  });
  test('a fresh review deep link cannot start setup with a missing prerequisite', async () => {
    saved = managed = true;
    await show('?step=setup&modes=privacy-reality');
    expect(button('Set up').disabled).toBe(true);
    expect(posts).not.toHaveBeenCalled();
  });
  test('a backend without write capability cannot enter the run from a deep link', async () => {
    saved = managed = true;
    backend.writable = false;
    await show('?step=setup');
    expect(document.body.textContent).toContain('read only');
    expect(document.body.textContent).not.toContain('Allow changes');
    expect(posts).not.toHaveBeenCalled();
  });
  test('Outline finishes without a default-mode write or node steps', async () => {
    saved = true;
    backend.backend = 'outline';
    await show();
    await click('Done');
    expect(document.body.textContent).toContain('Outline connected');
    expect(document.body.textContent).not.toContain('Apply default');
    expect(posts).not.toHaveBeenCalled();
  });
});
