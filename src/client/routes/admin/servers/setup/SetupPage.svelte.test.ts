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

const backend = { slug: 'remnawave-primary', name: 'First', backend: 'remnawave', id: 'first' };
let saved = false;
let managed = false;
let count = 0;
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
      if (path.endsWith('/attention')) return { items: [], origins: [] };
      if (path.endsWith('/providers')) return { accounts: [] };
      if (path.endsWith('/families'))
        return {
          families: [{ slug: 'sample', label: 'Sample', enabled: true, counts: { ready: 1 } }],
        };
      if (path.endsWith('/connection-modes')) return { modes: [], families: [] };
      throw new Error('No fixture');
    },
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
    expect(posts).toHaveBeenCalledTimes(1);
    expect(posts.mock.calls[0]?.[0]).toMatch(/served-default$/);
  });
});
