import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import AddBackendDialog from './AddBackendDialog.svelte';

/**
 * Add a backend against canned answers: the connection test passes, and the
 * add itself is whatever each test puts in `addAnswer`.
 */
let addAnswer: () => Promise<unknown> = () => Promise.reject(new Error('no add'));

vi.mock('@client/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/api')>()),
  apiClient: {
    get: (path: string) =>
      path === '/api/v1/admin/servers/summary'
        ? Promise.resolve({
            config: { 'manage.observe': true, 'manage.enabled': true },
            instances: [],
          })
        : Promise.reject(new Error(`no ${path}`)),
    post: (path: string) => {
      if (path === '/api/v1/admin/backend-servers/test-connection')
        return Promise.resolve({ ok: true, keyCount: 0 });
      if (path === '/api/v1/admin/backend-servers') return addAnswer();
      return Promise.reject(new Error(`no ${path}`));
    },
    patch: () => Promise.reject(new Error('no writes')),
    put: () => Promise.reject(new Error('no writes')),
    delete: () => Promise.reject(new Error('no writes')),
  },
}));

let app: ReturnType<typeof mountWithQuery> | null = null;

async function settle() {
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
}
const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);
function type(suffix: string, value: string) {
  const input = document.querySelector<HTMLInputElement>(`input[id$="-${suffix}"]`);
  if (!input) throw new Error(`no input ${suffix}`);
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

async function openAndCheck() {
  const props = $state({ open: true, accounts: [] });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, AddBackendDialog, props as never);
  await settle();
  type('name', 'eu-1');
  type('url', 'https://panel.example.org');
  type('token', 'secret');
  await settle();
  button('Continue')!.click();
  await settle();
  return props;
}

afterEach(() => {
  addAnswer = () => Promise.reject(new Error('no add'));
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('Add a backend', () => {
  test('Back stays after a failed add, and the next add tries again', async () => {
    await openAndCheck();
    expect(text()).toContain('Step 2 of 3');
    addAnswer = () => Promise.reject(new Error('That slug is taken.'));
    button('Add backend')!.click();
    await settle();
    expect(text()).toContain('Something went wrong');
    expect(button('Back')).toBeDefined();

    button('Back')!.click();
    await settle();
    expect(text()).toContain('Step 1 of 3');
    button('Continue')!.click();
    await settle();
    expect(button('Add backend')?.disabled).toBe(false);
  });

  test('an add from an earlier opening does not fill the new form', async () => {
    const props = await openAndCheck();
    let finish: (v: unknown) => void = () => {};
    addAnswer = () => new Promise((r) => (finish = r));
    button('Add backend')!.click();
    await settle();

    props.open = false;
    await settle();
    props.open = true;
    await settle();
    finish({ slug: 'eu-1', name: 'eu-1' });
    await settle();

    expect(text()).toContain('Step 1 of 3');
    type('name', 'eu-2');
    type('url', 'https://panel.example.org');
    type('token', 'secret');
    await settle();
    button('Continue')!.click();
    await settle();
    expect(button('Add backend')).toBeDefined();
  });
});
