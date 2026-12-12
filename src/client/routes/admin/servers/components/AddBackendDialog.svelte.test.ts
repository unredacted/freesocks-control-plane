import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import AddBackendDialog from './AddBackendDialog.svelte';

/**
 * Add a backend against canned answers: the connection test passes, and the
 * add itself is whatever each test puts in `addAnswer`.
 */
const testAnswer = vi.fn(async () => ({ ok: true, keyCount: 0 }));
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
      if (path === '/api/v1/admin/backend-servers/test-connection') return testAnswer();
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
  button('Test connection')!.click();
  await settle();
  return props;
}

afterEach(() => {
  testAnswer.mockClear();
  addAnswer = () => Promise.reject(new Error('no add'));
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('Add a backend', () => {
  test('a failed test cannot save, and Back keeps the values for a fresh test', async () => {
    testAnswer.mockRejectedValueOnce(new Error('Offline'));
    const save = vi.fn(async () => ({ slug: 'eu-1', name: 'EU' }));
    addAnswer = save;
    await openAndCheck();
    expect(button('Add backend')).toBeUndefined();
    expect(button('Test again')).toBeDefined();
    await settle();
    button('Back')!.click();
    await settle();
    expect(document.querySelector<HTMLInputElement>('input[id$="-name"]')?.value).toBe('eu-1');
    type('url', 'https://other.example/path');
    button('Test connection')!.click();
    await settle();
    expect(testAnswer).toHaveBeenCalledTimes(2);
    expect(text()).toContain('other.example');
    expect(text()).not.toContain('/path');
    expect(text()).not.toContain('secret');
    expect(save).not.toHaveBeenCalled();
    expect(document.querySelector('[data-slot=manage-consent]')).toBeNull();
    button('Add backend')!.click();
    await settle();
    expect(save).toHaveBeenCalledTimes(1);
    expect(text()).toContain('could not read the nodes');
    expect(button('Choose modes')).toBeDefined();
  });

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
    button('Test connection')!.click();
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
    button('Test connection')!.click();
    await settle();
    expect(button('Add backend')).toBeDefined();
  });
});
