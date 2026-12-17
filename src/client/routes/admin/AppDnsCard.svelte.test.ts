import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../../testing/mountWithQuery';
import AppDnsCard from './AppDnsCard.svelte';

/** The DNS card: shows the tunnel resolver in force, saves what was typed, resets. */
const DEFAULTS = { tunnel: '1.1.1.1' };
let view: Record<string, unknown> = {};
const patches: Record<string, unknown>[] = [];

vi.mock('@client/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/api')>()),
  apiClient: {
    get: () => Promise.resolve(view),
    patch: (_path: string, body: Record<string, unknown>) => {
      patches.push(body);
      view =
        body.reset === true
          ? { ...DEFAULTS, defaults: DEFAULTS }
          : { tunnel: body.tunnel, defaults: DEFAULTS };
      return Promise.resolve(view);
    },
  },
}));

let app: ReturnType<typeof mountWithQuery> | null = null;

async function settle() {
  for (let i = 0; i < 8; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
}
async function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, AppDnsCard, {});
  await settle();
}
const input = (id: string) => document.getElementById(id) as HTMLInputElement;
async function type(id: string, value: string) {
  const el = input(id);
  el.value = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  await settle();
}
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)!;

afterEach(() => {
  patches.length = 0;
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('AppDnsCard', () => {
  test('shows the tunnel resolver in force and no field for the member’s network', async () => {
    view = { ...DEFAULTS, defaults: DEFAULTS };
    await mount();
    expect(input('app-dns-tunnel').value).toBe('1.1.1.1');
    // The configs name no resolver for the member's own network.
    expect(document.getElementById('app-dns-direct')).toBeNull();
    expect(button('Save resolver').disabled).toBe(true);
    expect(button('Reset to default').disabled).toBe(true);
  });

  test('saves the tunnel resolver as typed, trimmed', async () => {
    view = { ...DEFAULTS, defaults: DEFAULTS };
    await mount();
    await type('app-dns-tunnel', ' 9.9.9.9 ');
    expect(button('Save resolver').disabled).toBe(false);
    button('Save resolver').click();
    await settle();
    expect(patches).toEqual([{ tunnel: '9.9.9.9' }]);
    // The card shows what the server stored, and the save has nothing left to send.
    expect(input('app-dns-tunnel').value).toBe('9.9.9.9');
    expect(button('Save resolver').disabled).toBe(true);
    expect(button('Reset to default').disabled).toBe(false);
  });

  test('reset sends reset alone and shows the default again', async () => {
    view = { tunnel: '9.9.9.9', defaults: DEFAULTS };
    await mount();
    expect(button('Reset to default').disabled).toBe(false);
    button('Reset to default').click();
    await settle();
    expect(patches).toEqual([{ reset: true }]);
    expect(input('app-dns-tunnel').value).toBe('1.1.1.1');
    expect(button('Reset to default').disabled).toBe(true);
  });
});
