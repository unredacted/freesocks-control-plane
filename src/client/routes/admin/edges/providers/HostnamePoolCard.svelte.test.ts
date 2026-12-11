import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import type { EdgeProviderAccountAdmin } from '../../../../../shared/contracts/edges';
import { updateProvider } from '../../../../lib/edgesApi';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import HostnamePoolCard from './HostnamePoolCard.svelte';

vi.mock('../../../../lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../lib/edgesApi')>()),
  updateProvider: vi.fn(),
}));

const account = (pool: EdgeProviderAccountAdmin['hostnamePool']) =>
  ({
    id: 'acc1',
    provider: 'projectShield',
    name: 'Shield site',
    settings: { siteId: '1234567890123456', hostnames: (pool ?? []).map((p) => p.hostname) },
    hostnamePool: pool,
  }) as unknown as EdgeProviderAccountAdmin;

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;

function show(pool: EdgeProviderAccountAdmin['hostnamePool']) {
  app = mountWithQuery(client, HostnamePoolCard, { account: account(pool) });
  flushSync();
  return document.body;
}
const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const button = (name: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent!.trim() === name)!;

beforeEach(() => {
  vi.mocked(updateProvider).mockReset().mockResolvedValue({ ok: true });
  client = new QueryClient();
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  document.body.innerHTML = '';
});

describe('HostnamePoolCard', () => {
  test('each name with its state, how many are left, and Offer again only on a taken one', () => {
    show([
      { hostname: 'one.example.org', state: 'taken' },
      { hostname: 'two.example.org', state: 'free' },
      { hostname: 'x.example.net', state: 'other_zone' },
    ]);
    expect(text()).toContain('Hostnames on the site');
    expect(text()).toContain('1 of 3 left');
    expect(text()).toContain('one.example.org');
    expect(text()).toContain('Taken');
    expect(text()).toContain('Free');
    expect(text()).toContain('No zone');
    expect(
      [...document.querySelectorAll('button')].filter((b) => /Offer again/.test(b.textContent!)),
    ).toHaveLength(1);
  });

  test('an empty list says what to do first', () => {
    show([]);
    expect(text()).toContain('No hostname listed');
    expect(text()).toContain("Add a hostname to the site in the provider's dashboard");
  });

  test('Offer again releases that one name', async () => {
    show([{ hostname: 'one.example.org', state: 'taken' }]);
    button('Offer again').click();
    await vi.waitFor(() => expect(updateProvider).toHaveBeenCalledTimes(1));
    expect(updateProvider).toHaveBeenCalledWith('acc1', {
      releaseHostnames: ['one.example.org'],
    });
  });

  test('editing saves the whole list, cleaned, with the account settings kept', async () => {
    show([{ hostname: 'one.example.org', state: 'free' }]);
    button('Edit list').click();
    flushSync();
    const area = document.querySelector('textarea')!;
    expect(area.value).toBe('one.example.org');
    // Nothing changed yet: nothing to save.
    expect(button('Save list').disabled).toBe(true);
    area.value = 'one.example.org\nTwo.Example.org.';
    area.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(button('Save list').disabled).toBe(false);
    button('Save list').click();
    await vi.waitFor(() => expect(updateProvider).toHaveBeenCalledTimes(1));
    expect(updateProvider).toHaveBeenCalledWith('acc1', {
      settings: {
        siteId: '1234567890123456',
        hostnames: ['one.example.org', 'two.example.org'],
      },
    });
  });

  test('a line that is not a hostname under a zone cannot be saved', () => {
    show([]);
    button('Edit list').click();
    flushSync();
    const area = document.querySelector('textarea')!;
    area.value = '*.example.org';
    area.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(document.querySelector('[role="alert"]')!.textContent).toContain('*.example.org');
    expect(button('Save list').disabled).toBe(true);
  });
});
