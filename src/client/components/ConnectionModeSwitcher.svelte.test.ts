/**
 * Switching a key's mode: the warning on the way into a Privacy mode from a
 * censored country, and what a member leaving a raw configuration is told.
 */
import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { mountWithQuery } from '../testing/mountWithQuery';
import type { PickerMode } from '../lib/connectionModeGroups';
import ConnectionModeSwitcher from './ConnectionModeSwitcher.svelte';

vi.mock('@client/lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('@client/lib/api')>();
  return { ...real, apiClient: { ...real.apiClient, post: vi.fn() } };
});

const mode = (id: string, family: string, deliveryStyle: 'url' | 'rawConfig'): PickerMode => ({
  id,
  family,
  available: true,
  availableBackends: ['remnawave'],
  deliveryStyle,
  description: null,
  isDefault: false,
  isFamilyDefault: false,
  label: null,
});
const MODES = [
  mode('freedom-ws', 'freedom', 'url'),
  mode('freedom-reality', 'freedom', 'rawConfig'),
  mode('privacy-reality', 'privacy', 'rawConfig'),
  mode('privacy-hysteria', 'privacy', 'rawConfig'),
];

let client: QueryClient;
let app: (ReturnType<typeof mountWithQuery> & { switchTo?: (id: string) => void }) | null = null;
beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  vi.mocked(apiClient.post).mockReset();
  vi.mocked(apiClient.post).mockRejectedValue(new Error('not under test'));
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  document.body.innerHTML = '';
});

const button = (label: string) =>
  [...document.querySelectorAll<HTMLButtonElement>('button')].find((b) =>
    b.textContent?.trim().startsWith(label),
  );
const settle = async () => {
  for (let i = 0; i < 5; i++) {
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
};
const warning = () => document.querySelector('[data-testid="privacy-warning"]');

/** Mount with a key on `selected`, then pick the other family's card. */
async function pick(selected: string, card: string, warnCountry: string | null) {
  app = mountWithQuery(client, ConnectionModeSwitcher, {
    modes: MODES,
    families: [{ id: 'freedom' }, { id: 'privacy' }],
    selected,
    serverBacked: true,
    warnCountry,
  } as never);
  await settle();
  button(card)!.click();
  await settle();
  expect(document.querySelector('[role="dialog"]'), 'the dialog asks first').not.toBeNull();
}

describe('into a Privacy mode', () => {
  test('from a censored country: a warning, and staying is the main button', async () => {
    await pick('freedom-ws', 'Privacy Mode', 'IR');
    expect(warning()?.textContent).toContain("Privacy Mode probably won't connect from Iran");
    button('Stay on Freedom Mode')!.click();
    await settle();
    expect(apiClient.post).not.toHaveBeenCalled();
  });

  test('the choice stays theirs', async () => {
    await pick('freedom-ws', 'Privacy Mode', 'IR');
    button('Use Privacy Mode anyway')!.click();
    await settle();
    expect(vi.mocked(apiClient.post).mock.calls[0]?.slice(0, 2)).toEqual([
      '/api/v1/account/switch-mode',
      { modeId: 'privacy-reality', confirm: true, keepUnsealedUrls: false },
    ]);
  });

  test('no censored country: the plain dialog', async () => {
    await pick('freedom-ws', 'Privacy Mode', null);
    expect(warning()).toBeNull();
    expect(button('Switch mode')).toBeDefined();
  });
});

describe('out of a mode', () => {
  test('a raw configuration stops working, and the dialog says so', async () => {
    await pick('privacy-reality', 'Freedom Mode', 'IR');
    expect(warning(), 'Freedom is never warned about').toBeNull();
    const dialog = document.querySelector('[role="dialog"]')!.textContent!;
    expect(dialog).toContain('The configuration in your app will stop working');
    expect(dialog).not.toContain('nothing to re-import');
  });
});
