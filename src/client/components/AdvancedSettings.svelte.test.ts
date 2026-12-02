import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../testing/mountWithQuery';
import AdvancedSettings from './AdvancedSettings.svelte';

const setProfileSettings = vi.fn(async (settings: { ownResolver: boolean }) => ({
  profileSettings: settings,
}));
vi.mock('../lib/queries', async (original) => ({
  ...(await original<typeof import('../lib/queries')>()),
  setProfileSettings: (settings: { ownResolver: boolean }) => setProfileSettings(settings),
}));

// jsdom has no Web Animations: Svelte's slide transition finishes at once.
beforeAll(() => {
  Element.prototype.animate ??= function () {
    const animation = {
      onfinish: null as null | (() => void),
      cancel() {},
      finished: Promise.resolve(),
      currentTime: 0,
    };
    setTimeout(() => animation.onfinish?.(), 0);
    return animation as unknown as Animation;
  };
});

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  setProfileSettings.mockClear();
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

function show(ownResolver = false) {
  app = mountWithQuery(client, AdvancedSettings, { settings: { ownResolver } });
  flushSync();
}
const text = () => document.body.textContent ?? '';
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.includes(label))!;

describe('AdvancedSettings', () => {
  test('stays closed until the member accepts the warning', async () => {
    show();
    expect(text()).toContain('Advanced settings');
    expect(text()).not.toContain('I run my own DNS resolver');
    button('Advanced settings').click();
    flushSync();
    await tick();
    // The warning, not the settings.
    expect(text()).toContain('Change advanced settings?');
    expect(text()).not.toContain('I run my own DNS resolver');
    button('Show advanced settings').click();
    flushSync();
    await tick();
    expect(text()).toContain('I run my own DNS resolver');
    // The hint that the app's own TUN setting still hijacks DNS.
    expect(text()).toContain('set this DNS hijack in their own settings');
    expect(text()).not.toContain('—');
  });

  test('cancelling the warning keeps the settings closed', async () => {
    show();
    button('Advanced settings').click();
    flushSync();
    await tick();
    button('Cancel').click();
    flushSync();
    await tick();
    expect(text()).not.toContain('I run my own DNS resolver');
  });

  test('the switch saves the setting', async () => {
    show();
    button('Advanced settings').click();
    flushSync();
    await tick();
    button('Show advanced settings').click();
    flushSync();
    await tick();
    const toggle = document.querySelector<HTMLButtonElement>('[role="switch"]')!;
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    toggle.click();
    flushSync();
    await tick();
    expect(setProfileSettings).toHaveBeenCalledWith({ ownResolver: true });
  });

  test('a setting already on is marked on the closed card', () => {
    show(true);
    expect(text()).toContain('Changed');
    expect(text()).not.toContain('I run my own DNS resolver');
  });
});
