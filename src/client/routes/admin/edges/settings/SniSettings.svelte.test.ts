import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import type { SniConfigView } from '../../../../../shared/contracts/sni';
import { apiClient } from '@client/lib/api';
import { patchSniConfig, sniKeys } from '@client/lib/sniApi';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import SniSettings from './SniSettings.svelte';
import { KNOBS } from '../names/lib/sniKnobs';

vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  patchSniConfig: vi.fn(),
  invalidateSni: vi.fn(),
}));

const dflt = (group: string) =>
  Object.fromEntries(KNOBS.filter((k) => k.group === group).map((k) => [k.key, k.default]));
const config: SniConfigView = {
  config: {
    enabled: true,
    autoConfirm: false,
    curatedCountries: [],
    ...dflt('lists'),
    qualifyPerTick: 60,
  } as unknown as SniConfigView['config'],
  vantage: {
    enabled: false,
    countries: [],
    sources: { globalping: true, ripeatlas: false },
    autoApply: false,
    realHost: false,
    ...dflt('checks'),
  } as unknown as SniConfigView['vantage'],
  hunt: { enabled: false, ...dflt('find') } as SniConfigView['hunt'],
  vantageSources: { globalping: true, ripeatlas: false },
};

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;
beforeEach(() => {
  vi.mocked(patchSniConfig).mockResolvedValue({ changedKeys: [] });
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(sniKeys.config, config);
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  vi.restoreAllMocks();
  vi.mocked(patchSniConfig).mockReset();
});

const text = () => document.body.textContent ?? '';
const field = (label: string) => {
  const l = [...document.querySelectorAll('label')].find((x) => x.textContent?.trim() === label)!;
  return document.getElementById(l.getAttribute('for')!) as HTMLInputElement;
};
const type = (label: string, value: string) => {
  const el = field(label);
  el.value = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
};

const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)!;
const review = async () => {
  button('Review & save').click();
  await tick();
  expect(document.querySelector('[role=alertdialog]')).not.toBeNull();
};

describe('SNI numbers', () => {
  test('one block at a time, with individual defaults and explicit reset preview', async () => {
    app = mountWithQuery(client, SniSettings, { group: 'lists' });
    flushSync();
    expect(field('SNIs checked each run').value).toBe('60');
    expect(text()).toContain('1 changed from default');
    expect(text()).not.toContain('Checks an hour');
    button('Other list checks').click();
    flushSync();
    for (const k of KNOBS.filter((k) => k.group === 'lists')) expect(field(k.label)).toBeTruthy();
    button('Use the defaults').click();
    flushSync();
    expect(field('SNIs checked each run').value).toBe('40');
    await review();
    expect(document.querySelector('[role=alertdialog]')?.textContent).toMatch(/60.*40/);
    expect(patchSniConfig).not.toHaveBeenCalled();
    button('Keep editing').click();
    await tick();
    button('Discard edit').click();
    flushSync();
    expect(field('SNIs checked each run').value).toBe('60');
  });
  test('blocks invalid input and sends only the displayed block after review', async () => {
    vi.spyOn(apiClient, 'get').mockResolvedValue(config as never);
    app = mountWithQuery(client, SniSettings, { group: 'checks' });
    flushSync();
    type('Checks an hour', '500');
    expect(text()).toContain('A whole number from 0 to 120.');
    expect(button('Review & save').disabled).toBe(true);
    type('Checks an hour', '24');
    await review();
    expect(patchSniConfig).not.toHaveBeenCalled();
    button('Save').click();
    await vi.waitFor(() =>
      expect(patchSniConfig).toHaveBeenCalledWith({ vantage: { hourlyBudget: 24 } }),
    );
  });
  test('keeps a failed edit and locks the controls during a slow write', async () => {
    let fail!: (reason: Error) => void;
    vi.mocked(patchSniConfig).mockImplementationOnce(
      () =>
        new Promise((_, reject) => {
          fail = reject;
        }),
    );
    app = mountWithQuery(client, SniSettings, { group: 'lists' });
    flushSync();
    type('SNIs checked each run', '41');
    await review();
    button('Save').click();
    await tick();
    expect(field('SNIs checked each run').matches(':disabled')).toBe(true);
    expect(button('Discard edit').disabled).toBe(true);
    fail(new Error('synthetic failure'));
    await vi.waitFor(() => expect(text()).toContain('Save failed'));
    expect(field('SNIs checked each run').value).toBe('41');
    expect(button('Review & save').disabled).toBe(false);
    expect(patchSniConfig).toHaveBeenCalledWith({ qualifyPerTick: 41 });
  });
});
