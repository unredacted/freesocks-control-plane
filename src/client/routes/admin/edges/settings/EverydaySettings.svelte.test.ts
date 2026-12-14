import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import {
  EDGE_CONFIG_BOUNDS,
  EDGE_DEFAULTS,
  flattenEdgeConfig,
} from '../../../../../../convex/lib/edgeConfig';
import { patchEdgeConfig, setEdgeAutomation } from '@client/lib/edgesApi';
import { patchServerConfig } from '@client/lib/serversApi';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import EverydaySettings from './EverydaySettings.svelte';
import { EVERYDAY, EVERYDAY_HEADINGS } from './everyday';

const loaded = <T>(data: T) => ({
  isPending: false,
  isError: false,
  error: null,
  data,
  refetch: () => Promise.resolve(),
});
const pending = () => ({ isPending: true, isError: false, data: undefined });

const view = () => ({
  config: structuredClone(EDGE_DEFAULTS),
  secrets: { globalpingToken: false, ripeAtlasKey: false },
  families: [],
  bounds: EDGE_CONFIG_BOUNDS,
  defaults: flattenEdgeConfig(EDGE_DEFAULTS),
  nameZones: [],
});

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  edgeConfigQuery: () => loaded(view()),
  maintenanceQuery: () => loaded({ frozen: false, reason: null, since: null }),
  clientCheckStatusQuery: () => pending(),
  providersQuery: () =>
    loaded({
      accounts: [
        {
          name: 'Acc A',
          cost: {
            currency: 'EUR',
            monthlyCap: 90,
            spend: {
              totals: [{ currency: 'EUR', monthly: 38 }],
              unpriced: 0,
              plusTraffic: false,
              monthly: 38,
              atCap: false,
            },
          },
        },
      ],
    }),
  patchEdgeConfig: vi.fn().mockResolvedValue({ changedKeys: ['x'], warnings: [] }),
  setEdgeAutomation: vi.fn().mockResolvedValue({ on: true, changedKeys: [] }),
}));
vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  serverSummaryQuery: () =>
    loaded({
      config: { 'manage.observe': true, 'manage.enabled': false },
      instances: [{ slug: 'a', observable: true, writable: true }],
    }),
  patchServerConfig: vi.fn().mockResolvedValue({}),
}));
vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  sniConfigQuery: () => loaded({ config: { enabled: true } }),
}));

let app: ReturnType<typeof mountWithQuery> | null = null;
async function mount(url = '/admin/servers/settings') {
  router.navigate(url, { replace: true, scroll: false });
  app = mountWithQuery(new QueryClient(), EverydaySettings, {});
  flushSync();
  await tick();
}
const RETIRING = 'Retiring time of a replaced address';
// The default retiring time (1440 min) reads and is typed in hours (./minutes.ts).
const DEFAULT_HOURS = EDGE_DEFAULTS.drainMinutes / 60;
const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');
const rows = () => [...document.querySelectorAll('[data-slot="setting-row"]')];
const rowOf = (label: string) =>
  rows().find((r) => r.querySelector('label, span')?.textContent?.trim() === label) as HTMLElement;

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
  window.matchMedia = vi.fn().mockReturnValue({ matches: true }) as never;
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  vi.clearAllMocks();
  document.body.innerHTML = '';
});

describe('Settings, the Common lines', () => {
  test('one line per pick, under its heading, each with one sentence', async () => {
    await mount();
    expect(rows()).toHaveLength(EVERYDAY.length);
    const t = text();
    for (const h of EVERYDAY_HEADINGS) expect(t).toContain(h.label);
    for (const r of EVERYDAY) {
      expect(t).toContain(r.label);
      expect(t).toContain(r.hint);
    }
    expect(t).not.toMatch(/[–—]/);
    expect(t).not.toMatch(/Allowed/);
    expect(t).toContain('Switches save at once.');
    expect(t).toContain('Common');
    expect(rows().some((r) => r.textContent?.match(/Auto-save|Saves automatically/))).toBe(false);
    expect(t).toContain('Review before pausing');
  });

  test('a switch saves its one key at once', async () => {
    await mount();
    rowOf('Reachability checks').querySelector<HTMLButtonElement>('[role="switch"]')!.click();
    flushSync();
    await vi.waitFor(() => expect(patchEdgeConfig).toHaveBeenCalledTimes(1));
    expect(Object.keys(vi.mocked(patchEdgeConfig).mock.calls[0]![0])).toEqual(['probe.enabled']);
  });

  test('a backend switch writes the servers config', async () => {
    await mount();
    rowOf('Allow changes from here').querySelector<HTMLButtonElement>('[role="switch"]')!.click();
    flushSync();
    await vi.waitFor(() =>
      expect(patchServerConfig).toHaveBeenCalledWith({ 'manage.enabled': true }),
    );
  });

  test('a pause reason survives a canceled close until Discard', async () => {
    await mount();
    const button = (label: string) =>
      [...document.querySelectorAll('button')].find((el) => el.textContent?.trim() === label);
    const open = () => document.getElementById('setting-maintenance-pause-c')!.click();
    const input = () => document.querySelector<HTMLInputElement>('#everyday-pause-reason');
    open();
    await tick();
    input()!.value = 'Planned work';
    input()!.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    button('Cancel')!.click();
    await vi.waitFor(() => expect(button('Stay')).toBeTruthy());
    button('Stay')!.click();
    await tick();
    expect(input()?.value).toBe('Planned work');
    button('Cancel')!.click();
    await tick();
    button('Discard')!.click();
    await vi.waitFor(() => expect(input()).toBeNull());
    open();
    await tick();
    expect(input()?.value).toBe('');
  });

  test('turning automatic replacement on asks first', async () => {
    await mount();
    rowOf('Automatically replace blocked addresses')
      .querySelector<HTMLButtonElement>('[role="switch"]')!
      .click();
    flushSync();
    await tick();
    expect(setEdgeAutomation).not.toHaveBeenCalled();
    // The switch stays off until the dialog is confirmed and the save is read back.
    expect(
      rowOf('Automatically replace blocked addresses')
        .querySelector('[role="switch"]')
        ?.getAttribute('aria-checked'),
    ).toBe('false');
    expect(document.querySelector('[role="alertdialog"]')?.textContent).toContain(
      'Turn on automatic replacement?',
    );
  });

  test('a number saves on Enter; one out of range says why and is not sent', async () => {
    await mount();
    const input = rowOf(RETIRING).querySelector<HTMLInputElement>('input')!;
    expect(input.min).not.toBe('');
    // 1440 minutes read as 24 hours; the bound is in hours too.
    expect(input.value).toBe(String(DEFAULT_HOURS));
    expect(rowOf(RETIRING).textContent).toContain('h');
    expect(input.max).toBe(String((7 * 1440) / 60));
    input.value = '100000000';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    flushSync();
    expect(rowOf(RETIRING).textContent).toMatch(/Must be at most \d+\./);
    expect(patchEdgeConfig).not.toHaveBeenCalled();

    // Typed in hours, stored in minutes.
    input.value = '1.5';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await vi.waitFor(() => expect(patchEdgeConfig).toHaveBeenCalledWith({ drainMinutes: 90 }));
  });

  test('the spending limit reads the accounts caps and links to Providers', async () => {
    await mount();
    const row = rowOf('Monthly spending limit');
    expect(row.textContent).toMatch(/38.* of .*90/);
    expect(row.querySelector('a')?.getAttribute('href')).toBe('/admin/servers/providers');
  });

  test('a deep link marks its line', async () => {
    await mount('/admin/servers/settings?field=manage.observe');
    await tick();
    flushSync();
    expect(Element.prototype.scrollIntoView).toHaveBeenCalled();
    expect(document.getElementById('setting-manage-observe')?.className).toContain('ring-2');
  });
});

test('a failed number keeps the draft, exposes the saved value and retries that key alone', async () => {
  vi.mocked(patchEdgeConfig).mockRejectedValueOnce(new Error('failed'));
  await mount();
  const row = rowOf(RETIRING);
  const input = row.querySelector('input')!;
  const next = DEFAULT_HOURS + 1;
  input.value = String(next);
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('blur'));
  await vi.waitFor(() => expect(row.textContent).toContain('Retry'));
  expect(input.value).toBe(String(next));
  expect(row.querySelector('[role=alert]')?.textContent).toContain(`${DEFAULT_HOURS} h`);
  row.querySelector('button')!.click();
  await vi.waitFor(() => expect(row.textContent).not.toContain('Retry'));
  expect(vi.mocked(patchEdgeConfig).mock.calls.map(([patch]) => patch)).toEqual([
    { drainMinutes: next * 60 },
    { drainMinutes: next * 60 },
  ]);
});

test('a switch failure remains on its own row', async () => {
  vi.mocked(patchEdgeConfig).mockRejectedValueOnce(new Error('failed'));
  await mount();
  const row = rowOf('Reachability checks');
  row.querySelector<HTMLButtonElement>('[role=switch]')!.click();
  await vi.waitFor(() =>
    expect(row.querySelector('[role=alert]')?.textContent).toContain('Save failed'),
  );
  expect(rowOf(RETIRING).querySelector('[role=alert]')).toBeNull();
  expect(row.querySelector('[role=switch]')?.getAttribute('aria-checked')).toBe(
    String(EDGE_DEFAULTS.probe.enabled),
  );
});
