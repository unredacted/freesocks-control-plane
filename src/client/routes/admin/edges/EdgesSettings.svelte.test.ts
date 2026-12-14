import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import {
  EDGE_CONFIG_BOUNDS,
  EDGE_DEFAULTS,
  flattenEdgeConfig,
} from '../../../../../convex/lib/edgeConfig';
import { edgeConfigQuery, patchEdgeConfig } from '@client/lib/edgesApi';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../testing/mountWithQuery';
import EdgesSettings from './EdgesSettings.svelte';
import { EVERYDAY } from './settings/everyday';
import { fieldDomId } from './settings/search';

const loaded = <T>(data: T) => ({
  isPending: false,
  isError: false,
  error: null,
  data,
  refetch: () => Promise.resolve(),
});
const pending = () => ({ isPending: true, isError: false, data: undefined });

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  edgeConfigQuery: vi.fn(),
  patchEdgeConfig: vi.fn(),
  freedomDeliveryQuery: () => ({
    isPending: false,
    isError: false,
    data: { on: false, since: null },
  }),
  freedomPreviewQuery: () => pending(),
  clientCheckStatusQuery: () => pending(),
  maintenanceQuery: () => pending(),
  providersQuery: () => pending(),
  deliveryBindingsQuery: () => pending(),
  trustSummaryQuery: () => pending(),
}));
vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  sniConfigQuery: () => pending(),
  huntQuery: () => pending(),
  networksQuery: () => pending(),
  familiesQuery: () => pending(),
}));
vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminCensoredCountriesQuery: () => pending(),
  appSettingsQuery: () => pending(),
  configQuery: () => pending(),
}));
vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  serverSummaryQuery: () => ({
    isPending: false,
    isError: false,
    data: { config: { 'manage.observe': true, 'manage.enabled': false }, instances: [] },
  }),
}));

function configView(over: Record<string, unknown> = {}) {
  const config = structuredClone(EDGE_DEFAULTS) as unknown as Record<string, unknown>;
  Object.assign(config, over);
  return {
    config,
    secrets: { globalpingToken: false, ripeAtlasKey: false },
    families: Object.keys(EDGE_DEFAULTS.render.clients),
    bounds: EDGE_CONFIG_BOUNDS,
    defaults: flattenEdgeConfig(EDGE_DEFAULTS),
    nameZones: [],
  };
}

let app: ReturnType<typeof mountWithQuery> | null = null;

async function mount(url: string, view = configView()): Promise<string> {
  router.navigate(url, { replace: true });
  vi.mocked(edgeConfigQuery).mockReturnValue(loaded(view) as never);
  app = mountWithQuery(new QueryClient(), EdgesSettings, {});
  flushSync();
  await tick();
  return text();
}
const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');
// The Common lines are on the page itself; a topic's rows only once it is open.
const COMMON = new Set(EVERYDAY.map((r) => fieldDomId(r.id)));
const commonIds = () =>
  [...document.querySelectorAll('[id^="setting-"]')].filter((el) => COMMON.has(el.id));
const inCommon = (id: string) => [...COMMON].some((c) => id === c || id.startsWith(`${c}-`));
const rowIds = () =>
  [...document.querySelectorAll('[id^="setting-"]')]
    .filter((el) => !inCommon(el.id))
    .map((el) => el.id.replace(/^setting-/, ''));
const topicLinks = () => [
  ...document.querySelectorAll<HTMLAnchorElement>('nav[aria-label="Settings topics"] a'),
];
const byField = (id: string) => document.querySelector<HTMLAnchorElement>(`a[href$="field=${id}"]`);
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)!;
const input = (selector: string, value: string) => {
  const el = document.querySelector<HTMLInputElement>(selector)!;
  el.value = value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  return el;
};

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
  window.matchMedia = vi.fn().mockReturnValue({ matches: true }) as never;
  window.scrollTo = vi.fn() as never;
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('Settings', () => {
  test('one page: the Common lines first, then the topics; no topic editor until one is chosen', async () => {
    const t = await mount('/admin/servers/settings');
    expect(commonIds()).toHaveLength(EVERYDAY.length);
    expect(t.indexOf('Common')).toBeLessThan(t.indexOf('Topics'));
    expect(document.querySelector('#settings-search')).not.toBeNull();
    expect(topicLinks()).toHaveLength(14);
    for (const group of ['automatic', 'countries', 'snis', 'delivery', 'client-check']) {
      expect(
        topicLinks().some((link) => link.getAttribute('href')?.endsWith('?group=' + group)),
      ).toBe(true);
    }
    expect(rowIds()).toEqual([]);
    expect(t).toMatch(/Block detection \d+ settings/);
    expect(t).not.toMatch(/[–—]/);
  });

  test('choosing a topic mounts its fields, never unrelated settings', async () => {
    await mount('/admin/servers/settings');
    topicLinks()[0]!.click();
    flushSync();
    expect(commonIds()).toHaveLength(0);
    // Automatic replacement is a Common line only; the block detector keeps its own line.
    expect(rowIds()).toContain('enabled');
    expect(rowIds()).not.toContain('autoRotate');
    expect(text()).toContain('Block detector');
    expect(text()).not.toContain('Address automation');
    expect(rowIds()).not.toContain('drainMinutes');
    expect(rowIds()).not.toContain('burnedDrainMinutes');
    expect(rowIds()).not.toContain('detect-windowMinutes');
    const back = document.querySelector<HTMLAnchorElement>('header a')!;
    expect(back.textContent).toContain('Settings');
    back.click();
    flushSync();
    expect(rowIds()).toEqual([]);
    expect(commonIds()).toHaveLength(EVERYDAY.length);
  });

  test('one search finds the Common lines and the topics without opening editors', async () => {
    const t = await mount('/admin/servers/settings?q=retiring');
    expect(rowIds()).toEqual([]);
    expect(commonIds()).toHaveLength(0);
    expect(t).toContain('Common');
    expect(byField('burnedDrainMinutes')?.getAttribute('href')).toBe(
      '/admin/servers/settings?field=burnedDrainMinutes',
    );
    expect(byField('drainMinutes')?.getAttribute('href')).toBe(
      '/admin/servers/settings?field=drainMinutes',
    );
    expect(t).toMatch(/\d+ settings? match/);
    expect(byField('detect.windowMinutes')).toBeNull();
    input('#settings-search', 'edge.sni.qualifyPerTick');
    expect(byField('sni.knob.lists.qualifyPerTick')).toBeTruthy();
  });

  test('the country list and delivery editors have separate entry points', async () => {
    const t = await mount('/admin/servers/settings?group=countries');
    expect(t).toContain('This list also drives the sign-up');
    expect(rowIds()).toEqual(['countries-censored']);
    byField('countries.delivery')!.click();
    flushSync();
    expect(rowIds()).toEqual(['countries-delivery']);
  });

  test('changed only links to a marked field with a reset and its default', async () => {
    await mount(
      '/admin/servers/settings?changed=1',
      configView({ burnedDrainMinutes: EDGE_DEFAULTS.burnedDrainMinutes + 5 }),
    );
    expect(byField('detect.windowMinutes')).toBeNull();
    byField('burnedDrainMinutes')!.click();
    await tick();
    flushSync();
    expect(router.search).not.toContain('changed=');
    expect(text()).toContain('Changed');
    expect(document.querySelector('[aria-label^="Reset Retiring time"]')).toBeTruthy();
  });

  test('changed only shows the Common line that covers a changed knob', async () => {
    await mount('/admin/servers/settings?changed=1', configView({ autoRotate: true }));
    expect(byField('automation')?.getAttribute('href')).toBe(
      '/admin/servers/settings?field=automation',
    );
    expect(byField('autoRotate')).toBeNull();
  });

  test('says so when nothing matches', async () => {
    const t = await mount('/admin/servers/settings?q=zzzzqqqq');
    expect(t).toContain('No setting here matches. Try another word.');
    expect(t).toContain('Show every setting');
  });

  test('a deep link to a field opens its group and scrolls to it', async () => {
    await mount('/admin/servers/settings?group=probes&q=nothing&field=detect.windowMinutes');
    await tick();
    flushSync();
    expect(router.search).toContain('group=detection');
    expect(router.search).not.toContain('q=');
    expect(document.getElementById('setting-detect-windowMinutes')).not.toBeNull();
    expect(rowIds()).not.toContain('detect-suspectAt');
    await vi.waitFor(() => expect(Element.prototype.scrollIntoView).toHaveBeenCalled());
  });

  test('a deep link to a Common line opens the page with no filter over it', async () => {
    await mount('/admin/servers/settings?group=probes&q=drain&field=autoRotate');
    await tick();
    flushSync();
    expect(router.search).toBe('?field=autoRotate');
    expect(commonIds()).toHaveLength(EVERYDAY.length);
    expect(rowIds()).toEqual([]);
    await vi.waitFor(() =>
      expect(document.getElementById('setting-automation')?.className).toContain('ring-2'),
    );
  });

  test('minutes of 120 or more read and edit as hours, and are saved as minutes', async () => {
    await mount('/admin/servers/settings?group=replacement');
    const row = document.getElementById('setting-burnedDrainMinutes')!;
    const field = row.querySelector<HTMLInputElement>('input[type="number"]')!;
    expect(field.value).toBe(String(EDGE_DEFAULTS.burnedDrainMinutes / 60));
    expect(row.textContent).toMatch(/\bh\b/);
    input('#setting-burnedDrainMinutes input', '3');
    // The pending line speaks in hours too (the form holds 180 minutes).
    expect(document.querySelector('[data-slot="pending-changes"]')?.textContent).toMatch(
      /2 h\s*→\s*becomes\s*3 h/,
    );
    expect(field.value).toBe('3');
  });

  test('a number says its range only in the input and its message', async () => {
    await mount('/admin/servers/settings?group=detection');
    const input = document.querySelector<HTMLInputElement>(
      '#setting-detect-windowMinutes input[type="number"]',
    )!;
    expect(input.min).not.toBe('');
    expect(input.max).not.toBe('');
    expect(document.getElementById('setting-detect-windowMinutes')?.textContent).not.toMatch(
      /Allowed/,
    );
  });
});

test('filtering and canceled navigation preserve an edit. Discard follows only the chosen result', async () => {
  await mount('/admin/servers/settings?group=detection');
  const field = input('#setting-detect-windowMinutes input', '31');
  input('#settings-search', 'retiring');
  expect(field.value).toBe('31');
  expect(text()).toContain('30');
  expect(text()).toContain('31');
  expect(text()).toContain('1 pending change');
  byField('burnedDrainMinutes')!.click();
  await tick();
  expect(router.search).toBe('?group=detection');
  button('Stay').click();
  await tick();
  expect(field.value).toBe('31');
  byField('burnedDrainMinutes')!.click();
  await tick();
  button('Discard').click();
  await tick();
  expect(rowIds()).toContain('burnedDrainMinutes');
  expect(text()).not.toContain('pending change');
  expect(patchEdgeConfig).not.toHaveBeenCalled();
});

test('an invalid text blocks save and leaving, even without a numeric patch', async () => {
  await mount('/admin/servers/settings?group=detection');
  input('#setting-detect-windowMinutes input', '');
  expect(button('Review & save').disabled).toBe(true);
  router.navigate('/admin/servers/nodes');
  await tick();
  expect(button('Stay')).toBeDefined();
  expect(router.search).toBe('?group=detection');
});

test('write-only credential never appears in the URL, pending copy or review', async () => {
  await mount('/admin/servers/settings?group=probes');
  const draft = 'synthetic-private-input';
  input('#edge-secret-globalping', draft);
  button('Review & save').click();
  await tick();
  expect(text()).toContain('a new value will be stored');
  expect(text() + router.search + JSON.stringify(history.state)).not.toContain(draft);
  expect(patchEdgeConfig).not.toHaveBeenCalled();
});
