import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import {
  EDGE_CONFIG_BOUNDS,
  EDGE_DEFAULTS,
  flattenEdgeConfig,
} from '../../../../../convex/lib/edgeConfig';
import { edgeConfigQuery } from '@client/lib/edgesApi';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../testing/mountWithQuery';
import EdgesSettings from './EdgesSettings.svelte';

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
  freedomDeliveryQuery: () => ({
    isPending: false,
    isError: false,
    data: { on: false, since: null },
  }),
  freedomPreviewQuery: () => pending(),
  clientCheckStatusQuery: () => pending(),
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
const rowIds = () =>
  [...document.querySelectorAll('[id^="setting-"]')].map((el) => el.id.replace(/^setting-/, ''));
/** The groups whose head says they are open, by their title. */
const openGroups = () =>
  [...document.querySelectorAll('button[aria-expanded="true"]')]
    .map((b) => b.querySelector('[id$="-title"]')?.textContent?.trim())
    .filter(Boolean);
const groupTitles = () =>
  [...document.querySelectorAll('section[id^="settings-"] [id$="-title"]')].map((el) =>
    el.textContent?.trim(),
  );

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

describe('Settings -> Advanced: folded groups with a search', () => {
  test('every group is listed and folded, Countries and SNIs among them', async () => {
    const t = await mount('/admin/servers/settings/advanced');
    expect(groupTitles()).toEqual(
      expect.arrayContaining([
        'Automatic work',
        'Replacement timing',
        'Block detection',
        'Countries',
        'SNIs',
        'Delivery',
        'App check',
      ]),
    );
    expect(openGroups()).toEqual([]);
    // Each folded head says how many settings it holds.
    expect(t).toMatch(/Block detection \d+ settings/);
    expect(t).not.toMatch(/[–—]/);
  });

  test('Everyday lines are not here; the finer switches are', async () => {
    await mount('/admin/servers/settings/advanced');
    const ids = rowIds();
    for (const everyday of [
      'drainMinutes',
      'manage-observe',
      'manage-enabled',
      'maintenance-pause',
    ])
      expect(ids).not.toContain(everyday);
    expect(ids).toContain('burnedDrainMinutes');
    expect(ids).toContain('autoRotate');
  });

  test('a search opens every group with a match, shows only what matches, and names Everyday hits', async () => {
    const t = await mount('/admin/servers/settings/advanced?q=retiring');
    expect(rowIds()).toContain('burnedDrainMinutes');
    expect(rowIds()).not.toContain('detect-windowMinutes');
    expect(openGroups()).toContain('Replacement timing');
    expect(openGroups()).not.toContain('Block detection');
    expect(t).toMatch(/\d+ settings? match/);
    const onEveryday = [...document.querySelectorAll('a')].find(
      (a) => a.textContent?.trim() === 'Retiring time',
    );
    expect(onEveryday?.getAttribute('href')).toBe('/admin/servers/settings?field=drainMinutes');
  });

  test('`?group=` opens that group only', async () => {
    await mount('/admin/servers/settings/advanced?group=detection');
    expect(openGroups()).toEqual(['Block detection']);
  });

  test('the Countries group says what the censored list drives', async () => {
    const t = await mount('/admin/servers/settings/advanced?group=countries');
    expect(openGroups()).toEqual(['Countries']);
    expect(t).toContain(
      'This list also drives the sign-up "Where are you connecting from?" choice, the status page matrix and the mode suggestion.',
    );
  });

  test('a head opens and closes its group', async () => {
    await mount('/admin/servers/settings/advanced');
    const head = [...document.querySelectorAll('button[aria-expanded]')].find((b) =>
      b.textContent?.includes('Trust and open addresses'),
    ) as HTMLButtonElement;
    head.click();
    flushSync();
    expect(openGroups()).toEqual(['Trust and open addresses']);
    head.click();
    flushSync();
    expect(openGroups()).toEqual([]);
  });

  test('"Show changed only" keeps what differs from its default, marked Changed', async () => {
    const t = await mount(
      '/admin/servers/settings/advanced?changed=1',
      configView({ burnedDrainMinutes: EDGE_DEFAULTS.burnedDrainMinutes + 5 }),
    );
    expect(rowIds()).toEqual(['burnedDrainMinutes']);
    expect(t).toContain('Changed');
    expect(openGroups()).toEqual(['Replacement timing']);
  });

  test('says so when nothing matches', async () => {
    const t = await mount('/admin/servers/settings/advanced?q=zzzzqqqq');
    expect(t).toContain('No setting here matches. Try another word.');
    expect(t).toContain('Show every setting');
  });

  test('a deep link to a field opens its group and scrolls to it', async () => {
    await mount(
      '/admin/servers/settings/advanced?group=probes&q=nothing&field=detect.windowMinutes',
    );
    await tick();
    flushSync();
    expect(router.search).toContain('group=detection');
    expect(router.search).not.toContain('q=');
    expect(document.getElementById('setting-detect-windowMinutes')).not.toBeNull();
    expect(openGroups()).toContain('Block detection');
    expect(Element.prototype.scrollIntoView).toHaveBeenCalled();
  });

  test('a number says its range only in the input and its message', async () => {
    await mount('/admin/servers/settings/advanced?group=detection');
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

test('open a search result in context, then filter again without a stale field overriding the query', async () => {
  await mount(
    '/admin/servers/settings/advanced?q=windowMinutes&changed=1',
    configView({
      detect: { ...EDGE_DEFAULTS.detect, windowMinutes: EDGE_DEFAULTS.detect.windowMinutes + 1 },
    }),
  );
  const link = document.querySelector<HTMLAnchorElement>('#setting-detect-windowMinutes a')!;
  expect(link.getAttribute('href')).toBe(
    '/admin/servers/settings/advanced?field=detect.windowMinutes',
  );
  link.click();
  await tick();
  flushSync();
  expect(openGroups()).toEqual(['Block detection']);
  expect(router.search).not.toContain('changed=');
  const search = document.querySelector<HTMLInputElement>('#settings-search')!;
  search.value = 'retiring';
  search.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  expect(router.search).not.toContain('field=');
  expect(router.search).toContain('q=retiring');
  expect(rowIds()).toContain('burnedDrainMinutes');
});

test('filtering retains an unsaved setting and its group review', async () => {
  await mount('/admin/servers/settings/advanced?group=detection');
  const field = document.querySelector<HTMLInputElement>('#setting-detect-windowMinutes input')!;
  field.value = String(Number(field.value) + 1);
  field.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  const search = document.querySelector<HTMLInputElement>('#settings-search')!;
  search.value = 'retiring';
  search.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  expect(rowIds()).toEqual(expect.arrayContaining(['burnedDrainMinutes', 'detect-windowMinutes']));
  expect(text()).toContain('Save only Block detection');
  expect(document.querySelectorAll('[aria-label^="Pending changes in"]')).toHaveLength(1);
});
