import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import type {
  CountryListDetail,
  CountryListsResponse,
  CountryListVersion,
  CountryListView,
} from '../../../../../shared/contracts/countryLists';
import {
  countryListQuery,
  countryListsQuery,
  decideCountryListVersion,
  lookupCountryLists,
  updateCountryList,
} from '@client/lib/countryListsApi';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import ListPage from './ListPage.svelte';
import ListsPage from './ListsPage.svelte';

vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  networksQuery: () => ({ isPending: false, isError: false, data: { networks: [] } }),
  familiesQuery: () => ({ isPending: false, isError: false, data: { families: [] } }),
}));

vi.mock('@client/lib/countryListsApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/countryListsApi')>()),
  countryListQuery: vi.fn(),
  countryListsQuery: vi.fn(),
  decideCountryListVersion: vi.fn(),
  lookupCountryLists: vi.fn(),
  updateCountryList: vi.fn(),
}));

const loaded = <T>(data: T) => ({
  isPending: false,
  isError: false,
  error: null,
  data,
  refetch: () => Promise.resolve(),
});

const version = (over: Partial<CountryListVersion> = {}): CountryListVersion => ({
  id: 'v1',
  at: '2026-11-02T10:00:00.000Z',
  source: 'upload',
  status: 'held',
  heldReasons: ['first_version'],
  counts: {
    entries: 4,
    names: 1,
    wildcards: 1,
    v4Ranges: 1,
    v6Ranges: 0,
    v4: 256,
    v6: 0,
    invalid: 1,
    nonPublic: 0,
    tooBroad: 0,
    capped: 0,
  },
  diff: null,
  samples: ['not a name!'],
  failure: null,
  decidedAt: null,
  byPerson: false,
  ...over,
});

const LIST: CountryListView = {
  id: 'l1',
  label: 'Mobile',
  country: 'RU',
  regime: 'allowlist',
  networks: [],
  source: { kind: 'paste' },
  fetchEveryHours: 24,
  enabled: true,
  active: null,
  held: version(),
  busy: null,
  lastFetch: null,
  confirmedAt: null,
  fresh: false,
  feeds: [],
  watchEdges: false,
  preferNames: false,
};

let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  vi.clearAllMocks();
  router.navigate('/', { replace: true, scroll: false });
});

const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);

describe('ListPage', () => {
  test('the first version explains consequences before approval', async () => {
    const detail: CountryListDetail = {
      enabled: true,
      staleDays: 30,
      list: LIST,
      versions: [version()],
      edges: null,
      preferSwitch: false,
      prefer: null,
    };
    vi.mocked(countryListQuery).mockReturnValue(loaded(detail) as never);
    vi.mocked(decideCountryListVersion).mockResolvedValue({ ok: true });
    app = mountWithQuery(new QueryClient(), ListPage, { id: 'l1' });
    flushSync();
    const text = document.body.textContent ?? '';
    expect(text).toContain('First version');
    expect(text).toContain('Rejection leaves the list without an active version.');
    expect(text.indexOf('Approve version')).toBeLessThan(text.indexOf('Paste a new copy'));
    expect(text.indexOf('Evidence')).toBeLessThan(text.indexOf('Member preferences'));
    expect(text).toContain('This is the first version. Look it over before FCP uses it.');
    expect(text).toContain('1 hostname, 1 wildcard, 1 IPv4 range (256 addresses).');
    expect(text).toContain('Left out: 1 line that could not be read.');
    expect(text).toContain('not a name!');
    expect(text).toContain('Paste a new copy');
    expect(text).toContain('Hostnames as SNI candidates');
    expect(text).toContain('Its hostnames go nowhere.');
    button('Approve version')!.click();
    await vi.waitFor(() =>
      expect(decideCountryListVersion).toHaveBeenCalledWith('l1', 'v1', 'approve'),
    );
  });
});

describe('ListPage, Prefer its SNIs', () => {
  const detail = (over: Partial<CountryListDetail> = {}): CountryListDetail => ({
    enabled: true,
    staleDays: 30,
    list: {
      ...LIST,
      held: null,
      active: version({ status: 'active', heldReasons: [] }),
      confirmedAt: new Date().toISOString(),
      fresh: true,
    },
    versions: [],
    edges: null,
    preferSwitch: true,
    prefer: { inUse: 2, preferred: 0, curated: true, legacyPick: 0 },
    ...over,
  });
  const prefer = () =>
    document.querySelector<HTMLButtonElement>('button[role="switch"][id$="-prefer"]')!;

  test('a held update shows the change and member impact before rejection', async () => {
    const data = detail();
    const part = { common: 0, added: 0, removed: 0 };
    data.list.held = version({
      id: 'update',
      heldReasons: ['replaced'],
      diff: { names: { ...part, added: 7, removed: 4 }, v4: part, v6: part },
    });
    data.list.preferNames = true;
    vi.mocked(countryListQuery).mockReturnValue(loaded(data) as never);
    vi.mocked(decideCountryListVersion).mockResolvedValue({ ok: true });
    app = mountWithQuery(new QueryClient(), ListPage, { id: 'l1' });
    flushSync();
    const text = document.body.textContent!;
    expect(text).toContain('Pending update');
    expect(text).toContain('7 hostnames new, 4 gone');
    expect(text).toContain('Rejection keeps the current version.');
    expect(text).toContain('Matching SNIs may move up for members in Russia');
    button('Reject version')!.click();
    await vi.waitFor(() =>
      expect(decideCountryListVersion).toHaveBeenCalledWith('l1', 'update', 'reject'),
    );
  });

  test('a failed decision keeps the pending version and shows the error beside it', async () => {
    const data = detail();
    data.list.held = version();
    vi.mocked(countryListQuery).mockReturnValue(loaded(data) as never);
    vi.mocked(decideCountryListVersion).mockRejectedValueOnce(new Error());
    app = mountWithQuery(new QueryClient(), ListPage, { id: 'l1' });
    flushSync();
    button('Approve version')!.click();
    await vi.waitFor(() =>
      expect(document.querySelector('[role=alert]')?.textContent).toBeTruthy(),
    );
    expect(button('Reject version')?.disabled).toBe(false);
  });

  test('lookup uses all active lists and retains the country filter', async () => {
    router.navigate('/admin/servers/countries/lists?country=RU', { replace: true, scroll: false });
    vi.mocked(countryListsQuery).mockReturnValue(
      loaded({ enabled: true, lists: [LIST], staleDays: 10, defaultFetchHours: 24 }) as never,
    );
    vi.mocked(lookupCountryLists).mockResolvedValue({
      results: [{ entry: 'blue.example', kind: 'name', lists: [] }],
    });
    app = mountWithQuery(new QueryClient(), ListsPage, {});
    flushSync();
    const input = document.querySelector('textarea')!;
    input.value = 'blue.example';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    button('Look up')!.click();
    await vi.waitFor(() => expect(document.body.textContent).toContain('On no list.'));
    expect(lookupCountryLists).toHaveBeenCalledWith(['blue.example']);
    expect(router.searchParams.get('country')).toBe('RU');
  });

  test('off: says so, counts what the list holds, and asks before turning on', async () => {
    vi.mocked(countryListQuery).mockReturnValue(loaded(detail()) as never);
    vi.mocked(updateCountryList).mockResolvedValue({ ok: true });
    app = mountWithQuery(new QueryClient(), ListPage, { id: 'l1' });
    flushSync();
    const text = () => document.body.textContent ?? '';
    expect(text()).toContain('Prefer its SNIs');
    expect(text()).toContain('Off. This list changes nothing members get.');
    expect(text()).toContain('2 SNIs in use are on this list.');
    expect(prefer().getAttribute('aria-checked')).toBe('false');
    prefer().click();
    flushSync();
    // Nothing is sent until the question is answered.
    expect(updateCountryList).not.toHaveBeenCalled();
    expect(text()).toContain('Members elsewhere get what they got.');
    button('Prefer its SNIs')!.click();
    await vi.waitFor(() =>
      expect(updateCountryList).toHaveBeenCalledWith('l1', { preferNames: true }),
    );
  });

  test('on, with the deployment switch off: says nothing is preferred and points at Settings', () => {
    const d = detail({ preferSwitch: false });
    vi.mocked(countryListQuery).mockReturnValue(
      loaded({ ...d, list: { ...d.list, preferNames: true } }) as never,
    );
    app = mountWithQuery(new QueryClient(), ListPage, { id: 'l1' });
    flushSync();
    const text = document.body.textContent ?? '';
    expect(prefer().getAttribute('aria-checked')).toBe('true');
    expect(text).toContain(
      'Nothing is preferred until "Prefer SNIs on allowlists" is on in Settings, Country lists.',
    );
    expect(text).toContain('Open Settings.');
    expect(text).toContain('Prefers its SNIs');
  });

  test('a block list has no such switch', () => {
    const d = detail({ prefer: null });
    vi.mocked(countryListQuery).mockReturnValue(
      loaded({ ...d, list: { ...d.list, regime: 'blocklist' } }) as never,
    );
    app = mountWithQuery(new QueryClient(), ListPage, { id: 'l1' });
    flushSync();
    expect(document.body.textContent).not.toContain('Prefer its SNIs');
  });
});

describe('ListsPage', () => {
  test('country filter survives opening a list and returning after an edit', async () => {
    const data = {
      enabled: true,
      staleDays: 30,
      defaultFetchHours: 24,
      lists: [LIST, { ...LIST, id: 'l2', label: 'Other', country: 'AA' }],
    };
    router.navigate('/admin/servers/countries/lists', { replace: true, scroll: false });
    vi.mocked(countryListsQuery).mockReturnValue(loaded(data) as never);
    app = mountWithQuery(new QueryClient(), ListsPage, {});
    flushSync();
    const select = document.querySelector<HTMLSelectElement>(
      'select[aria-label="Filter by country"]',
    )!;
    select.value = 'RU';
    select.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    const links = document.querySelectorAll('ul[aria-label="Country lists"] a');
    expect(links).toHaveLength(1);
    const href = links[0]!.getAttribute('href')!;
    expect(href).toBe('/admin/servers/countries/lists/l1?country=RU');
    await unmount(app);
    router.navigate(href, { replace: true, scroll: false });
    vi.mocked(countryListQuery).mockReturnValue(
      loaded({
        ...data,
        list: { ...LIST, label: 'Edited' },
        versions: [],
        edges: null,
        prefer: null,
        preferSwitch: false,
      }) as never,
    );
    app = mountWithQuery(new QueryClient(), ListPage, { id: 'l1' });
    flushSync();
    expect(document.querySelector('a')?.getAttribute('href')).toBe(
      '/admin/servers/countries/lists?country=RU',
    );
  });

  test('lists each list with its state, and says when lists are off', () => {
    const lists: CountryListsResponse = {
      enabled: false,
      staleDays: 30,
      defaultFetchHours: 24,
      lists: [
        LIST,
        {
          ...LIST,
          id: 'l2',
          label: 'Ranges',
          source: { kind: 'url', url: 'https://example.com/list.txt' },
          held: null,
          active: version({ status: 'active', heldReasons: [] }),
          confirmedAt: new Date().toISOString(),
          fresh: true,
        },
      ],
    };
    vi.mocked(countryListsQuery).mockReturnValue(loaded(lists) as never);
    app = mountWithQuery(new QueryClient(), ListsPage, {});
    flushSync();
    const text = document.body.textContent ?? '';
    expect(text).toContain('Country lists are off');
    expect(text).toContain('Pending review');
    expect(text).toContain('In use');
    expect(text).toContain('Fetched from example.com every 24 hours.');
    expect(text).toContain('Look up names or addresses');
  });
});
