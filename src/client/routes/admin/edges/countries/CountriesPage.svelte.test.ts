import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import { router } from '@client/stores/router.svelte';
import CountriesPage from './CountriesPage.svelte';
import { DELIVERY_KEYS } from './delivery';

const loaded = <T>(data: T) => ({
  isPending: false,
  isError: false,
  error: null,
  data,
  refetch: () => Promise.resolve(),
});

const ZERO = { proven: 0, blocked: 0, unknown: 0 };
/** One listed country as the summary gives it, with its key counts. */
const country = (code: string, keys: { answered: number; guessed: number }, addresses = ZERO) => ({
  country: code,
  listed: { checkEdges: true, checkNamesInside: false, nameChecksRun: false },
  probes: { asked: true, windowMs: 0, sources: [] },
  totals: { addresses, servedOverV6: 0, names: ZERO, originsAtRisk: 0, lastEvidenceAt: null },
  worstOnBlocked: null,
  meantFor: { locations: 0, blocked: 0 },
  snis: { used: 0, onlyHere: 0, preferred: 0 },
  keys,
});
/** One country's view with these ways in (edge id, address, state). */
const viewOf = (code: string, ways: Array<[string, string, string]>) => ({
  country: code,
  origins: [
    {
      slug: 'node-a',
      label: null,
      nodeName: 'node-a',
      listeners: [
        {
          protocol: 'vless',
          streamTransport: 'raw',
          security: 'reality',
          addresses: ways.map(([edgeId, address, state]) => ({
            edgeId,
            address,
            state,
            kind: 'edge',
            publication: 'published',
            v6: null,
            evidence: { probes: null, round: { networks: 5, at: Date.now() } },
          })),
        },
      ],
    },
  ],
});
const views = vi.hoisted(() => ({ list: [] as unknown[] }));
const summary = vi.hoisted(() => ({
  countries: [] as unknown[],
  keys: {
    counted: false,
    countedAt: null as number | null,
    optOut: 0,
    neither: 0,
    otherGuessed: 0,
  },
}));

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  countryViewSummaryQuery: () =>
    loaded({
      generatedAt: Date.now(),
      switches: {
        probes: true,
        countryChecks: true,
        steering: true,
        render: true,
        names: true,
        nameChecks: true,
        realHost: true,
      },
      controls: [],
      origins: 0,
      countries: summary.countries,
      keys: summary.keys,
      sources: [],
    }),
  countryViewsQuery: () => ({ views: views.list, pending: false, error: null }),
  probeHistoryQuery: () =>
    loaded({
      from: '',
      countries: [{ country: 'AA', bars: Array(48).fill('ok') }],
      targets: [],
      app: [],
      truncated: false,
    }),
}));

const SETTINGS = {
  'delivery.country.detect': false,
  'delivery.country.ask': false,
  'delivery.country.steer': true,
  'delivery.country.latency': false,
  'delivery.country.stickyDays': 30,
  'delivery.country.refreshHours': 6,
  'delivery.country.ownExitRanges': [],
  'delivery.country.exits': [],
  'subscription.siteName': 'Svc',
};

vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminCensoredCountriesQuery: () =>
    loaded({
      countries: [{ code: 'AA', checkEdges: true, checkNamesInside: false }],
      stored: true,
      max: 40,
      legacyChanged: [],
    }),
  appSettingsQuery: () => loaded(SETTINGS),
  configQuery: () => loaded({ locations: [{ code: 'loc-a', label: 'Alpha' }] }),
}));

let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  vi.restoreAllMocks();
  summary.countries = [];
  views.list = [];
  router.navigate('/', { replace: true, scroll: false });
  summary.keys = { counted: false, countedAt: null, optOut: 0, neither: 0, otherGuessed: 0 };
});

const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);

const keysCard = () =>
  [...document.querySelectorAll('section')].find((x) =>
    x.querySelector('h2')?.textContent?.includes('Keys by country'),
  )!;

describe('CountriesPage', () => {
  test('one card per country and the matrix agree: pill, ways line, blocked names, red cells', () => {
    summary.countries = [
      country('AA', { answered: 0, guessed: 0 }, { proven: 1, blocked: 1, unknown: 0 }),
      country('BB', { answered: 0, guessed: 0 }, { proven: 2, blocked: 0, unknown: 0 }),
    ];
    views.list = [
      viewOf('AA', [
        ['e1', 'quiet.example', 'blocked'],
        ['e2', 'calm.example', 'proven'],
      ]),
      viewOf('BB', [
        ['e1', 'quiet.example', 'proven'],
        ['e2', 'calm.example', 'proven'],
      ]),
    ];
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const cards = [...document.querySelectorAll('ul[aria-label="Censored countries"] > li')].map(
      (li) => li.textContent ?? '',
    );
    expect(cards[0]).toContain('1 blocked');
    expect(cards[0]).toContain('1 of 2 ways in reachable · 5 networks checked');
    expect(cards[0]).toContain('quiet.example');
    expect(cards[1]).toContain('Reachable');
    expect(cards[1]).toContain('Nothing blocked');
    expect(
      document.querySelector('ul[aria-label="Censored countries"] a')!.getAttribute('href'),
    ).toBe('/admin/servers/countries/AA');
    // The matrix: worst row first, one red cell, in Iran's column only.
    const rows = [...document.querySelectorAll('table tbody tr')];
    expect(rows[0]!.textContent).toContain('quiet.example');
    expect(document.querySelectorAll('table tbody .bg-destructive')).toHaveLength(1);
    expect(document.body.textContent).toContain('2 censored countries · 1 with a block');
  });

  test('the matrix head says how many rows it draws: 8 of 9 shown, then all 9', () => {
    summary.countries = [
      country('AA', { answered: 0, guessed: 0 }, { proven: 9, blocked: 0, unknown: 0 }),
    ];
    views.list = [
      viewOf(
        'AA',
        Array.from({ length: 9 }, (_, i): [string, string, string] => [
          `e${i}`,
          `way${i}.example`,
          'proven',
        ]),
      ),
    ];
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const head = () =>
      [...document.querySelectorAll('section')]
        .find((x) => x.querySelector('h2')?.textContent?.includes('Ways in by country'))!
        .querySelector('[data-slot="card-head"]')!
        .textContent?.replace(/\s+/g, ' ')
        .trim();
    expect(document.querySelectorAll('table tbody tr')).toHaveLength(8);
    expect(head()).toContain('8 of 9 shown · Show all');
    expect(head()).not.toContain('Show all 9');
    button('Show all')!.click();
    flushSync();
    expect(document.querySelectorAll('table tbody tr')).toHaveLength(9);
    expect(head()).toContain('All 9 shown · Show fewer');
  });

  test('the list editor and Delivery are one line away (they move to Settings)', () => {
    router.navigate('/admin/servers/countries', { replace: true, scroll: false });
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    expect(document.body.textContent).toContain(
      'Which countries are censored, and how members there get keys.',
    );
    button('Edit the list and Delivery')!.click();
    flushSync();
    expect(router.search).toContain('manage=1');
  });

  test('?manage=1 holds the list editor, with what the list drives, and the Delivery card', () => {
    router.navigate('/admin/servers/countries?manage=1', { replace: true, scroll: false });
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const text = document.body.textContent ?? '';
    expect(text).toContain(
      'This list also drives the sign-up "Where are you connecting from?" choice, the status page matrix and the mode suggestion.',
    );
    expect(text).toContain('Censored countries');
    expect(text).toContain('Check SNIs from inside');
    expect(text).toContain('Delivery: where members connect from');
    expect(text).toContain('Exit location for each country');
    expect(button('Add a country')).toBeDefined();
    expect(button('Save delivery')?.disabled).toBe(true);
  });

  test('the keys no country owns are shown under the cards; counts only', () => {
    summary.countries = [country('AA', { answered: 1180, guessed: 32 })];
    summary.keys = {
      counted: true,
      countedAt: Date.now() - 2 * 3_600_000,
      optOut: 40,
      neither: 20150,
      otherGuessed: 0,
    };
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const below = keysCard();
    const tiles = [...below.querySelectorAll('[data-slot="stat-tiles"] > div')].map((d) =>
      d.textContent?.replace(/\s+/g, ' ').trim(),
    );
    expect(tiles[0]).toContain('Opted out 40');
    expect(tiles[1]).toContain('No answer or guess 20,150');
    expect(tiles[2]).toContain('Guessed elsewhere 0');
    // One lead line; the rest waits behind More.
    expect(below.textContent).toContain(
      "Keys no country on the list holds; each country's own count is on its page.",
    );
    expect(below.textContent).not.toContain('A key of a privacy mode carries no country');
    const more = [...below.querySelectorAll('button')];
    expect(more.map((b) => b.textContent?.trim())).toEqual(['More']);
    more[0]!.click();
    flushSync();
    expect(below.textContent).toContain('A key of a privacy mode carries no country');
    expect(below.querySelector('a')).toBeNull();
  });

  test('with no country on the list: one empty state, and the keys no country owns', () => {
    summary.keys = {
      counted: true,
      countedAt: Date.now(),
      optOut: 3,
      neither: 12,
      otherGuessed: 0,
    };
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    expect(document.body.textContent).toContain('No censored country yet');
    expect(keysCard().textContent?.replace(/\s+/g, ' ')).toContain('Opted out 3');
  });

  test('before the first count the page says why', () => {
    summary.countries = [country('AA', { answered: 0, guessed: 0 })];
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    expect(document.body.textContent).toContain('Keys by country are not counted yet.');
  });

  test('Delivery saves only its own settings', async () => {
    router.navigate('/admin/servers/countries?manage=1', { replace: true, scroll: false });
    const patch = vi.spyOn(apiClient, 'patch').mockResolvedValue({ settings: SETTINGS } as never);
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const ask = [...document.querySelectorAll('label')].find((l) =>
      l.textContent?.includes('Ask members where they connect from'),
    );
    ask!.querySelector<HTMLButtonElement>('button[role="checkbox"]')!.click();
    flushSync();
    button('Save delivery')!.click();
    await vi.waitFor(() => expect(patch).toHaveBeenCalled());
    const body = patch.mock.calls[0]![1] as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual([...DELIVERY_KEYS].sort());
    expect(body['delivery.country.ask']).toBe(true);
  });
});
