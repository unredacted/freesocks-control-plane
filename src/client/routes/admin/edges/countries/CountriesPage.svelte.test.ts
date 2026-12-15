import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import { router } from '@client/stores/router.svelte';
import CountriesPage from './CountriesPage.svelte';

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
const viewOf = (
  code: string,
  ways: Array<[string, string, string]>,
  round: { networks: number; at: number } | null = { networks: 5, at: Date.now() },
) => ({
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
            evidence: { probes: null, round },
          })),
        },
      ],
    },
  ],
});
const views = vi.hoisted(() => ({ list: [] as unknown[] }));
/** The preferences read failed (the rest of the page read fine). */
const prefs = vi.hoisted(() => ({ fail: false, refetch: vi.fn() }));
const requests = vi.hoisted(() => vi.fn());
const summary = vi.hoisted(() => ({
  countries: [] as unknown[],
  render: true,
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
  edgeConfigQuery: () => loaded({ config: { render: { enabled: summary.render } } }),
  countryViewSummaryQuery: () =>
    loaded({
      generatedAt: Date.now(),
      switches: {
        probes: true,
        countryChecks: true,
        steering: true,
        render: summary.render,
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
  countryViewsQuery: (codes: () => string[]) => ({
    get views() {
      const visible = codes();
      requests(visible);
      return views.list.filter((v) => visible.includes((v as { country: string }).country));
    },
    pending: false,
    error: null,
  }),
  probeMatrixQuery: () => loaded({ targets: [], sources: [] }),
  edgeCountriesQuery: () => loaded({ edges: [] }),
  probeRunsQuery: () =>
    loaded({
      runs: ['globalping', 'checkhost'].map((source, i) => ({
        id: source,
        source,
        requestedAt: '2026-12-01T09:00:00Z',
        trigger: 'cron',
        status: 'finished',
        ipVersion: 4,
        controls: [],
        probeProtocol: 'tcp',
        roundId: 'round',
        results: ['IR', 'RU'].map((country) => ({
          country,
          ok: i === 0,
          control: false,
          vantageClass: 'eyeball',
        })),
      })),
    }),
  countryPreferencesSummaryQuery: () =>
    prefs.fail
      ? {
          isPending: false,
          isError: true,
          error: new Error('x'),
          data: undefined,
          refetch: prefs.refetch,
        }
      : loaded({
          steering: true,
          countries: [
            {
              country: 'IR',
              listed: true,
              exits: [{ code: 'a', label: 'Alpha' }],
              edgeLocations: [
                { locationId: 'l1', accountId: 'acc', accountName: 'Gcore', label: 'Istanbul' },
              ],
            },
          ],
        }),
  probeHistoryQuery: () =>
    loaded({
      from: '',
      countries: [{ country: 'AA', bars: Array(48).fill('ok') }],
      targets: [],
      app: [],
      truncated: false,
    }),
}));

let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  requests.mockClear();
  summary.countries = [];
  summary.render = true;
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
  test('Country preferences lists each country with a link to its Preferences tab', () => {
    summary.countries = [
      country('IR', { answered: 0, guessed: 0 }, { proven: 1, blocked: 0, unknown: 0 }),
    ];
    views.list = [viewOf('IR', [['e1', 'quiet.example', 'proven']])];
    router.navigate('/admin/servers/countries', { replace: true, scroll: false });
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const link = document.querySelector<HTMLAnchorElement>(
      'a[href="/admin/servers/countries/IR?tab=preferences"]',
    );
    expect(link?.textContent).toContain('Exit: Alpha · Address locations: Istanbul (Gcore)');
  });

  test('a failed preferences read says so with Try again, never looks like no preferences', () => {
    prefs.fail = true;
    try {
      summary.countries = [
        country('IR', { answered: 0, guessed: 0 }, { proven: 1, blocked: 0, unknown: 0 }),
      ];
      views.list = [viewOf('IR', [['e1', 'quiet.example', 'proven']])];
      router.navigate('/admin/servers/countries', { replace: true, scroll: false });
      app = mountWithQuery(new QueryClient(), CountriesPage, {});
      flushSync();
      const alert = document.querySelector('ul[aria-label="Censored countries"] [role="alert"]');
      expect(alert?.textContent).toContain('Where members go could not be read.');
      alert!.querySelector('button')!.click();
      expect(prefs.refetch).toHaveBeenCalled();
      // The country itself still opens its page.
      expect(document.querySelector('a[href="/admin/servers/countries/IR"]')).not.toBeNull();
    } finally {
      prefs.fail = false;
    }
  });

  test('32 countries keep all summary choices but request only visible details, including on resize', () => {
    const codes =
      'IR RU CN TR NZ JP AU BR CA GB DE FR AR BE FI CH MX ZA GR KR PT US AE NL PL UY IE ES NO DK KE EG'.split(
        ' ',
      );
    summary.countries = codes.map((cc) =>
      country(cc, { answered: 0, guessed: 0 }, { proven: 1, blocked: 0, unknown: 0 }),
    );
    views.list = codes.map((cc) => viewOf(cc, [['e1', 'quiet.example', 'proven']]));
    let width = 360;
    let resize: () => void = () => {};
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(
      () => new DOMRect(0, 0, width, 100),
    );
    vi.stubGlobal(
      'ResizeObserver',
      class {
        constructor(callback: () => void) {
          resize = callback;
        }
        observe() {}
        disconnect() {}
      },
    );
    router.navigate('/admin/servers/countries?country=NL&all=1', { replace: true, scroll: false });
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    expect(new Set(requests.mock.calls.flat(2))).toEqual(new Set(['NL']));
    expect(
      document.querySelectorAll('select[aria-label="Country for address results"] option'),
    ).toHaveLength(32);
    width = 784;
    resize();
    flushSync();
    expect(requests).toHaveBeenLastCalledWith(['PT', 'US', 'AE', 'NL']);
    expect(document.querySelectorAll('thead a')).toHaveLength(4);
    document.querySelector<HTMLButtonElement>('[aria-label="Next countries"]')!.click();
    flushSync();
    expect(requests).toHaveBeenLastCalledWith(['PL', 'UY', 'IE', 'ES']);
    expect(router.searchParams.get('all')).toBe('1');
    expect(router.searchParams.get('country')).toBe('PL');
    const jump = document.querySelector<HTMLSelectElement>('[aria-label="Jump to country"]')!;
    jump.value = 'EG';
    jump.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(requests).toHaveBeenLastCalledWith(['NO', 'DK', 'KE', 'EG']);
    expect(
      document.querySelector<HTMLButtonElement>('[aria-label="Next countries"]')?.disabled,
    ).toBe(true);
    expect(document.querySelector('[data-country="EG"]')?.textContent).toContain('Works');
    width = 320;
    resize();
    flushSync();
    expect(requests).toHaveBeenLastCalledWith(['EG']);
  });

  test('untimed results agree with their cells even if the summary is older and a view is missing', () => {
    summary.countries = ['IR', 'CN'].map((code) =>
      country(code, { answered: 0, guessed: 0 }, { proven: 0, blocked: 0, unknown: 3 }),
    );
    views.list = [
      viewOf(
        'IR',
        [
          ['a', 'one.example', 'blocked'],
          ['b', 'two.example', 'proven'],
        ],
        null,
      ),
    ];
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const table = document.querySelector('[aria-label="Address evidence"]')!.textContent!;
    expect(table).toContain('Works');
    expect(table).toContain('1 blocked');
    expect(table).toContain('No data');
    expect(table).not.toMatch(/3 unknown|0 blocked|No recorded checks|No answers yet|Latest check/);
  });

  test('one labelled column per country, worst first, with text even without colour', () => {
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
    const headers = [...document.querySelectorAll('thead a')];
    expect(headers[0]!.textContent).toContain('AA');
    expect(headers[0]!.getAttribute('href')).toBe('/admin/servers/countries/AA');
    expect(headers[1]!.textContent).toContain('BB');
    expect(document.querySelector('thead')!.textContent).toContain('5 networks checked');
    const rows = [...document.querySelectorAll('table tbody tr')];
    expect(rows[0]!.textContent).toContain('quiet.example');
    expect([...rows[0]!.querySelectorAll('td')].map((td) => td.textContent?.trim())).toEqual([
      'Blocked',
      'Works',
    ]);
    expect(document.querySelectorAll('table tbody [data-kind="bad"]')).toHaveLength(1);
  });

  test('missing evidence is counted separately and a block leads to the selected route', () => {
    const keys = { answered: 0, guessed: 0 };
    summary.countries = [
      country('AA', keys, { proven: 0, blocked: 0, unknown: 1 }),
      country('BB', keys, { proven: 0, blocked: 1, unknown: 0 }),
    ];
    views.list = [
      viewOf('AA', [['a/b', 'quiet.example', 'unknown']]),
      viewOf('BB', [['a/b', 'quiet.example', 'blocked']]),
    ];
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    expect(document.body.textContent).toContain('Not known');
    expect(document.querySelector('button[aria-pressed=true]')?.textContent).toContain('Barbados');
    expect(document.querySelector('td a[aria-label*="Blocked"]')?.getAttribute('href')).toBe(
      '/admin/servers/countries?country=BB&target=edge%3Aa%2Fb',
    );
  });

  test('working evidence survives disabled member delivery, missing sources and country selection', () => {
    router.navigate('/admin/servers/countries?all=1&country=IR', { replace: true, scroll: false });
    summary.render = false;
    const keys = { answered: 0, guessed: 0 };
    summary.countries = [
      country('CN', keys, { proven: 0, blocked: 0, unknown: 1 }),
      country('IR', keys, { proven: 1, blocked: 0, unknown: 0 }),
    ];
    views.list = [
      viewOf('CN', [['a', 'quiet.example', 'unknown']]),
      viewOf('IR', [['a', 'quiet.example', 'proven']]),
    ];
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    expect(document.querySelector('[aria-label="Member delivery"] a')?.getAttribute('href')).toBe(
      '/admin/servers/settings?field=render.enabled',
    );
    const text = document.body.textContent!;
    expect(text.indexOf('No fronted addresses delivered')).toBeLessThan(
      text.indexOf('Address evidence'),
    );
    expect(text).toContain('No source enabled');
    expect(document.querySelector('button[aria-pressed=true]')?.textContent).toContain('Iran');
    expect(document.querySelector('[data-country=IR]')?.textContent).toContain('Works');
    button('China')!.click();
    flushSync();
    expect(router.searchParams.get('country')).toBe('CN');
    expect(router.searchParams.get('all')).toBe('1');
    expect(document.querySelector('[data-country=CN]')?.textContent).toContain('Not known');
  });

  test('history filters the selected country and source, then returns to the same cell', async () => {
    router.navigate('/admin/servers/countries?all=1', { replace: true, scroll: false });
    summary.countries = ['IR', 'RU'].map((c) =>
      country(c, { answered: 0, guessed: 0 }, { proven: 1, blocked: 0, unknown: 0 }),
    );
    views.list = ['IR', 'RU'].map((c) => viewOf(c, [['e1', 'quiet.example', 'proven']]));
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    const cell = document.querySelector<HTMLAnchorElement>('[data-country=RU]')!;
    cell.click();
    await vi.waitFor(() => expect(document.activeElement?.id).toBe('run-history'));
    expect(router.searchParams.get('target')).toBe('edge:e1');
    const select = document.querySelector<HTMLSelectElement>('#run-history select')!;
    select.value = 'checkhost';
    select.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(router.searchParams.get('source')).toBe('checkhost');
    const runs = document.querySelector('ol[aria-label="Rounds, newest first"]')!.textContent!;
    expect(runs).toContain('check-host.net');
    expect(runs).toContain('Russia');
    expect(runs).not.toContain('Iran');
    expect(runs).not.toContain('Globalping');
    document.querySelector<HTMLButtonElement>('[aria-label="Close the run history"]')!.click();
    await vi.waitFor(() => expect(document.activeElement).toBe(cell));
    expect(router.searchParams.get('all')).toBe('1');
    expect(router.searchParams.get('country')).toBe('RU');
    expect(router.searchParams.has('target')).toBe(false);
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
      document
        .querySelector('section[aria-label="Address evidence"]')!
        .textContent?.replace(/\s+/g, ' ');
    expect(document.querySelectorAll('table tbody tr')).toHaveLength(8);
    expect(head()).toContain('8 of 9 shown · Show all');
    expect(head()).not.toContain('Show all 9');
    button('Show all')!.click();
    flushSync();
    expect(document.querySelectorAll('table tbody tr')).toHaveLength(9);
    expect(head()).toContain('All 9 shown · Show fewer');
  });

  test('the list editor and Delivery are one line away, in Settings', () => {
    router.navigate('/admin/servers/countries', { replace: true, scroll: false });
    app = mountWithQuery(new QueryClient(), CountriesPage, {});
    flushSync();
    expect(document.body.textContent).toContain(
      'Which countries are censored, and how members there get keys.',
    );
    const link = [...document.querySelectorAll('a')].find(
      (a) => a.textContent?.trim() === 'Settings',
    );
    expect(link?.getAttribute('href')).toBe('/admin/servers/settings?group=countries');
    // The old view is gone from this page (legacyRoutes.ts sends ?manage=1 to Settings).
    expect(document.body.textContent).not.toContain('Save delivery');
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
});
