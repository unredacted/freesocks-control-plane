import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import type {
  CountryViewName,
  CountryViewOrigin,
  CountryViewResponse,
} from '@shared/contracts/edges';
import { apiClient } from '@client/lib/api';
import { countryViewQuery } from '@client/lib/edgesApi';
import { adminCensoredCountriesQuery, appSettingsQuery } from '@client/lib/queries';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import CountryPage from './CountryPage.svelte';
import { addressRows } from './countryWords';

const loaded = <T>(data: T) => ({
  isPending: false,
  isError: false,
  error: null,
  data,
  refetch: () => Promise.resolve(),
});

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  edgeConfigQuery: () => loaded({ config: { render: { enabled: true } } }),
  countryViewQuery: vi.fn(),
  countryPreferencesQuery: () =>
    loaded({
      country: 'AA',
      listed: true,
      steering: true,
      exits: [],
      exitChoices: [{ code: 'loc-a', label: 'Alpha', online: true }],
      maxExits: 3,
      maxMeantFor: 8,
      edgeLocations: [
        {
          locationId: 'l1',
          accountId: 'acc',
          accountName: 'Gcore',
          provider: 'gcore',
          label: 'Gcore A',
          place: null,
          enabled: true,
          inUse: 2,
          meantFor: false,
          others: ['BB'],
          only: false,
          locked: null,
        },
        {
          locationId: 'l2',
          accountId: 'acc',
          accountName: 'Gcore',
          provider: 'gcore',
          label: 'Gcore B',
          place: null,
          enabled: true,
          inUse: 0,
          meantFor: true,
          others: [],
          only: true,
          locked: 'only_last',
        },
      ],
    }),
  edgeCountriesQuery: () => ({
    isPending: false,
    isError: false,
    data: {
      enabled: true,
      countries: ['AA'],
      controls: [],
      groups: [],
      edges: [],
      marks: [],
      sources: [],
    },
  }),
  probeMatrixQuery: () => ({
    isPending: false,
    isError: false,
    data: { countries: ['AA', 'BB'], targets: [], sources: [] },
  }),
  probeHistoryQuery: () => ({
    isPending: false,
    isError: false,
    data: { from: '', countries: [], targets: [], app: [], truncated: false },
  }),
}));

vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminCensoredCountriesQuery: vi.fn(),
  appSettingsQuery: vi.fn(),
  configQuery: () => ({
    isPending: false,
    isError: false,
    data: { locations: [{ code: 'loc-a', label: 'Alpha' }] },
  }),
}));

// "What a member gets" on the SNIs section: one sample member with no port.
vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  sampleQuery: () => ({
    isPending: false,
    isError: false,
    data: {
      seed: '1',
      country: 'AA',
      client: 'other',
      clients: ['other'],
      mode: null,
      modes: [],
      byMode: false,
      namesByCountry: true,
      steered: true,
      countries: ['AA'],
      truncated: false,
      ports: [],
    },
  }),
}));

vi.mock('@client/lib/countryListsApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/countryListsApi')>()),
  countryListsQuery: () => ({ isPending: false, isError: false, data: { lists: [] } }),
}));

const ZERO = { proven: 0, blocked: 0, unknown: 0 };
function view(over: Partial<CountryViewResponse> = {}): CountryViewResponse {
  return {
    country: 'AA',
    generatedAt: Date.now(),
    listed: { checkEdges: true, checkNamesInside: false, nameChecksRun: false },
    probes: { asked: true, windowMs: 0, sources: [] },
    switches: {
      probes: true,
      countryChecks: true,
      steering: true,
      render: true,
      names: true,
      nameChecks: true,
      realHost: false,
    },
    controls: [],
    curated: false,
    totals: {
      addresses: ZERO,
      servedOverV6: 0,
      names: ZERO,
      originsAtRisk: 0,
      lastEvidenceAt: null,
    },
    origins: [],
    snis: [],
    meantFor: [],
    exits: [],
    keys: { counted: true, countedAt: Date.now() - 3_600_000, answered: 180, guessed: 32 },
    namePool: null,
    sources: [],
    ...over,
  };
}

const LIST = {
  countries: [
    { code: 'AA', checkEdges: true, checkNamesInside: false },
    { code: 'BB', checkEdges: false, checkNamesInside: true },
  ],
  stored: true,
  max: 40,
  legacyChanged: [],
};

let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  vi.restoreAllMocks();
  router.navigate('/', { replace: true, scroll: false });
});

function open(path: string, v: CountryViewResponse, list = LIST) {
  router.navigate(path, { replace: true, scroll: false });
  vi.mocked(countryViewQuery).mockReturnValue(loaded(v) as never);
  vi.mocked(adminCensoredCountriesQuery).mockReturnValue(loaded(list) as never);
  vi.mocked(appSettingsQuery).mockReturnValue(
    loaded({ 'delivery.country.exits': [{ country: 'BB', locations: ['loc-a'] }] }) as never,
  );
  app = mountWithQuery(new QueryClient(), CountryPage, { code: 'AA' });
  flushSync();
}

const text = () => document.body.textContent ?? '';
const sectionLinks = () =>
  [...document.querySelectorAll('nav[aria-label="Country"] a')].map((a) => ({
    label: a.textContent?.trim(),
    href: a.getAttribute('href'),
    current: a.getAttribute('aria-current') === 'page',
  }));

describe('CountryPage', () => {
  test('keeps desktop tabs and country facts without repeating every destination', () => {
    open('/admin/servers/countries/AA', view());
    const links = sectionLinks();
    expect(links.map((l) => l.label)).toEqual([
      'Members get',
      'Addresses',
      'SNIs',
      'Reachability',
      'Preferences',
    ]);
    expect(links[0]).toMatchObject({ current: true, href: '/admin/servers/countries/AA' });
    expect(links[3]!.href).toBe('/admin/servers/countries/AA?tab=reachability');
    expect(document.querySelector('nav[aria-label="Country"]')!.textContent).toContain('More');
    expect(text()).toContain('Addresses are checked from here. SNIs are not checked from inside.');
    expect(text()).toContain('Exit: least loaded. Address locations: none set.');
    expect(text()).toContain('Mark an address for this country');
  });

  test('the first tab answers what a member here gets', () => {
    open('/admin/servers/countries/AA', view());
    const tabs = document.querySelector('nav')?.textContent ?? '';
    expect(tabs).toContain('Members get');
    const sample = document.querySelector('section[aria-label="What a member here gets"]');
    expect(sample).not.toBeNull();
    // It comes before the address evidence.
    const evidence = document.querySelector('section[aria-label="Address evidence"]');
    expect(
      evidence ? sample!.compareDocumentPosition(evidence) & Node.DOCUMENT_POSITION_FOLLOWING : 1,
    ).toBeTruthy();
  });

  test('the expanded address matrix survives country tabs and the return link', () => {
    open('/admin/servers/countries/AA?all=1&tab=addresses', view());
    expect(sectionLinks().map((l) => l.href)).toEqual([
      '/admin/servers/countries/AA?all=1',
      '/admin/servers/countries/AA?tab=addresses&all=1',
      '/admin/servers/countries/AA?tab=snis&all=1',
      '/admin/servers/countries/AA?tab=reachability&all=1',
      '/admin/servers/countries/AA?tab=preferences&all=1',
    ]);
    expect(document.querySelector('a[href$="countries?country=AA&all=1"]')).not.toBeNull();
  });

  function withAddresses(working = 1) {
    const blocked = {
      edgeId: 'e1',
      kind: 'edge',
      publication: 'published',
      address: 'quiet.example',
      state: 'blocked',
      basis: 'checks',
      until: null,
      v6: null,
      evidence: { probes: null, round: null, address: null, answers: [] },
      handed: { primary: 0, backup: 0 },
      lists: [],
      path: null,
    };
    const works = { ...blocked, state: 'proven' };
    return view({
      totals: {
        addresses: { proven: working, blocked: 1, unknown: 0 },
        servedOverV6: 0,
        names: ZERO,
        originsAtRisk: 0,
        lastEvidenceAt: null,
      },
      origins: [
        {
          relayId: 'r1',
          slug: 'node-a',
          label: null,
          kind: 'panel-node',
          nodeName: 'node-a',
          enabled: true,
          atRisk: false,
          direct: null,
          listeners: [
            {
              listenerId: 'l1',
              key: 'k',
              protocol: 'vless',
              streamTransport: 'raw',
              security: 'reality',
              usable: true,
              addresses: [
                blocked,
                ...Array.from({ length: working }, (_, i) => ({
                  ...works,
                  edgeId: 'e' + (i + 2),
                  address: 'calm-' + i + '.example',
                })),
              ],
              names: [],
              members: {} as never,
              openMembers: null,
              targetAdds: null,
            },
          ],
        },
      ] as never,
    });
  }

  test('one count: the pill, header, tab badge and affected addresses agree', () => {
    open('/admin/servers/countries/AA', withAddresses());
    expect(text()).toContain('1 blocked');
    expect(text()).toContain('1 of 2 ways in reachable');
    const badge = document.querySelector('nav[aria-label="Country"] a[href$="tab=addresses"]')!;
    expect(badge.textContent).toContain('1');
    expect(text()).toContain('quiet.example');
    expect(document.querySelector('a[href$="target=edge%3Ae1"]')?.getAttribute('href')).toBe(
      '/admin/servers/countries/AA?tab=reachability&target=edge%3Ae1',
    );
    expect(text()).toContain('Some published addresses are blocked here.');
    expect(text()).not.toContain('Delivery and evidence');
  });

  test('address links open the correct page and filtering searches the full list', () => {
    const v = withAddresses(14);
    const last = addressRows(v, Date.now()).at(-1)!;
    open('/admin/servers/countries/AA?tab=addresses&address=' + encodeURIComponent(last.id), v);
    expect(text()).toContain('13–15 of 15 addresses');
    const current = document.querySelector(
      'ul[aria-label="Addresses from AA"] button[aria-expanded="true"]',
    );
    expect(current?.textContent).toContain(last.address);
    expect(document.querySelector('a[data-run-target]')?.getAttribute('data-run-target')).toBe(
      last.target,
    );
    const search = document.querySelector<HTMLInputElement>('input[type="search"]')!;
    search.value = 'QUIET';
    search.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(text()).toContain('quiet.example');
    expect(text()).not.toContain(last.address);
    const status = document.querySelector<HTMLSelectElement>(
      'select[aria-label="Address status"]',
    )!;
    status.value = 'Works';
    status.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(text()).toContain('No matching addresses.');
    document.querySelector<HTMLButtonElement>('ul[aria-label="Addresses from AA"] button')!.click();
    flushSync();
    expect(text()).toContain('13–15 of 15 addresses');
  });

  test('unknown routes cannot imply that members can connect or that nothing fails', () => {
    const v = view();
    v.totals = { ...v.totals, addresses: { proven: 0, blocked: 0, unknown: 3 } };
    open('/admin/servers/countries/AA', v);
    expect(text()).toContain('0 of 3 ways in reachable');
    expect(text()).toContain('Too little evidence to tell whether members can connect');
    expect(text()).not.toContain('Nothing fails here');
    expect(text()).not.toContain('Turn it on under Checks from here');
  });

  test('a block with steering off does not promise automatic avoidance', () => {
    const v = view();
    v.totals = { ...v.totals, addresses: { proven: 1, blocked: 1, unknown: 0 } };
    v.switches.steering = false;
    open('/admin/servers/countries/AA', v);
    expect(text()).toContain('Members may receive blocked addresses');
  });

  test('control countries read in plain words, never as codes', () => {
    open('/admin/servers/countries/AA', view({ controls: ['DE', 'JP'] }));
    expect(text()).toContain('Compared with');
    expect(text()).toContain('Germany and Japan, to tell a block from an outage.');
    expect(text()).not.toContain('Control countries');
  });

  test('the Keys line says how many keys are set to the country; counts only, no link', () => {
    open('/admin/servers/countries/AA', view());
    expect(text()).toContain(
      "212 keys are set to this country: 180 by the member's own answer, 32 by FCP's guess.",
    );
    expect(text()).toContain('212 keys set to this country');
  });

  test('a country off the list gets no count of its own', () => {
    open(
      '/admin/servers/countries/AA',
      view({ listed: null, keys: { counted: true, countedAt: 1, answered: 0, guessed: 0 } }),
    );
    expect(text()).toContain(
      'Keys are counted per country only for countries on the censored-country list.',
    );
    expect(text()).not.toContain('No key is set to this country.');
  });

  test('before the first count it says so, never zero', () => {
    open(
      '/admin/servers/countries/AA',
      view({ keys: { counted: false, countedAt: null, answered: 0, guessed: 0 } }),
    );
    expect(text()).toContain('Keys by country are not counted yet.');
    expect(text()).not.toContain('No key is set to this country.');
  });

  test("SNIs: the country's own list can be read even without per-node details", () => {
    const sni = {
      name: 'cover.example',
      family: 'fam-a',
      familyLabel: 'Fam A',
      state: 'proven' as const,
      basis: 'checks' as const,
      scope: 'only_here' as const,
      blockedElsewhere: [],
      handed: 0.3,
      transports: 1,
      preferred: false,
      preferDoubt: null,
    };
    open('/admin/servers/countries/AA?tab=snis', view({ curated: true, snis: [sni] }));
    expect(text()).toContain('SNIs in AA');
    expect(text()).toContain('cover.example');
    // The member sample lives on Members get; the SNIs tab links to it.
    expect(text()).not.toContain('What a member gets');
    expect(text()).toContain('Which SNI one member gets, and why: Members get');
    const button = document.querySelector<HTMLButtonElement>('ul[aria-label="SNIs"] button')!;
    expect(button.getAttribute('aria-expanded')).toBe('false');
    button.click();
    flushSync();
    expect(text()).toContain('Checks suggest it works. No mark applied yet.');
    expect(text()).toContain('30% of sampled keys');
    expect(document.querySelector('a[href$="/snis/lists/fam-a"]')).not.toBeNull();
  });

  test('SNIs: one row per name, with search, node filters and expandable evidence at scale', () => {
    const names: CountryViewName[] = Array.from({ length: 40 }, (_, i) => ({
      name: `site-${i}.example`,
      family: 'fam-a',
      familyLabel: 'List A',
      status: 'active',
      drainUntil: null,
      qualified: true,
      state: i === 1 ? 'blocked' : 'proven',
      basis: i === 1 ? 'checks' : 'mark',
      markAt: null,
      offered: true,
      preferred: false,
      blockedElsewhere: [],
      checks: null,
      reports: null,
      realHost: null,
      lists: null,
      handed: 0.1,
    }));
    const makeNode = (id: string, entries: CountryViewName[]): CountryViewOrigin => ({
      relayId: id,
      slug: id,
      label: id,
      kind: 'panel-node',
      nodeName: null,
      enabled: true,
      direct: null,
      atRisk: false,
      listeners: [
        {
          listenerId: id + '-l',
          key: 'a',
          protocol: 'vless',
          streamTransport: 'raw',
          security: 'reality',
          usable: true,
          names: entries,
          addresses: [],
          members: {} as never,
          openMembers: null,
          targetAdds: null,
        },
      ],
    });
    const origins = [
      makeNode('alpha', names),
      makeNode('beta', [
        { ...names[0]!, handed: 0.5 },
        { ...names[2]!, name: 'old.example', status: 'retired', offered: false, handed: 0 },
      ]),
    ];
    open('/admin/servers/countries/AA?tab=snis', view({ origins }));
    const rows = () =>
      document.querySelectorAll<HTMLButtonElement>(
        'ul[aria-label="SNIs"] > li > button[aria-expanded]',
      );
    expect(rows()).toHaveLength(12);
    expect(text()).toContain('12 of 41 SNIs');
    document.querySelector<HTMLButtonElement>('button[aria-label="Next SNIs"]')!.click();
    flushSync();
    expect(rows()).toHaveLength(12);
    expect(text()).toContain('13–24 of 41 SNIs');
    document.querySelector<HTMLButtonElement>('button[aria-label="Previous SNIs"]')!.click();
    flushSync();
    rows()[0]!.click();
    flushSync();
    expect(text()).toContain('10% of sample');
    expect(text()).toContain('50% of sample');
    expect(
      document.querySelectorAll('ul[aria-label="Transports for site-0.example"] a'),
    ).toHaveLength(2);
    const search = document.querySelector<HTMLInputElement>('input[type="search"]')!;
    search.value = 'SITE-39';
    search.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(rows()).toHaveLength(1);
    expect(rows()[0]!.textContent).toContain('site-39.example');
    const filter = document.querySelector<HTMLSelectElement>(
      'select[aria-label="Filter by node"]',
    )!;
    filter.value = 'beta';
    filter.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(text()).toContain('No matching SNIs.');
    search.value = 'list a';
    search.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    expect(rows()).toHaveLength(2);
    expect(text()).toContain('Draining');
    rows()[0]!.click();
    flushSync();
    expect(text()).not.toContain('10% of sample');
    expect(text()).toContain('50% of sample');
    filter.value = '';
    filter.dispatchEvent(new Event('change', { bubbles: true }));
    const status = document.querySelector<HTMLSelectElement>(
      'select[aria-label="Filter by SNI status"]',
    )!;
    status.value = 'review';
    status.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(rows()).toHaveLength(1);
    expect(rows()[0]!.textContent).toContain('May be blocked');
  });

  test('Checks from here: a switch saves the whole list with only that switch changed', async () => {
    const put = vi.spyOn(apiClient, 'put').mockResolvedValue(LIST as never);
    open('/admin/servers/countries/AA?tab=checks', view());
    expect(sectionLinks().find((l) => l.current)?.label).toBe('Checks from here');
    expect(text()).toContain('Whoever runs one sees the address and the SNI.');
    const inside = document.querySelector<HTMLButtonElement>(
      'button[role="switch"][id$="checkNamesInside"]',
    );
    expect(inside).not.toBeNull();
    inside!.click();
    await vi.waitFor(() => expect(put).toHaveBeenCalled());
    expect(put.mock.calls[0]![0]).toBe('/api/v1/admin/censored-countries');
    expect(put.mock.calls[0]![1]).toEqual({
      countries: [
        { code: 'AA', checkEdges: true, checkNamesInside: true },
        { code: 'BB', checkEdges: false, checkNamesInside: true },
      ],
    });
  });

  test('a country off the list cannot be marked, and can be added from Checks from here', async () => {
    const put = vi.spyOn(apiClient, 'put').mockResolvedValue(LIST as never);
    open('/admin/servers/countries/AA?tab=checks', view({ listed: null }), {
      ...LIST,
      countries: [LIST.countries[1]!],
    });
    const button = (label: string) =>
      [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);
    expect(button('Mark an address for this country')?.disabled).toBe(true);
    expect(text()).toContain('is not on the censored-country list');
    button('Add it to the list')!.click();
    await vi.waitFor(() => expect(put).toHaveBeenCalled());
    expect(put.mock.calls[0]![1]).toEqual({
      countries: [
        { code: 'BB', checkEdges: false, checkNamesInside: true },
        { code: 'AA', checkEdges: true, checkNamesInside: false },
      ],
    });
  });

  test('Preferences (the old Exit tab too): one save sends exits and edge locations', async () => {
    const post = vi.spyOn(apiClient, 'post').mockImplementation((async (url: string) =>
      url.endsWith('/estimate')
        ? {
            steering: true,
            listed: true,
            changed: 1,
            nodes: [{ relaySlug: 'n1', label: 'Node one', sampled: 100, moved: 40 }],
          }
        : { ok: true, exitsChanged: true, locationsChanged: 1, nodes: 1 }) as never);
    open('/admin/servers/countries/AA?tab=exit', view());
    expect(sectionLinks().find((l) => l.current)?.label).toBe('Preferences');
    expect(text()).toContain('Exit locations');
    expect(text()).toContain('Gcore A');
    expect(text()).toContain('2 in use · Also for Barbados');
    // Locked: only for its countries, and AA is the last one.
    const boxes = [...document.querySelectorAll<HTMLButtonElement>('button[role="checkbox"]')];
    expect(boxes).toHaveLength(2);
    expect(boxes[1]!.disabled).toBe(true);
    expect(text()).toContain('Turn that off on the location first.');
    const first = document.querySelector<HTMLSelectElement>('select')!;
    first.value = 'loc-a';
    first.dispatchEvent(new Event('change', { bubbles: true }));
    boxes[0]!.click();
    flushSync();
    await vi.waitFor(() => expect(text()).toContain('About 40% of members in'));
    [...document.querySelectorAll('button')]
      .find((b) => b.textContent?.trim() === 'Save preferences')!
      .click();
    await vi.waitFor(() =>
      expect(
        post.mock.calls.some(([url]) => String(url).endsWith('/countries/AA/preferences')),
      ).toBe(true),
    );
    const saved = post.mock.calls.find(([url]) =>
      String(url).endsWith('/countries/AA/preferences'),
    )!;
    expect(saved[1]).toEqual({ exits: ['loc-a'], edgeLocationIds: ['l2', 'l1'] });
  });
});
