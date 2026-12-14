import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import type { CountryViewResponse } from '@shared/contracts/edges';
import { apiClient } from '@client/lib/api';
import { countryViewQuery } from '@client/lib/edgesApi';
import { adminCensoredCountriesQuery, appSettingsQuery } from '@client/lib/queries';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import CountryPage from './CountryPage.svelte';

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
    expect(links.map((l) => l.label)).toEqual(['Overview', 'Addresses', 'SNIs', 'Reachability']);
    expect(links[0]).toMatchObject({ current: true, href: '/admin/servers/countries/AA' });
    expect(links[3]!.href).toBe('/admin/servers/countries/AA?tab=reachability');
    expect(document.querySelector('nav[aria-label="Country"]')!.textContent).toContain('More');
    expect(text()).toContain('Addresses are checked from here. SNIs are not checked from inside.');
    expect(text()).toContain('Least-loaded location.');
    expect(text()).toContain('Mark an address for this country');
  });

  test('the expanded address matrix survives country tabs and the return link', () => {
    open('/admin/servers/countries/AA?all=1&tab=addresses', view());
    expect(sectionLinks().map((l) => l.href)).toEqual([
      '/admin/servers/countries/AA?all=1',
      '/admin/servers/countries/AA?tab=addresses&all=1',
      '/admin/servers/countries/AA?tab=snis&all=1',
      '/admin/servers/countries/AA?tab=reachability&all=1',
    ]);
    expect(document.querySelector('a[href$="countries?country=AA&all=1"]')).not.toBeNull();
  });

  test('one count: the pill, header, tab badge and affected addresses agree', () => {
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
    const works = { ...blocked, edgeId: 'e2', address: 'calm.example', state: 'proven' };
    open(
      '/admin/servers/countries/AA',
      view({
        totals: {
          addresses: { proven: 1, blocked: 1, unknown: 0 },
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
                addresses: [blocked, works],
                names: [],
                members: {} as never,
                openMembers: null,
                targetAdds: null,
              },
            ],
          },
        ] as never,
      }),
    );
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

  test("SNIs: the country's own list comes first", () => {
    const sni = {
      name: 'cover.example',
      family: 'fam-a',
      familyLabel: 'Fam A',
      state: 'proven' as const,
      basis: 'checks' as const,
      scope: 'only_here' as const,
      blockedElsewhere: [],
      handed: 3,
      transports: 1,
      preferred: false,
      preferDoubt: null,
    };
    open('/admin/servers/countries/AA?tab=snis', view({ curated: true, snis: [sni] }));
    expect(text()).toContain('SNIs in AA');
    expect(text()).toContain('cover.example');
    // One sample member here, above the per-port lists.
    expect(text()).toContain('What a member gets');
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

  test('Exit: saves only this country row, keeping the others', async () => {
    const patch = vi.spyOn(apiClient, 'patch').mockResolvedValue({ settings: {} } as never);
    open('/admin/servers/countries/AA?tab=exit', view());
    const first = document.querySelector<HTMLSelectElement>('select[aria-label$="location 1"]')!;
    first.value = 'loc-a';
    first.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    [...document.querySelectorAll('button')]
      .find((b) => b.textContent?.trim() === 'Save exit')!
      .click();
    await vi.waitFor(() => expect(patch).toHaveBeenCalled());
    expect(patch.mock.calls[0]![1]).toEqual({
      'delivery.country.exits': [
        { country: 'BB', locations: ['loc-a'] },
        { country: 'AA', locations: ['loc-a'] },
      ],
    });
  });
});
