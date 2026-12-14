import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { changeProviderSet, providersQuery, relayProvidersQuery } from '@client/lib/edgesApi';
import { adminCensoredCountriesQuery } from '@client/lib/queries';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import AddLocationDialog from './AddLocationDialog.svelte';

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  relayProvidersQuery: vi.fn(),
  providersQuery: vi.fn(),
  changeProviderSet: vi.fn(),
}));
vi.mock('@client/lib/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/queries')>()),
  adminCensoredCountriesQuery: vi.fn(),
}));

const location = (id: string, label: string, qualified = false) => ({
  id,
  label,
  qualified,
  enabled: true,
  meantFor: [],
  pricing: null,
});

const accounts = [
  {
    id: 'lb',
    name: 'Balancer one',
    provider: 'gcore',
    enabled: true,
    lastTestOkAt: '2026-01-01T00:00:00.000Z',
    lastTestError: null,
    locations: [location('l1', 'Place one')],
  },
  {
    id: 'cdn',
    name: 'Edge CDN',
    provider: 'fastly',
    enabled: true,
    lastTestOkAt: '2026-01-01T00:00:00.000Z',
    lastTestError: null,
    locations: [location('z1', 'zone.example', true)],
  },
];

function view(websocketNode = false) {
  return {
    hasSet: true,
    websocketNode,
    picks: [],
    outside: [],
    reduced: [],
    coolingOnly: [],
    uncarried: [],
    deficit: 0,
    missing: [],
    pool: null,
    spares: [],
    upkeepHold: null,
    available: [
      {
        locationId: 'l1',
        accountId: 'lb',
        accountName: 'Balancer one',
        provider: 'gcore',
        label: 'Place one',
        qualified: false,
        carries: ['xhttp'],
      },
    ],
    regions: [],
  };
}

const zoneAvailable = {
  locationId: 'z1',
  accountId: 'cdn',
  accountName: 'Edge CDN',
  provider: 'fastly',
  label: 'zone.example',
  qualified: true,
  carries: ['xhttp'],
};

let app: ReturnType<typeof mountWithQuery> | null = null;

function mount(props: Record<string, unknown> = {}, websocketNode = false, extra: unknown[] = []) {
  const v = view(websocketNode);
  v.available.push(...(extra as typeof v.available));
  vi.mocked(relayProvidersQuery).mockReturnValue({
    data: v,
    isPending: false,
    isError: false,
  } as never);
  vi.mocked(providersQuery).mockReturnValue({
    data: { accounts, optionSchemas: {} },
    isPending: false,
    isError: false,
  } as never);
  vi.mocked(adminCensoredCountriesQuery).mockReturnValue({ data: { countries: [] } } as never);
  app = mountWithQuery(new QueryClient(), AddLocationDialog, {
    open: true,
    relay: { id: 'r1', slug: 'node-a', name: 'node-a' },
    busy: false,
    nameOf: (k: string) => (k === 'xhttp' ? 'Freedom-XHTTP' : k),
    ...props,
  } as never);
  flushSync();
}

const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');
const button = (label: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label);

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  vi.mocked(changeProviderSet).mockReset();
});

describe('AddLocationDialog', () => {
  test('starts on the account: every account that fronts traffic, with trust and places', () => {
    mount();
    const t = text();
    expect(t).toContain('Add a location to node-a');
    expect(t).toContain('Which provider account?');
    expect(t).toContain('Balancer one');
    expect(t).toContain('1 place to pick.');
    expect(t).toContain('Edge CDN');
    expect(t).toContain('Add a provider account');
  });

  test('a WebSocket node: the load balancer is greyed with why, the CDN is chosen for you', () => {
    mount({}, true);
    const radios = [...document.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
    const lb = radios.find((r) => r.value === 'lb')!;
    const cdn = radios.find((r) => r.value === 'cdn')!;
    expect(lb.disabled).toBe(true);
    expect(cdn.checked).toBe(true);
    expect(text()).toContain('A load balancer cannot carry a WebSocket node');
  });

  test('Continue shows the account’s places, its only location picked', async () => {
    mount();
    document.querySelector<HTMLInputElement>('input[value="lb"]')!.click();
    flushSync();
    button('Continue')!.click();
    flushSync();
    await tick();
    expect(text()).toContain('Where in it?');
    expect(text()).toContain('Carries Freedom-XHTTP');
    const place = [...document.querySelectorAll<HTMLInputElement>('input[type="radio"]')][0]!;
    expect(place.checked).toBe(true);
    expect(text()).toContain('New location in this account');
  });

  test('started on an account and location: Review, then Add posts the node’s set change', async () => {
    vi.mocked(changeProviderSet).mockResolvedValue({ ok: true, runId: null } as never);
    mount({ account: 'lb', location: 'l1' });
    await tick();
    flushSync();
    const t = text();
    expect(t).toContain('New addresses for Freedom-XHTTP at Place one (Balancer one, Gcore).');
    expect(t).toContain('Not trusted yet');
    expect(t).toContain('you review it before members get it');
    button('Add location')!.click();
    await vi.waitFor(() => expect(changeProviderSet).toHaveBeenCalledWith('r1', { add: ['l1'] }));
    await vi.waitFor(() => expect(text()).toContain('Which countries should use it first?'));
    expect(text()).toContain('Meant for no country in particular.');
    expect(button('Choose countries')).toBeDefined();
  });

  test('another account drops the location picked in the one before', async () => {
    mount({}, false, [zoneAvailable]);
    document.querySelector<HTMLInputElement>('input[value="lb"]')!.click();
    flushSync();
    button('Continue')!.click();
    flushSync();
    await tick();
    expect(text()).toContain('Place one');
    button('Back')!.click();
    flushSync();
    await tick();
    document.querySelector<HTMLInputElement>('input[value="cdn"]')!.click();
    flushSync();
    button('Continue')!.click();
    flushSync();
    await tick();
    const t = text();
    expect(t).toContain('zone.example');
    expect(t).not.toContain('Place one');
    const place = [...document.querySelectorAll<HTMLInputElement>('input[type="radio"]')][0]!;
    expect(place.checked).toBe(true);
  });

  test('a busy node cannot add', async () => {
    mount({ account: 'lb', location: 'l1', busy: true });
    await tick();
    flushSync();
    expect(text()).toContain('A run or a replacement is under way on this node.');
    expect(button('Add location')?.disabled).toBe(true);
  });
});
