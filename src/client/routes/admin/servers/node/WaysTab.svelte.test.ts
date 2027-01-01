/** Delivery evidence, address inventory, deep links and review gates on Ways in. */
import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import type { EdgeAdmin } from '@shared/contracts/edges';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import WaysTab from './WaysTab.svelte';

/** What a test changes about the mocked reads. */
const data = vi.hoisted(() => ({
  edges: [] as unknown[],
  delivery: null as string | null,
  code: null as string | null,
  missing: false,
  runId: null as string | null,
  failedRunId: null as string | null,
  rendering: undefined as boolean | undefined,
  previewError: false,
  require: vi.fn(),
  rotate: vi.fn(),
  provision: vi.fn(),
  publish: vi.fn(),
  items: [] as unknown[],
  holds: [] as unknown[],
  spares: [] as unknown[],
  rotations: [] as unknown[],
  countries: undefined as unknown,
}));

const q = (d: unknown) => ({
  data: d,
  isPending: false,
  isError: false,
  isSuccess: true,
  error: null,
  dataUpdatedAt: Date.now(),
  refetch: () => Promise.resolve(),
});

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  relayLookupQuery: () =>
    q({
      id: 'r1',
      slug: 'node-a',
      label: 'Node A',
      origin: { kind: data.delivery ? 'panel-node' : 'manual' },
      enabled: true,
      rotationsToday: 1,
      maxRotationsPerDay: 3,
      bindingDeferred: data.delivery === 'direct',
      autoRotate: true,
      autoReplaceHolds: data.holds,
      publishedEdgeIds: [],
      desiredPublished: 2,
      wantedPublished: 2,
      drainMinutes: 1440,
      edgePick: null,
      lanes: null,
      activeRotationId: null,
    }),
  attentionQuery: () =>
    q({
      items: data.items,
      origins:
        data.delivery && !data.missing
          ? [
              {
                relaySlug: 'node-a',
                status: {
                  delivery: { kind: data.delivery, code: data.code },
                  runId: data.runId,
                  failedRunId: data.failedRunId,
                },
              },
            ]
          : [],
      fleet: null,
      generatedAt: new Date().toISOString(),
    }),
  relayListenersQuery: () =>
    q({
      listeners: [
        { id: 'l1', listenerKey: 'k1', retired: false, transport: 'tcp', originPort: 443 },
      ],
    }),
  relayEdgesQuery: () => q(data.edges),
  relayRotationsQuery: () => q(data.rotations),
  relayProvidersQuery: () =>
    q({
      picks: [
        {
          locationId: 'loc-1',
          accountId: 'a1',
          accountName: 'LB account A',
          provider: 'gcore',
          label: 'Frankfurt',
        },
      ],
      outside: [],
      spares: data.spares,
      missing: [],
      pool: null,
      websocketNode: false,
    }),
  edgeConfigQuery: () =>
    q(
      data.rendering === undefined
        ? undefined
        : {
            config: {
              enabled: false,
              render: { enabled: data.rendering },
              clientCheck: { enabled: false },
              trust: { promoteAfterDays: 14 },
            },
          },
    ),
  requireRelayEdges: data.require,
  provisionRelay: data.provision,
  publishRelayEdge: data.publish,
  rotateRelayEdge: data.rotate,
  edgeCountriesQuery: () => q(data.countries),
  clientCheckStatusQuery: () => q({ configured: false }),
  relaySimulationsQuery: () => q(undefined),
  providersQuery: () => q({ accounts: [] }),
  templatesQuery: () => q({ templates: [] }),
  testLinksQuery: () => q([]),
  preflightRelay: () =>
    data.previewError
      ? Promise.reject(new Error('Preview failed'))
      : Promise.resolve({ blockers: [], warnings: [], wouldSelect: null }),
}));

function edge(id: string, v4: string, over: Record<string, unknown> = {}): EdgeAdmin {
  return {
    id,
    name: `edge-${id}`,
    status: 'active',
    publication: 'published',
    listenerId: 'l1',
    locationId: 'loc-1',
    provider: 'gcore',
    lane: null,
    audience: [],
    layer: 'l4',
    managed: true,
    health: 'online',
    reachability: { byCountry: [] },
    addresses: { v4, v6: null, hostname: null },
    listeners: [{ edgePort: 443, originAddress: '203.0.113.14', originPort: 443 }],
    verification: { required: true, current: true, stale: false },
    clientCheck: null,
    publishedAt: new Date(Date.now() - 6 * 86_400_000).toISOString(),
    createdAt: new Date(Date.now() - 7 * 86_400_000).toISOString(),
    drainUntil: null,
    drainHold: null,
    burnedAt: null,
    ...over,
  } as never;
}

/** The checks from each country: IR blocks e2, reaches e1. */
function countries() {
  const row = (country: string, state: 'proven' | 'blocked') => ({
    country,
    combined: state,
    blockedSince: null,
    effective: { country, state, from: 'edge' },
    address: {
      state,
      reason: null,
      decidedAt: null,
      until: null,
      blockedRounds: 0,
      repeatAt: null,
    },
    handshake: { state: 'none', reason: null, until: null, pathBatches: 0, lastBatchAt: null },
    lastRound: {
      roundId: null,
      at: new Date().toISOString(),
      result: state,
      reason: null,
      ok: state === 'proven' ? 5 : 2,
      fail: state === 'proven' ? 0 : 3,
      networks: 5,
      controlsOk: 1,
      v6Result: null,
    },
  });
  return {
    enabled: true,
    countries: ['IR', 'RU'],
    controls: [],
    groups: [],
    edges: [
      {
        edgeId: 'e1',
        relaySlug: 'node-a',
        groupKey: 'g',
        provider: 'gcore',
        status: 'active',
        publication: 'published',
        countries: [row('IR', 'proven'), row('RU', 'proven')],
      },
      {
        edgeId: 'e2',
        relaySlug: 'node-a',
        groupKey: 'g',
        provider: 'gcore',
        status: 'active',
        publication: 'published',
        countries: [row('IR', 'blocked'), row('RU', 'proven')],
      },
    ],
    marks: [],
    sources: [],
  };
}

let app: ReturnType<typeof mountWithQuery> | null = null;

async function settle(): Promise<void> {
  flushSync();
  await tick();
  await new Promise((r) => setTimeout(r, 0));
  flushSync();
}

async function mount(props: Record<string, unknown> = {}): Promise<string> {
  app = mountWithQuery(new QueryClient(), WaysTab, {
    slug: 'node-a',
    node: { name: 'node-a', country: 'NL' },
    ...props,
  } as never);
  await settle();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  data.edges = [];
  data.delivery = null;
  data.missing = false;
  data.rendering = undefined;
  data.runId = data.failedRunId = data.code = null;
  vi.clearAllMocks();
  data.previewError = false;
  data.items = [];
  data.spares = [];
  data.rotations = [];
  data.countries = undefined;
  router.navigate('/', { replace: true });
});

const button = (name: RegExp | string, root: ParentNode = document) =>
  [...root.querySelectorAll<HTMLElement>('button, [role="menuitem"]')].find((b) =>
    typeof name === 'string'
      ? (b.textContent ?? '').trim() === name
      : name.test(b.textContent ?? ''),
  );
const dialogTitles = () =>
  [
    ...document.querySelectorAll('[role="alertdialog"][data-state="open"] [data-slot$="title"]'),
  ].map((t) => (t.textContent ?? '').trim());
const dialog = () => document.querySelector('[role="alertdialog"][data-state="open"]')!;
async function click(el: HTMLElement | undefined): Promise<void> {
  expect(el, 'the control to click is on the page').toBeTruthy();
  el!.click();
  await settle();
}
const table = () => document.querySelector('[data-testid="every-address"]')!;
const tableRow = (address: string) =>
  [...table().querySelectorAll<HTMLElement>('[data-address]')].find((r) =>
    (r.textContent ?? '').includes(address),
  );
async function openActions() {
  const menu = button('Address actions')!;
  menu.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await settle();
}
const spareItem = {
  kind: 'pool_below_desired',
  action: 'publish',
  relaySlug: 'node-a',
  relayId: 'r1',
  edgeId: 's1',
  code: 'pool_below_desired',
  facts: {},
};

describe('Ways in', () => {
  test('inventory is grouped and no published row is selected by default', async () => {
    data.edges = [
      edge('e1', '192.0.2.1'),
      edge('s1', '192.0.2.9', { publication: 'unpublished' }),
      edge('d1', '192.0.2.5', {
        publication: 'draining',
        drainUntil: new Date(Date.now() + 3 * 3_600_000).toISOString(),
      }),
    ];
    const text = await mount();
    expect(text).toContain('Published addresses');
    expect(text).toContain('1 spare · 1 retiring');
    expect(text).toContain('You distribute the client settings');
    expect(text).not.toContain('In use');
    expect(table().querySelector('details')?.open).toBe(false);
    expect(tableRow('192.0.2.9')?.textContent).toContain('Spare');
    expect(tableRow('192.0.2.5')?.textContent).toContain('Retiring');
    expect(button('Replace')).toBeUndefined();
    expect(button('Address actions')).toBeUndefined();
    await click(tableRow('192.0.2.1')?.querySelector('button')!);
    expect(table().textContent?.match(/192\.0\.2\.1/g)).toHaveLength(1);
    expect(button('Address actions')).toBeTruthy();
    await click(tableRow('192.0.2.1')?.querySelector('button')!);
    expect(router.searchParams.has('address')).toBe(false);
  });

  test('published inventory with rendering off points directly to the setting', async () => {
    data.delivery = 'dark';
    data.code = 'render_disabled';
    data.edges = [edge('e1', '192.0.2.1')];
    const text = await mount();
    expect(text).toContain('New configurations unavailable');
    expect(text).toContain('Existing clients keep their last configuration.');
    expect(
      document.querySelector('a[href="/admin/servers/settings?field=render.enabled"]')?.textContent,
    ).toContain('Review rendering');
    expect(text).not.toContain('Put an address');
    expect(button('Review cost')).toBeUndefined();
  });

  test('an empty pool precedes the rendering step and cost review never buys an address', async () => {
    data.delivery = 'dark';
    data.code = 'empty_pool';
    data.rendering = false;
    const text = await mount();
    expect(text).toMatch(/Publish a tested address.*Turn on subscription rendering/);
    await click(button('Review cost'));
    expect(router.searchParams.get('wayAction')).toBe('add');
    expect(dialogTitles()).toEqual(['Add a spare address?']);
    expect(data.provision).not.toHaveBeenCalled();
    await click(button('Cancel', dialog()));
    expect(router.searchParams.has('wayAction')).toBe(false);
  });

  test('only an eligible spare is offered, and the review accounts for rendering', async () => {
    data.delivery = 'dark';
    data.code = 'empty_pool';
    data.rendering = false;
    data.edges = [edge('s1', '192.0.2.9', { publication: 'unpublished' })];
    data.items = [spareItem];
    await mount();
    await click(button('Review spare'));
    expect(dialogTitles()[0]).toContain('192.0.2.9');
    expect(dialog().textContent).toContain('until rendering is on');
    expect(dialog().textContent).not.toContain('on their next subscription refresh');
    expect(data.publish).not.toHaveBeenCalled();
    data.publish.mockResolvedValueOnce({ rotationId: 'r2' });
    await click(button('Publish address', dialog()));
    expect(data.publish).toHaveBeenCalledWith('r1', { edgeId: 's1' });
    expect(router.searchParams.get('rotation')).toBe('r2');
  });

  test('a reserved spare cannot be presented as a fix', async () => {
    data.delivery = 'dark';
    data.code = 'empty_pool';
    data.edges = [edge('s1', '192.0.2.9', { publication: 'unpublished' })];
    data.items = [{ ...spareItem, action: 'open_relay', code: 'pool_reserved' }];
    expect(await mount()).toContain('reserved for another location');
    expect(button('Review spare')).toBeUndefined();
    expect(button('Review cost')).toBeTruthy();
  });

  test('test an unverified spare first and preserve its link', async () => {
    data.delivery = 'dark';
    data.code = 'empty_pool';
    data.edges = [
      edge('s1', '192.0.2.9', {
        publication: 'unpublished',
        verification: { required: true, current: false, record: null },
      }),
    ];
    await mount();
    await click(button('Test spare'));
    expect(router.searchParams.get('test')).toBe('s1');
    expect(data.provision).not.toHaveBeenCalled();
  });

  test('missing delivery keeps known inventory without guessing what members get', async () => {
    data.delivery = 'direct';
    data.missing = true;
    data.edges = [edge('e1', '192.0.2.1')];
    const text = await mount();
    expect(text).toContain('Member delivery unknown');
    expect(text).toContain('1 published');
    expect(text).not.toContain('Members still use the direct address');
    expect(button('Review go-live')).toBeUndefined();
  });

  test.each(['runId', 'failedRunId'] as const)(
    'the %s link opens recovery before go-live',
    async (kind) => {
      data.delivery = 'direct';
      data.edges = [edge('e1', '192.0.2.1')];
      data[kind] = 'run-1';
      router.navigate('/n?tab=ways&wayAction=live', { replace: true });
      await mount({ runHref: (id: string) => '/n?run=' + id });
      expect(document.querySelector('a[href="/n?run=run-1"]')).toBeTruthy();
      expect(button('Review go-live')).toBeUndefined();
      expect(dialogTitles()).toEqual([]);
      expect(data.require).not.toHaveBeenCalled();
    },
  );

  test('delivery, not the presence of an address, determines what members get', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    data.delivery = 'direct';
    const text = await mount();
    expect(text).toContain('Members still use the direct address');
    expect(text).not.toContain('Members use fronted addresses');
    await click(button('Review go-live'));
    expect(router.searchParams.get('wayAction')).toBe('live');
    expect(dialog().textContent).toContain('all enabled nodes');
    expect(data.require).not.toHaveBeenCalled();
    await click(button('Cancel', dialog()));
    unmount(app!);
    data.delivery = 'dark';
    expect(await mount()).toContain('New configurations unavailable');
    expect(button('Go live')).toBeUndefined();
  });

  test('a linked go-live review includes test results and cancel preserves the prior selection', async () => {
    router.navigate('/n?tab=ways&address=e1&wayAction=live', { replace: true });
    data.delivery = 'direct';
    data.rendering = true;
    data.edges = [
      edge('e1', '192.0.2.1', {
        verification: { required: true, current: false, stale: true, record: null },
      }),
    ];
    await mount();
    expect(dialog().textContent).toContain('retest needed');
    expect(dialog().textContent).not.toContain('all enabled nodes');
    await click(button('Cancel', dialog()));
    expect(router.searchParams.get('address')).toBe('e1');
    expect(router.searchParams.has('wayAction')).toBe(false);
    expect(data.require).not.toHaveBeenCalled();
  });

  test.each([
    ['relay_disabled', 'Review node settings', 'part=identity'],
    ['relay_missing', 'Review delivery requirements', 'field=delivery.places'],
  ])('a %s outage opens the relevant settings', async (code, label, target) => {
    data.delivery = 'dark';
    data.code = code;
    data.edges = [edge('e1', '192.0.2.1')];
    await mount();
    const link = [...document.querySelectorAll('a')].find((a) => a.textContent?.includes(label));
    expect(link?.href).toContain(target);
    expect(button('Review cost')).toBeUndefined();
  });

  test('inconsistent reads never suggest buying an address', async () => {
    data.delivery = 'dark';
    data.code = 'empty_pool';
    data.edges = [edge('e1', '192.0.2.1')];
    expect(await mount()).toContain('Member delivery unknown');
    expect(button('Review cost')).toBeUndefined();
  });

  test('a direct node without a transport does not claim members use its address', async () => {
    router.navigate('/n?backend=demo&tab=ways', { replace: true });
    const text = await mount({
      slug: null,
      onFront: vi.fn(),
      direct: { address: '192.0.2.1', serves: [], seen: [] },
    });
    expect(text).toContain('No transport uses the direct address');
    expect(text).not.toContain('Given to members');
    expect(
      document.querySelector('a[href="/n?backend=demo&tab=transports"]')?.textContent,
    ).toContain('Open Transports');
    expect(button('Front this node')).toBeUndefined();
  });

  test('a spare test keeps the selected address and country in its link and on close', async () => {
    router.navigate('/n?address=s1&seen=IR', { replace: true });
    data.countries = countries();
    data.edges = [
      edge('s1', '192.0.2.9', {
        publication: 'unpublished',
        verification: { required: true, current: false, stale: false, record: null },
      }),
    ];
    await mount();
    expect(document.querySelector('details[open]')).toBeTruthy();
    button('Test it')!.focus();
    await click(button('Test it'));
    expect(router.searchParams.get('test')).toBe('s1');
    await click(button('Close', document.querySelector('[data-slot=endpoint-test]')!));
    expect(router.searchParams.get('test')).toBeNull();
    expect(document.activeElement).toBe(button('Test it'));
    expect(router.searchParams.get('address')).toBe('s1');
    expect(router.searchParams.get('seen')).toBe('IR');
  });

  test('a failed replacement preview cannot be confirmed', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    router.navigate('/n?address=e1', { replace: true });
    data.previewError = true;
    await mount();
    await openActions();
    await click(button('Replace'));
    expect(button('Replace address', dialog())?.hasAttribute('disabled')).toBe(true);
    expect(dialog().textContent).toContain('1 of 3 today');
    expect(dialog().textContent).toContain('Provider quota unknown');
    expect(data.rotate).not.toHaveBeenCalled();
  });

  test('a replacement running on an address makes it Replacing', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    data.rotations = [{ kind: 'replace', terminal: false, targetEdgeId: 'e1' }];
    await mount();
    expect(tableRow('192.0.2.1')!.textContent).toContain('Replacing');
  });

  test('a connection type that looks blocked says where, when the next try is, and nothing to resume', async () => {
    const hold = (until: number) => ({
      listenerId: 'l1',
      code: 'transport_blocked',
      at: new Date(Date.now() - 3_600_000).toISOString(),
      countries: ['IR'],
      until: new Date(until).toISOString(),
    });
    data.holds = [hold(Date.now() + 3_600_000)];
    let text = await mount();
    expect(text).toContain('Connection type looks blocked');
    expect(text).toContain('blocked in IR. A new address is tried after');
    expect(text).not.toContain('Automatic replacement is held');
    expect(text).not.toContain('New hostname blocked');
    data.holds = [hold(Date.now() - 60_000)];
    text = await mount();
    expect(text).toContain('A new address is being tried.');
  });

  test('the diagram draws each country to each address in use, coloured by what it sees', async () => {
    data.edges = [edge('e1', '192.0.2.1'), edge('e2', '192.0.2.2')];
    data.countries = countries();
    await mount();
    const diagram = document.querySelector('[data-testid="ways-diagram"]')!;
    expect(diagram.querySelectorAll('path.stroke-destructive')).toHaveLength(1);
    expect(diagram.querySelectorAll('path.stroke-success')).toHaveLength(3);
    // Picking a country draws only its lines.
    await click(button(/Iran/, diagram));
    expect(router.searchParams.get('seen')).toBe('IR');
    expect(diagram.querySelectorAll('path.stroke-destructive, path.stroke-success')).toHaveLength(
      2,
    );
  });

  test('a row opens its address in the panel, with how each country sees it', async () => {
    data.edges = [edge('e1', '192.0.2.1'), edge('e2', '192.0.2.2')];
    data.countries = countries();
    await mount();
    await click(tableRow('192.0.2.2')!.querySelector('button')!);
    expect(router.searchParams.get('address')).toBe('e2');
    const seen = document.querySelector('[data-testid="address-seen"]')!.textContent ?? '';
    expect(seen).toContain('3 of 5 checks failed · 5 networks');
    expect(seen).toContain('5 checks passed · 5 networks');
  });

  test('a country that is not known says why, not only that its checks passed', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    const view = countries();
    const ir = view.edges[0]!.countries[0]!;
    Object.assign(ir, { combined: 'unknown', effective: null });
    Object.assign(ir.address, { state: 'unknown', reason: 'too_few' });
    Object.assign(ir.lastRound, {
      result: 'unknown',
      reason: 'too_few',
      ok: 2,
      fail: 0,
      networks: 2,
    });
    data.countries = view;
    await mount();
    await click(tableRow('192.0.2.1')!.querySelector('button')!);
    const seen = document.querySelector('[data-testid="address-seen"]')!.textContent ?? '';
    expect(seen).toContain('Not known');
    expect(seen).toContain(
      '2 checks passed · 2 networks. Too few vantages or networks there answered to decide.',
    );
    // A decided country keeps the counts alone.
    expect(seen).toMatch(/Reachable\s*5 checks passed · 5 networks(?!\.)/);
  });

  test('Replace and "Replace now, it is blocked" open the open address\'s dialog', async () => {
    data.edges = [edge('e1', '192.0.2.1'), edge('e2', '192.0.2.2')];
    router.navigate('/n?address=e2', { replace: true });
    await mount({ edgeHref: (id: string) => `/n?edge=${id}` });
    await openActions();
    await click(button('Replace'));
    expect(dialogTitles()).toEqual(['Replace 192.0.2.2?']);
    expect(data.rotate).not.toHaveBeenCalled();
    await click(button('Cancel', dialog()));
    await openActions();
    expect(document.querySelector('a[href="/n?edge=e2"]')?.textContent).toContain('All details');
    await click(button(/Replace now, it is blocked/));
    expect(dialogTitles()).toEqual(['Replace 192.0.2.2 now?']);
  });

  test('only a tested spare is promised as ready to take over', async () => {
    data.edges = [
      edge('e1', '192.0.2.1'),
      edge('s1', '192.0.2.9', {
        publication: 'unpublished',
        verification: { required: true, current: false, stale: false, record: null },
      }),
    ];
    router.navigate('/n?address=e1', { replace: true });
    let text = await mount();
    expect(text).toContain('Spare 192.0.2.9 waits for a test before it can take over.');
    expect(text).not.toContain('Spare ready');
    unmount(app!);
    data.edges = [edge('e1', '192.0.2.1'), edge('s2', '192.0.2.8', { publication: 'unpublished' })];
    text = await mount();
    expect(text).toContain('Tested spare available: 192.0.2.8.');
  });

  test('the ⋯ menu brings in an address the operator already runs', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    await mount();
    const more = document.querySelector<HTMLElement>('[aria-label="More for the ways in"]')!;
    more.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await settle();
    expect(button('Bring in an address you already run')).toBeTruthy();
  });

  test('Retire asks first', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    await mount();
    await click(tableRow('192.0.2.1')!.querySelector('button')!);
    await openActions();
    await click(button('Retire'));
    expect(dialogTitles()).toEqual(['Retire 192.0.2.1?']);
  });

  test('a held spare stays a spare until an address is chosen for replacement', async () => {
    data.edges = [
      edge('e1', '192.0.2.1'),
      edge('e2', '192.0.2.2'),
      edge('s1', '192.0.2.9', { publication: 'unpublished' }),
    ];
    data.spares = [{ edgeId: 's1', takesSlot: false }];
    data.items = [
      {
        id: 'pool:r1',
        kind: 'pool_below_desired',
        severity: 'info',
        relaySlug: 'node-a',
        relayId: 'r1',
        edgeId: 's1',
        listenerKey: 'k1',
        accountId: null,
        rotationId: null,
        code: 'pool_reserved',
        facts: {},
        action: 'open_relay',
        since: null,
      },
    ];
    router.navigate('/n?address=s1', { replace: true });
    await mount();
    await click(button('Review spare'));
    expect(dialogTitles()).toEqual(['192.0.2.9 stays a spare']);
    await click(button('Replace address', dialog()));
    expect(dialogTitles()).toEqual(['Which address?']);
    await click(button('192.0.2.2', dialog()));
    expect(dialogTitles()).toEqual(['Replace 192.0.2.2?']);
    expect(data.rotate).not.toHaveBeenCalled();
    expect(document.body.textContent).toContain('The spare 192.0.2.9');
  });

  test('a node nobody fronts draws its one direct path, with Front this node', async () => {
    const onFront = vi.fn();
    data.countries = countries();
    const text = await mount({
      slug: null,
      direct: {
        address: '203.0.113.14',
        serves: ['Privacy · REALITY'],
        seen: [{ country: 'IR', tone: 'bad', label: 'Blocked', detail: null }],
      },
      onFront,
    });
    const diagram = document.querySelector('[data-testid="ways-diagram"]')!;
    expect(diagram.textContent).toContain('Direct');
    expect(diagram.textContent).toContain('203.0.113.14');
    expect(diagram.querySelectorAll('path.stroke-destructive')).toHaveLength(1);
    expect(text).toContain('Privacy · REALITY');
    // A country it was not checked from is listed too, as on a fronted node.
    const seen = document.querySelector('[data-testid="address-seen"]')!.textContent ?? '';
    expect(seen).toContain('Blocked');
    expect(seen).toContain('Not checked yet');
    expect(document.querySelector('[data-testid="every-address"]')).toBeNull();
    const fronts = [...document.querySelectorAll('button')].filter(
      (b) => b.textContent?.trim() === 'Front this node',
    );
    expect(fronts.length).toBeGreaterThan(0);
    await click(fronts[0]);
    expect(onFront).toHaveBeenCalled();
  });
});
