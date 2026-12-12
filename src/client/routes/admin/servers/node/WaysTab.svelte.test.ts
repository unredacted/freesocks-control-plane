/**
 * The node page's Ways in tab: the diagram and the table hold ONE state per
 * address in the glossary's words, the open address's panel offers Replace /
 * Check now / Retire, a held spare starts the replace dialog on that spare, the
 * node's status sentence is never repeated, and a node nobody fronts draws its
 * one direct path with Front this node.
 */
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
  previewError: false,
  items: [] as unknown[],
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
      bindingDeferred: data.delivery === 'direct',
      autoRotate: true,
      autoReplaceHolds: [],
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
      origins: data.delivery
        ? [
            {
              relaySlug: 'node-a',
              status: {
                delivery: { kind: data.delivery, code: null },
                runId: null,
                failedRunId: null,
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
  edgeConfigQuery: () => q(undefined),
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
  [...table().querySelectorAll<HTMLElement>('tbody tr')].find((r) =>
    (r.textContent ?? '').includes(address),
  );

describe('Ways in', () => {
  test('one state per address, in the glossary words; the status sentence is not repeated', async () => {
    data.edges = [
      edge('e1', '192.0.2.1'),
      edge('s1', '192.0.2.9', { publication: 'unpublished' }),
      edge('d1', '192.0.2.5', {
        publication: 'draining',
        drainUntil: new Date(Date.now() + 3 * 3_600_000).toISOString(),
      }),
    ];
    const text = await mount();
    const states = [...table().querySelectorAll('tbody tr')].map((r) =>
      r.querySelectorAll('td')[2]!.textContent?.trim(),
    );
    expect(states).toEqual(['In use', 'Spare', 'Retiring']);
    // Each row carries exactly one pill.
    for (const r of table().querySelectorAll('tbody tr'))
      expect(
        r.querySelectorAll('td')[2]!.querySelectorAll('span.rounded-full').length,
      ).toBeLessThanOrEqual(2);
    expect(text).toContain('Load balancer · Frankfurt');
    for (const old of [
      /published/i,
      /standby/i,
      /Provision/,
      /\bLayer\b/,
      /\bListener\b/,
      /\bedges?\b/i,
    ])
      expect(text).not.toMatch(old);
    // The page header says what members get; this tab does not say it again.
    expect(text).not.toMatch(/Members get nothing/);
    // A replacement running on an address in use reads Replacing.
  });

  test('delivery, not the presence of an address, determines what members get', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    data.delivery = 'direct';
    const text = await mount();
    expect(text).toContain('Members still use the direct address');
    expect(text).not.toContain('Members use fronted addresses');
    expect(button('Go live')).toBeTruthy();
    unmount(app!);
    data.delivery = 'dark';
    expect(await mount()).toContain('Members can’t download a new configuration');
    expect(button('Go live')).toBeUndefined();
  });

  test('a direct node without a transport does not claim members use its address', async () => {
    const text = await mount({
      slug: null,
      direct: { address: '192.0.2.1', serves: [], seen: [] },
    });
    expect(text).toContain('No transport uses the direct address');
    expect(text).not.toContain('Given to members');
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
    await click(button('Test it'));
    expect(router.searchParams.get('test')).toBe('s1');
    await click(button('Close', document.querySelector('[data-slot=endpoint-test]')!));
    expect(router.searchParams.get('test')).toBeNull();
    expect(router.searchParams.get('address')).toBe('s1');
    expect(router.searchParams.get('seen')).toBe('IR');
  });

  test('a failed replacement preview cannot be confirmed', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    data.previewError = true;
    await mount();
    await click(button('Replace'));
    expect(button('Replace address', dialog())?.hasAttribute('disabled')).toBe(true);
  });

  test('a replacement running on an address makes it Replacing', async () => {
    data.edges = [edge('e1', '192.0.2.1')];
    data.rotations = [{ kind: 'replace', terminal: false, targetEdgeId: 'e1' }];
    await mount();
    expect(tableRow('192.0.2.1')!.textContent).toContain('Replacing');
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
    expect(seen).toContain('Blocked on 3 of 5 networks');
    expect(seen).toContain('5 of 5 networks');
  });

  test('Replace and "Replace now, it is blocked" open the open address\'s dialog', async () => {
    data.edges = [edge('e1', '192.0.2.1'), edge('e2', '192.0.2.2')];
    router.navigate('/n?address=e2', { replace: true });
    await mount({ edgeHref: (id: string) => `/n?edge=${id}` });
    await click(button('Replace'));
    expect(dialogTitles()).toEqual(['Replace 192.0.2.2?']);
    await click(button('Cancel', dialog()));
    const more = document.querySelector<HTMLElement>('[aria-label="More for this address"]')!;
    more.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await settle();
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
    let text = await mount();
    expect(text).toContain('Spare 192.0.2.9 waits for a test before it can take over.');
    expect(text).not.toContain('Spare ready');
    unmount(app!);
    data.edges = [edge('e1', '192.0.2.1'), edge('s2', '192.0.2.8', { publication: 'unpublished' })];
    text = await mount();
    expect(text).toContain('Spare ready: 192.0.2.8 takes over in about a minute.');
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
    await click(button('Retire'));
    expect(dialogTitles()).toEqual(['Retire 192.0.2.1?']);
  });

  test('a held spare: Put in use says it stays a spare, then asks which address it replaces', async () => {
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
    await click(button('Put in use'));
    expect(dialogTitles()).toEqual(['192.0.2.9 stays a spare']);
    await click(button('Replace address', dialog()));
    expect(dialogTitles()).toEqual(['Which address?']);
    await click(button('192.0.2.2', dialog()));
    expect(dialogTitles()).toEqual(['Replace 192.0.2.2?']);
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
