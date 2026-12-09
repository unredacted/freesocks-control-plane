import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { EDGE_DEFAULTS } from '../../../../../../convex/lib/edgeConfig';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import EdgesHome from './EdgesHome.svelte';

/** What a test changes about the mocked reads. */
const flags = vi.hoisted(() => ({ attentionFails: false, panelOk: true, manualOrigin: false }));

/** An origin added by hand (no backend node), and its status. */
const MANUAL = vi.hoisted(() => ({
  row: {
    relay: {
      id: 'r-manual',
      slug: 'manual-one',
      label: null,
      origin: { kind: 'manual' },
      locationCode: 'NL',
      quarantine: null,
      publishedCount: 1,
      deleting: false,
    },
    pool: [],
    standbys: 0,
    draining: 0,
    needsOperator: 0,
    rotation: null,
  },
  status: {
    relayId: 'r-manual',
    relaySlug: 'manual-one',
    status: {
      kind: 'protected',
      dot: 'green',
      code: null,
      runId: null,
      runKind: null,
      step: null,
      published: 1,
      standbys: 0,
      offline: 0,
      worstHealth: 'online',
      layers: ['l4'],
      attention: false,
      delivery: { kind: 'serving', code: null },
      failedRunId: null,
      fronted: true,
    },
  },
}));

/** A query result as the pages read it. */
const q = (data: unknown) => ({
  data,
  isPending: false,
  isError: false,
  error: null,
  dataUpdatedAt: Date.now(),
  refetch: () => Promise.resolve(),
});

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  edgeSummaryQuery: () =>
    q({
      counts: {
        relays: 0,
        published: 0,
        suspected: 0,
        rotating: 0,
        quarantined: 0,
        unreachableEdges: 0,
        needsOperator: 0,
      },
      relays: flags.manualOrigin ? [MANUAL.row] : [],
      generatedAt: new Date().toISOString(),
    }),
  attentionQuery: () =>
    flags.attentionFails
      ? {
          data: undefined,
          isPending: false,
          isError: true,
          error: new Error('down'),
          dataUpdatedAt: 0,
          refetch: () => Promise.resolve(),
        }
      : q({
          items: [
            {
              id: 'block:e1',
              kind: 'block_suspected',
              severity: 'warning',
              relaySlug: 'node-a',
              relayId: 'r1',
              edgeId: 'e1',
              listenerKey: null,
              accountId: null,
              rotationId: null,
              code: null,
              facts: {},
              action: 'open_relay',
              since: null,
            },
          ],
          origins: flags.manualOrigin ? [MANUAL.status] : [],
          fleet: null,
          generatedAt: new Date().toISOString(),
        }),
  edgeConfigQuery: () => q({ config: { ...EDGE_DEFAULTS } }),
  clientCheckStatusQuery: () => q(undefined),
  setupStatusQuery: () => q({ complete: true, steps: [] }),
  countryViewSummaryQuery: () =>
    q({
      countries: [
        {
          country: 'XA',
          totals: {
            originsAtRisk: 0,
            addresses: { proven: 2, blocked: 1, unknown: 0 },
            names: { proven: 1, blocked: 0, unknown: 0 },
          },
          meantFor: { locations: 0, blocked: 0 },
        },
      ],
    }),
  providersQuery: () => q({ accounts: [] }),
  probeSummaryQuery: () => q(undefined),
  maintenanceQuery: () => q({ frozen: false, reason: null, since: null }),
  freedomDeliveryQuery: () => q({ on: false, since: null }),
  relayTimelineQuery: () => q(undefined),
}));

vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  serverSummaryQuery: () =>
    q({
      config: { 'manage.enabled': true, 'manage.observe': true },
      instances: [{ slug: 'main', name: 'Main', observable: true, writable: true, setUp: true }],
    }),
  serverTreeQuery: () =>
    q({
      state: { ok: flags.panelOk },
      nodes: [
        {
          nodeUuid: 'n1',
          name: 'node-a',
          countryCode: 'DE',
          online: true,
          isDisabled: false,
          usersOnline: 12,
          transports: [],
          numbers: {
            keys: null,
            online: { now: 1284, peak24h: null, peakAt: null, line: [] },
            trafficToday: null,
            cpu: { load5: 1, cores: 4, percent: 25 },
            statsAt: null,
          },
          checks: {
            from: new Date().toISOString(),
            bars: Array(48).fill('ok'),
            transports: [
              { tag: 't', app: null, countries: [{ country: 'XA', bars: Array(48).fill('warn') }] },
            ],
            addresses: [],
          },
        },
      ],
      profiles: [],
      unattached: { addresses: [] },
    }),
  intentsQuery: () =>
    q({
      intents: [
        {
          nodeUuid: 'n1',
          name: 'node-a',
          id: 'i-1',
          machineName: null,
          mode: {
            slug: 'freedom',
            name: 'Freedom',
            shape: { transport: 'reality', fronting: 'direct' },
          },
          modeEnabled: true,
          state: 'ready',
          code: null,
          stage: 'live',
          disposition: 'live',
          adopted: false,
          maintenance: false,
          run: null,
          protection: null,
          retirement: null,
          extraModes: [],
        },
      ],
      holds: [{ id: 'h1', heldNodeNames: ['node-a'], since: new Date().toISOString() }],
    }),
  setupQuery: () => q({ exists: true, state: 'ready', running: false, code: null }),
  opsQuery: () => q({ ops: [] }),
  portChangesQuery: () => q({ changes: [] }),
}));

vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  transportsQuery: () => q(undefined),
}));

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
  flags.attentionFails = false;
  flags.panelOk = true;
  flags.manualOrigin = false;
});

async function mountHome() {
  client = new QueryClient();
  app = mountWithQuery(client, EdgesHome, {});
  flushSync();
  await tick();
  flushSync();
}

describe('Overview', () => {
  test('the hero: verdict, headline, stats, and one merged Action needed list', async () => {
    await mountHome();

    const status = document.querySelector('[role="status"]:not([aria-label])');
    expect(status?.textContent).toMatch(/Works, 2 to look at · checked just now/);
    expect(document.querySelector('h1')?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      '1 node online · 1,284 people connected',
    );
    const stats = [...document.querySelectorAll('[data-slot="stat-tiles"] dt')].map(
      (d) => d.textContent,
    );
    // Traffic is not reported by the node: its stat is left out.
    expect(stats).toEqual(['Nodes online', 'Countries with a block']);
    // Edge attention and the backend's hold, in one list.
    const rows = document.querySelectorAll('ul[aria-label="Action needed"] > li');
    expect(rows).toHaveLength(2);
    // The badge counts the same lines as the verdict (and the top bar's chip).
    expect(document.querySelector('[data-slot="count-badge"]')?.textContent?.trim()).toBe('2');
    expect(rows[0]?.textContent).toMatch(/Block suspected/);
    expect(rows[1]?.textContent).toMatch(/node-a is held closed since a profile change/);
    // The fleet switches moved out: Settings -> Everyday has them, one link away.
    const text = document.body.textContent ?? '';
    expect(text).not.toMatch(/Read backends every 10 minutes/);
    expect(text).toMatch(/Automatic replacement: off · Settings/);
    const link = [...document.querySelectorAll('a')].find(
      (a) => a.textContent?.trim() === 'Settings',
    );
    expect(link?.getAttribute('href')).toBe('/admin/servers/settings?field=automation');
    // No switch is flipped from here any more.
    expect(
      [...document.querySelectorAll('button')].some((b) => b.textContent?.trim() === 'Turn on'),
    ).toBe(false);
  });

  test('the Nodes card and the country cards', async () => {
    await mountHome();
    const table = document.querySelector('table');
    const row = table?.querySelector('tbody tr');
    expect(row?.textContent).toMatch(/node-a/);
    expect(row?.textContent).toMatch(/Germany/);
    expect(row?.querySelector('a')?.getAttribute('href')).toBe(
      '/admin/servers/nodes/n1?backend=main',
    );
    const card = document.querySelector('a[href="/admin/servers/countries/XA"]');
    expect(card?.textContent).toMatch(/1 blocked/);
    expect(card?.textContent).toMatch(/2 of 3 ways in reachable, 1 blocked/);
  });

  test('Getting started shows until a node is fronted', async () => {
    await mountHome();
    const steps = [...document.querySelectorAll('ol > li')];
    expect(steps.map((li) => li.getAttribute('aria-current'))).toEqual([
      null,
      null,
      null,
      'step',
      null,
    ]);
    expect(steps[3]?.textContent).toMatch(/Connect a provider account/);
  });

  test('a failed edge attention read shows inline; the backend rows still list', async () => {
    flags.attentionFails = true;
    await mountHome();
    const rows = document.querySelectorAll('ul[aria-label="Action needed"] > li');
    expect(rows).toHaveLength(1);
    expect(rows[0]?.textContent).toMatch(/node-a is held closed/);
    expect(
      [...document.querySelectorAll('button')].some((b) => b.textContent?.trim() === 'Retry'),
    ).toBe(true);
  });

  test('a failed panel read is not counted as online and is listed as Action needed', async () => {
    flags.panelOk = false;
    await mountHome();
    expect(document.querySelector('h1')?.textContent).toMatch(/Node status could not be read/);
    expect(document.body.textContent).toMatch(/The panel could not be read/);
  });

  test('an origin added by hand counts once, the same in the hero and on the Nodes card', async () => {
    flags.manualOrigin = true;
    await mountHome();
    const h1 = document.querySelector('h1')?.textContent ?? '';
    expect(h1).toMatch(/^2 nodes online/);
    const card = [...document.querySelectorAll('section, [data-slot="card"]')].find((el) =>
      /^\s*Nodes/.test(el.textContent ?? ''),
    );
    expect(document.body.textContent).toMatch(/Nodes online\s*2\s*of 2/);
    expect(card?.querySelector('[data-slot="count-badge"]')?.textContent?.trim()).toBe('2');
  });
});
