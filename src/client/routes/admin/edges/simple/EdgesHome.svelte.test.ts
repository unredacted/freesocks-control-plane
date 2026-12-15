import { ApiCallError } from '@client/lib/api';
import { refreshServer } from '@client/lib/serversApi';
import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { EDGE_DEFAULTS } from '../../../../../../convex/lib/edgeConfig';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import EdgesHome from './EdgesHome.svelte';

/** What a test changes about the mocked reads. */
const flags = vi.hoisted(() => ({
  empty: false,
  grouped: false,
  quiet: false,
  attentionFails: false,
  panelOk: true,
  age: 0,
  disabled: false,
  manualOrigin: false,
}));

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
          items:
            flags.empty || flags.quiet
              ? []
              : (flags.grouped ? ['e1', 'e2'] : ['e1']).map((edgeId) => ({
                  id: 'block:' + edgeId,
                  kind: 'block_suspected',
                  severity: 'warning',
                  relaySlug: 'node-a',
                  relayId: 'r1',
                  edgeId,
                  listenerKey: null,
                  accountId: null,
                  rotationId: null,
                  code: null,
                  facts: {},
                  action: 'open_relay',
                  since: null,
                })),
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
  refreshServer: vi.fn(),
  serverSummaryQuery: () =>
    q({
      config: { 'manage.enabled': true, 'manage.observe': true },
      instances: flags.empty
        ? []
        : [
            {
              slug: 'main',
              name: 'Main',
              isActive: !flags.disabled,
              observable: true,
              writable: true,
              setUp: true,
            },
            ...(flags.disabled
              ? [{ name: 'Active', slug: 'other', isActive: true, observable: true }]
              : []),
          ],
    }),
  serverTreeQuery: () =>
    q({
      state: {
        ok: flags.panelOk,
        observedAt: new Date(Date.now() - flags.age * 3600000).toISOString(),
      },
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
      holds: flags.quiet
        ? []
        : [{ id: 'h1', heldNodeNames: ['node-a'], since: new Date().toISOString() }],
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
  flags.empty = false;
  flags.grouped = false;
  flags.quiet = false;
  flags.attentionFails = false;
  flags.panelOk = true;
  flags.age = 0;
  flags.disabled = false;
  vi.mocked(refreshServer).mockReset();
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
    expect(status?.textContent).toMatch(/2 warnings/);
    expect(document.querySelector('header')?.textContent).toContain('Reload overview');
    expect(document.querySelector('header')?.textContent).toContain(
      'Oldest backend data · just now',
    );
    const stats = [...document.querySelectorAll('header dl dt')].map((d) => d.textContent?.trim());
    expect(stats).toEqual(['Nodes online', 'People connected', 'Countries with a block']);
    expect(document.querySelector('header dl')?.textContent).toContain('1,284');
    const list = document.querySelector('ul[aria-label="Action needed"]')!;
    expect(list.children).toHaveLength(1);
    const show = [...document.querySelectorAll('button')].find((b) =>
      /Show\s+1\s+warning/.test(b.textContent ?? ''),
    )!;
    show.click();
    await tick();
    const rows = list.querySelectorAll(':scope > li');
    expect(rows).toHaveLength(2);
    expect(show.getAttribute('aria-expanded')).toBe('true');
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

  test('review opens the affected group and keeps the reason available', async () => {
    flags.grouped = true;
    await mountHome();
    const review = document.querySelector<HTMLButtonElement>(
      'button[aria-label="Review: Block suspected"]',
    )!;
    expect(review.getAttribute('aria-expanded')).toBe('false');
    review.click();
    await tick();
    expect(review.getAttribute('aria-expanded')).toBe('true');
    expect(document.querySelector('ul[aria-label="Action needed"] summary')?.textContent).toMatch(
      /Why this happened/,
    );
    review.click();
    await tick();
    expect(review.getAttribute('aria-expanded')).toBe('false');
  });

  test('reloading twice cannot refresh an old observation or call a backend', async () => {
    flags.age = 38;
    flags.quiet = true;
    await mountHome();
    const refetch = vi.spyOn(client, 'refetchQueries');
    const reload = [...document.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('Reload overview'),
    )!;
    for (let i = 0; i < 2; i++) {
      reload.click();
      await tick();
      await vi.waitFor(() => expect(reload.getAttribute('aria-disabled')).toBe('false'));
      await tick();
      expect(document.querySelector('header')?.textContent).toContain('38 hours ago');
      expect(document.body.textContent).not.toContain('All working');
    }
    expect(refreshServer).not.toHaveBeenCalled();
    expect(refetch).toHaveBeenCalledWith({ queryKey: ['admin', 'servers'], type: 'active' });
    const sources = document.querySelector<HTMLButtonElement>('header button[aria-controls]')!;
    sources.click();
    await tick();
    expect(document.querySelector('header')?.textContent).toContain('Main');
    expect(document.querySelector('button[aria-label="Refresh backend Main"]')).not.toBeNull();
  });

  test('disabled backends are excluded, and only an explicit refresh calls the selected backend', async () => {
    flags.disabled = true;
    await mountHome();
    document.querySelector<HTMLButtonElement>('header button[aria-controls]')!.click();
    await tick();
    expect(document.querySelector('header')?.textContent).toContain('Switched off');
    expect(document.querySelector('button[aria-label="Refresh backend Main"]')).toBeNull();
    expect(refreshServer).not.toHaveBeenCalled();
    vi.mocked(refreshServer).mockRejectedValueOnce(new ApiCallError(403, {}));
    const button = document.querySelector<HTMLButtonElement>(
      'button[aria-label="Refresh backend Active"]',
    )!;
    button.click();
    button.click();
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain('Server read access is required.'),
    );
    expect(refreshServer).toHaveBeenCalledExactlyOnceWith('other');
    expect(button.isConnected).toBe(false);
  });

  test('the history toggle shows and hides both sets of checks', async () => {
    await mountHome();
    const history = document.querySelector<HTMLButtonElement>('button[aria-pressed]')!;
    expect(document.querySelectorAll('[data-slot="check-bars"]')).toHaveLength(0);
    history.click();
    await tick();
    expect(history.getAttribute('aria-pressed')).toBe('true');
    expect(document.querySelectorAll('[data-slot="check-bars"]')).toHaveLength(2);
    history.click();
    await tick();
    expect(document.querySelectorAll('[data-slot="check-bars"]')).toHaveLength(0);
  });

  test('the Nodes card and the country cards', async () => {
    await mountHome();
    const row = document.querySelector('ul[aria-label="Nodes"] li');
    expect(row?.textContent).toMatch(/node-a/);
    expect(row?.textContent).toMatch(/Germany/);
    expect(row?.querySelector('a')?.getAttribute('href')).toBe(
      '/admin/servers/nodes/n1?backend=main',
    );
    const card = document.querySelector('a[href="/admin/servers/countries/XA"]');
    expect(card?.textContent).toMatch(/1 blocked/);
    expect(card?.textContent?.replace(/\s+/g, ' ')).toContain('2 of 3 addresses reachable');
    expect(row?.textContent).toContain('No config profile');
    expect(row?.textContent).toContain('Assign one on the backend');
    const description = row?.querySelector('a')?.getAttribute('aria-describedby');
    expect(document.getElementById(description!)?.textContent).toContain('No config profile');
  });

  test('a direct fleet leads with nodes and keeps optional setup closed', async () => {
    await mountHome();
    const optional = document.querySelector('details');
    expect(optional?.open).toBe(false);
    expect(optional?.textContent).toContain('Connect an account');
    expect(
      document.querySelector('ul[aria-label="Nodes"]')!.compareDocumentPosition(optional!) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(document.querySelector('a[href="/admin/servers/nodes"]')?.textContent).toMatch(
      /View all/,
    );
  });

  test('a fresh fleet gives one route into setup without an empty queue', async () => {
    flags.empty = true;
    await mountHome();
    expect(document.querySelector('h2')?.textContent).toBe('Connect a backend');
    expect(document.querySelectorAll('a[href="/admin/setup"]')).toHaveLength(1);
    expect(document.body.textContent).not.toContain('Country checks');
    expect(
      document.querySelector('ul[aria-label="Nodes"], details, [aria-label="Action needed"]'),
    ).toBeNull();
  });

  test('an established quiet fleet skips the empty issue panel and setup', async () => {
    flags.quiet = true;
    flags.manualOrigin = true;
    await mountHome();
    expect(document.querySelector('[aria-label="Action needed"], details')).toBeNull();
    expect(document.body.textContent).toContain('Fronted nodes');
    expect(document.querySelector('ul[aria-label="Nodes"]')).not.toBeNull();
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

  test('a failed panel read retains last known figures, marks them partial and lists the issue', async () => {
    flags.panelOk = false;
    await mountHome();
    expect(document.querySelector('header dl')?.textContent).toContain('1,284');
    expect(document.querySelector('header dl')?.textContent).toContain('Partial');
    expect(document.body.textContent).toMatch(/The backend could not be read/);
    expect(document.querySelector('a[href="/admin/setup"]')).toBeNull();
  });

  test('an origin added by hand counts once, the same in the hero and on the Nodes card', async () => {
    flags.manualOrigin = true;
    await mountHome();
    const online = document.querySelector('header dl dd');
    expect(online?.textContent).toMatch(/2\s*of 2/);
    const card = document.querySelector('ul[aria-label="Nodes"]')?.closest('section');
    expect(card?.querySelector('[data-slot="count-badge"]')?.textContent?.trim()).toBe('2');
  });
});
