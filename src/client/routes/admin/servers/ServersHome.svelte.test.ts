import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../testing/mountWithQuery';
import { resultsBack } from './lib/nodeFilter.svelte';
import ServersHome from './ServersHome.svelte';

// The probe chart's library reads a media query when it loads; jsdom has none.
vi.hoisted(() => {
  window.matchMedia ??= ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
    dispatchEvent: () => false,
  })) as never;
});

/**
 * The Nodes page end to end against canned API answers: two backends, a
 * direct node, a fronted node and an origin added by hand in one table.
 */
const NOW = '2026-11-09T00:00:00.000Z';
const state = { observedAt: NOW, attemptedAt: NOW, ok: true, errorCode: null, counts: null };
const instance = (id: string, slug: string, name: string) => ({
  ...state,
  id,
  slug,
  name,
  backend: 'remnawave',
  isActive: true,
  observable: true,
  writable: true,
  setUp: true,
});
const node = (nodeUuid: string, name: string, usersOnline: number) => ({
  nodeUuid,
  name,
  address: null,
  port: null,
  countryCode: 'NL',
  online: true,
  isDisabled: false,
  usersOnline,
  tags: [],
  xrayVersion: null,
  frontKeys: null,
  numbers: { keys: null, online: null, trafficToday: null, cpu: null, statsAt: null },
  checks: null,
  profile: { profileUuid: 'p', name: 'Default', transportCount: 1, changedAt: null },
  transports: [{ tag: 't', realityPublicKeyMismatch: false, modeGroups: [], addresses: [] }],
});
const tree = (id: string, slug: string, nodes: unknown[]) => ({
  instance: { id, slug, name: slug },
  observable: true,
  state,
  nodes,
  profiles: [],
  modeGroups: [],
  addresses: [],
  unattached: { profiles: [], addresses: [] },
});
const relay = (slug: string, origin: unknown, publishedCount: number) => ({
  id: `id-${slug}`,
  slug,
  label: null,
  origin,
  originAddress: 'x',
  locationCode: null,
  enabled: true,
  publishedCount,
  desiredPublished: 2,
  wantedPublished: 2,
  publishedEdgeIds: [],
  standbyEdgeIds: [],
  quarantine: null,
  deleting: false,
  suspicion: null,
  qualificationCredential: false,
});
const status = (published: number) => ({
  kind: 'protected',
  dot: 'green',
  code: null,
  runId: null,
  runKind: null,
  step: null,
  published,
  standbys: 1,
  offline: 0,
  worstHealth: 'online',
  layers: ['l4'],
  attention: false,
  delivery: { kind: 'serving', code: null },
  failedRunId: null,
  fronted: true,
});

const DIRECT_MODE = {
  name: 'Direct',
  slug: 'direct',
  placement: 'bound',
  shape: { transport: 'reality', fronting: 'direct' },
};
const setup = { exists: true, established: true, state: 'ready', running: false, modes: [] };
const ANSWERS: Record<string, unknown> = {
  '/api/v1/admin/servers/summary': {
    config: { 'manage.observe': true, 'manage.enabled': false },
    instances: [instance('b-1', 'panel-a', 'Panel A'), instance('b-2', 'panel-b', 'Panel B')],
  },
  '/api/v1/admin/servers/panel-a/setup': setup,
  '/api/v1/admin/servers/panel-b/setup': setup,
  '/api/v1/admin/servers/panel-a/tree': tree('b-1', 'panel-a', [
    node('n-1', 'node-direct', 12),
    node('n-2', 'node-fronted', 30),
  ]),
  '/api/v1/admin/servers/panel-b/tree': tree('b-2', 'panel-b', [node('n-3', 'node-b', 5)]),
  '/api/v1/admin/servers/panel-a/nodes/intents': { intents: [], holds: [] },
  '/api/v1/admin/servers/panel-b/nodes/intents': { intents: [], holds: [] },
  '/api/v1/admin/servers/panel-a/ops': { ops: [] },
  '/api/v1/admin/servers/panel-b/ops': { ops: [] },
  '/api/v1/admin/servers/panel-a/port-changes': { changes: [] },
  '/api/v1/admin/servers/panel-b/port-changes': { changes: [] },
  '/api/v1/admin/edges/summary': {
    counts: {},
    relays: [
      {
        relay: relay(
          'node-fronted',
          { kind: 'panel-node', backendServerId: 'b-1', nodeName: 'node-fronted', nodeUuid: 'n-2' },
          3,
        ),
        pool: [],
        standbys: 1,
        draining: 0,
        needsOperator: 0,
        rotation: null,
      },
      {
        relay: relay('office-box', { kind: 'manual' }, 1),
        pool: [],
        standbys: 0,
        draining: 0,
        needsOperator: 0,
        rotation: null,
      },
    ],
    generatedAt: NOW,
  },
  '/api/v1/admin/edges/attention': {
    items: [],
    origins: [
      { relayId: 'id-node-fronted', relaySlug: 'node-fronted', status: status(3) },
      { relayId: 'id-office-box', relaySlug: 'office-box', status: status(1) },
    ],
    fleet: null,
  },
  '/api/v1/admin/edges/providers': { accounts: [] },
};

const asked: string[] = [];
const post = vi.fn<(path: string) => Promise<unknown>>();
const failing = new Set<string>();

vi.mock('@client/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/api')>()),
  apiClient: {
    get: (path: string) => {
      asked.push(path);
      return path in ANSWERS && !failing.has(path)
        ? Promise.resolve(ANSWERS[path])
        : Promise.reject(new Error(`no ${path}`));
    },
    post: (path: string) => post(path),
    patch: () => Promise.reject(new Error('no writes')),
    put: () => Promise.reject(new Error('no writes')),
    delete: () => Promise.reject(new Error('no writes')),
  },
}));

let app: ReturnType<typeof mountWithQuery> | null = null;

async function mount(url: string): Promise<string> {
  router.navigate(url, { replace: true });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, ServersHome, {} as never);
  await settle();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

const button = (name: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === name);
async function settle() {
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
}

afterEach(() => {
  asked.length = 0;
  post.mockReset();
  failing.clear();
  if (app) unmount(app);
  app = null;
  // A fresh entry isolates the in-memory search and selected row across tests.
  router.navigate('/admin/servers/nodes', { scroll: false });
  document.body.innerHTML = '';
});

describe('Nodes', () => {
  test('one table across both backends, with fronted, direct and hand-added rows', async () => {
    const text = await mount('/admin/servers/nodes');
    for (const name of ['node-direct', 'node-fronted', 'node-b', 'office-box'])
      expect(text).toContain(name);
    expect(text).toContain('Fronted · 3');
    expect(text).toContain('Direct');
    expect(text).toContain('Added by hand');
    expect(text).toContain('Panel A');
    expect(text).toContain('View');
    expect(text).not.toContain('Provider check');
    // The header: people online across both backends; one card per backend.
    expect(text).toContain('3 online · 47 people');
    expect(document.querySelectorAll('[data-slot="backend-card"]').length).toBe(2);
    expect(text).toContain('Remnawave');
  });

  test('worst first: a node that is not online comes before the fine ones', async () => {
    const tree = ANSWERS['/api/v1/admin/servers/panel-a/tree'] as { nodes: { online: boolean }[] };
    tree.nodes[1]!.online = false;
    try {
      await mount('/admin/servers/nodes');
      const names = [...document.querySelectorAll('[data-slot="nodes-table"] tbody tr')].map((tr) =>
        tr.querySelector('.font-mono')?.textContent?.trim(),
      );
      expect(names[0]).toBe('node-fronted');
    } finally {
      tree.nodes[1]!.online = true;
    }
  });

  test('changes from here off: one line with a link to Settings, no switches', async () => {
    const text = await mount('/admin/servers/nodes');
    expect(text).toContain('Changes off');
    const link = [...document.querySelectorAll('a')].find((a) =>
      a.textContent?.includes('Review settings'),
    );
    expect(link?.getAttribute('href')).toContain('/settings?field=manage.enabled');
    expect(document.querySelector('[role="switch"]')).toBeNull();
  });

  test('filters: Fronted, Added by hand and one backend', async () => {
    let text = await mount('/admin/servers/nodes?show=fronted');
    expect(text).toContain('node-fronted');
    expect(text).not.toContain('node-direct');
    unmount(app!);
    text = await mount('/admin/servers/nodes?show=by-hand');
    expect(text).toContain('office-box');
    expect(text).not.toContain('node-fronted');
    unmount(app!);
    text = await mount('/admin/servers/nodes?backend=panel-b');
    expect(text).toContain('node-b');
    expect(text).not.toContain('node-direct');
    expect(text).toContain('Backend · Panel B');
  });

  test('Technical details bring the All origins columns, without a second Action needed', async () => {
    const text = await mount('/admin/servers/nodes?columns=technical');
    expect(text).toContain('Provider check');
    expect(text).toContain('Qualification');
    expect(document.querySelector('[aria-label="Fleet figures"]')).toBeNull();
    expect(text).not.toContain('Reachability');
    expect(text).toContain('No origin: members connect directly.');
    expect(text).not.toContain('Needs attention');
    expect(text).not.toContain('Readiness');
  });

  test('a failed origin status read is an error with Retry, not an empty status', async () => {
    failing.add('/api/v1/admin/edges/attention');
    const text = await mount('/admin/servers/nodes');
    expect(text).not.toContain('Fronted · 3');
    const buttons = [...document.querySelectorAll('button')].map((b) => b.textContent ?? '');
    expect(buttons.some((b) => /Retry|Try again/.test(b))).toBe(true);
  });

  test('with one backend kept, only that backend is read', async () => {
    const text = await mount('/admin/servers/nodes?backend=panel-b');
    expect(text).toContain('node-b');
    expect(asked.some((p) => p.startsWith('/api/v1/admin/servers/panel-a/'))).toBe(false);
    // The other backend's fronted node is not listed as a stray origin.
    expect(text).not.toContain('node-fronted');
  });

  test('no backend: use the same first-run entry as Overview', async () => {
    const summary = ANSWERS['/api/v1/admin/servers/summary'] as { instances: unknown[] };
    const kept = summary.instances;
    summary.instances = [];
    try {
      const text = await mount('/admin/servers/nodes');
      expect(text).toContain('No backend yet');
      // An origin added by hand needs no backend: it is still listed.
      expect(text).toContain('office-box');
      expect(document.querySelector('a[href="/admin/setup"]')?.textContent?.trim()).toBe(
        'Set up FCP',
      );
    } finally {
      summary.instances = kept;
    }
  });

  test('only the two quick filters are shown and counts follow local search', async () => {
    await mount('/admin/servers/nodes?backend=panel-a&sort=online');
    const chips = () =>
      [...document.querySelectorAll('[aria-label="Filter nodes"] button')].map((b) =>
        b.textContent?.replace(/\s+/g, ' ').trim(),
      );
    expect(chips()).toEqual(['All 3', 'Action needed 0']);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: '/' }));
    const input = document.querySelector<HTMLInputElement>('#node-filter')!;
    expect(document.activeElement).toBe(input);
    input.value = 'DIRECT';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(chips()).toEqual(['All 1', 'Action needed 0']);
    expect(document.querySelectorAll('tbody tr')).toHaveLength(1);
    expect(router.search).toBe('?backend=panel-a&sort=online');
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await tick();
    expect(input.value).toBe('');
    expect(chips()[0]).toBe('All 3');
  });

  test('failed tree read leaves other rows available and retries the failed backend', async () => {
    const path = '/api/v1/admin/servers/panel-b/tree';
    failing.add(path);
    const text = await mount('/admin/servers/nodes?sort=name');
    expect(text).toContain('Could not load all data for Panel B');
    expect(text).toContain('node-direct');
    expect(text).not.toContain('node-b');
    failing.clear();
    asked.length = 0;
    button('Retry')!.click();
    await settle();
    expect(asked).toEqual([path]);
    expect(document.body.textContent).toContain('node-b');
    expect(button('Retry')).toBeUndefined();
    expect(router.search).toBe('?sort=name');
  });

  test('a blocked backend offers setup and an eligible one opens node creation with list state intact', async () => {
    const path = '/api/v1/admin/servers/panel-b/setup';
    const summary = ANSWERS['/api/v1/admin/servers/summary'] as { config: Record<string, boolean> };
    const url = '/admin/servers/nodes?backend=panel-b&show=direct&sort=online';
    try {
      ANSWERS[path] = { ...setup, state: null, exists: false, established: false };
      await mount(url);
      expect(button('Continue setup')).toBeDefined();
      expect(button('Add a node')).toBeUndefined();
      button('Continue setup')!.click();
      expect(router.pathname + router.search).toBe('/admin/setup?backend=panel-b');
      unmount(app!);
      ANSWERS[path] = setup;
      summary.config['manage.enabled'] = true;
      await mount(url);
      expect(button('Continue setup')).toBeUndefined();
      button('Add a node')!.click();
      await settle();
      expect(router.searchParams.get('add')).toBe('node');
      expect(router.searchParams.get('show')).toBe('direct');
      expect(router.searchParams.get('backend')).toBe('panel-b');
      expect(document.querySelector('[role="dialog"]')).not.toBeNull();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      await settle();
      expect(router.pathname + router.search).toBe(url);
    } finally {
      summary.config['manage.enabled'] = false;
      ANSWERS[path] = setup;
    }
  });

  test('clearing an empty result preserves technical columns and sort', async () => {
    await mount(
      '/admin/servers/nodes?backend=panel-b&columns=technical&layer=l7&show=fronted&sort=name',
    );
    button('Show all nodes')!.click();
    await settle();
    expect(router.search).toBe('?columns=technical&sort=name');
    expect(document.body.textContent).toContain('office-box');
    expect(document.body.textContent).toContain('node-fronted');
  });

  test('finishing backend creation refreshes the list and preserves the selected view', async () => {
    const summaryPath = '/api/v1/admin/servers/summary';
    const summary = ANSWERS[summaryPath] as { instances: unknown[] };
    const saved = instance('b-3', 'sample', 'Sample');
    const url = '/admin/servers/nodes?backend=panel-b&show=direct&sort=name';
    post.mockImplementation(async (path) => {
      if (path === '/api/v1/admin/backend-servers/test-connection')
        return { ok: true, keyCount: 0 };
      if (path === '/api/v1/admin/backend-servers') {
        ANSWERS[summaryPath] = { ...summary, instances: [...summary.instances, saved] };
        return saved;
      }
      if (path === '/api/v1/admin/servers/sample/refresh') return tree('b-3', 'sample', []);
      throw new Error('unexpected write');
    });
    ANSWERS['/api/v1/admin/servers/sample/setup'] = setup;
    try {
      await mount(url + '&add=backend');
      for (const [suffix, value] of [
        ['name', 'Sample'],
        ['url', 'https://sample.invalid'],
        ['token', 'test-only'],
      ] as const) {
        const field = document.querySelector<HTMLInputElement>(`input[id$="-${suffix}"]`)!;
        field.value = value;
        field.dispatchEvent(new Event('input', { bubbles: true }));
      }
      await settle();
      button('Test connection')!.click();
      await settle();
      button('Add backend')!.click();
      await settle();
      button('Choose modes')!.click();
      await settle();
      button('Done')!.click();
      await settle();
      expect(router.pathname + router.search).toBe(url);
      expect(document.querySelector('[aria-label="Backend Sample"]')).not.toBeNull();
      expect(document.querySelector('tbody')?.textContent).toContain('node-b');
      expect(document.querySelector('tbody')?.textContent).not.toContain('node-direct');
    } finally {
      ANSWERS[summaryPath] = summary;
      delete ANSWERS['/api/v1/admin/servers/sample/setup'];
    }
  });

  test('?add=backend opens Add a backend', async () => {
    await mount('/admin/servers/nodes?add=backend');
    const text = (document.body.textContent ?? '').replace(/\s+/g, ' ');
    expect(text).toContain('Connect your Remnawave panel');
    expect(text).toContain('Step 1 of 3');
  });
});

test('Back restores the name filter only for the original list entry', async () => {
  const url = '/admin/servers/nodes?sort=online';
  await mount(url);
  const input = () => document.querySelector<HTMLInputElement>('input[type="search"]')!;
  input().value = 'node-direct';
  input().dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  expect(router.search).toBe('?sort=online');
  const original = history.state;
  router.navigate(url, { scroll: false });
  await unmount(app!);
  await mount(url);
  expect(input().value).toBe('');
  await unmount(app!);
  history.replaceState(original, '', url);
  window.dispatchEvent(new PopStateEvent('popstate', { state: original }));
  await mount(url);
  expect(input().value).toBe('node-direct');
  input().value = '';
  input().dispatchEvent(new Event('input', { bubbles: true }));
});

test('the list sort control and the header buttons share order and preserve scope', async () => {
  await mount('/admin/servers/nodes?backend=panel-a&sort=online');
  const sort = document.querySelector<HTMLButtonElement>('[aria-label="Sort nodes by Online"]')!;
  sort.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  await settle();
  const byName = [
    ...document.querySelectorAll<HTMLElement>('[data-slot="dropdown-menu-item"]'),
  ].find((item) => item.textContent?.trim() === 'Name');
  expect(byName).toBeDefined();
  byName!.click();
  await settle();
  expect(router.search).toBe('?backend=panel-a&sort=name');
  expect(document.querySelector('th[aria-sort=ascending]')?.textContent).toContain('Node');
  expect(sort.getAttribute('aria-label')).toBe('Sort nodes by Name');
  button('Status')!.click();
  await settle();
  expect(router.search).toBe('?backend=panel-a');
  expect(sort.getAttribute('aria-label')).toBe('Sort nodes by Status');
});

test('View links out for fleet figures and reachability and enables technical filters', async () => {
  await mount('/admin/servers/nodes?sort=name');
  const menu = async (label: string) => {
    button(label)!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await settle();
    return document.querySelector<HTMLElement>('[role=menu]')!;
  };
  const view = await menu('View');
  expect(view.querySelector('a[href="/admin/servers"]')?.textContent).toContain('Fleet overview');
  expect(
    view.querySelector('a[href="/admin/servers/countries/reachability"]')?.textContent,
  ).toContain('Reachability');
  const technical = [
    ...view.querySelectorAll<HTMLElement>('[data-slot="dropdown-menu-item"]'),
  ].find((item) => item.textContent?.trim() === 'Technical details');
  technical!.click();
  await settle();
  expect(router.search).toBe('?sort=name&columns=technical');
  expect(document.querySelector('[aria-label="Fleet figures"]')).toBeNull();
  const filters = await menu('Filters');
  expect(filters.textContent).toContain('Members dark');
  expect(filters.textContent).toContain('L7 only');
});

test('only the detail entry opened by the list can go back to its search and selected row', async () => {
  const url = '/admin/servers/nodes?backend=panel-a&sort=name&columns=technical';
  router.navigate(url, { scroll: false });
  await mount(url);
  const original = history.state;
  const input = () => document.querySelector<HTMLInputElement>('#node-filter')!;
  input().value = 'NoDe-Di';
  input().dispatchEvent(new Event('input', { bubbles: true }));
  await tick();
  input().setSelectionRange(1, 4);
  const link = () => document.querySelector<HTMLAnchorElement>('.node-name a')!;
  const detail = link().getAttribute('href')!;
  const scroll = vi.spyOn(window, 'scrollTo').mockImplementation(() => {});
  const back = vi.spyOn(history, 'back').mockImplementation(() => {});
  try {
    link().click();
    await unmount(app!);
    app = null;
    expect(router.pathname + router.search).toBe(detail);
    expect(JSON.stringify(history.state)).not.toContain('NoDe-Di');
    const destination = resultsBack()!;
    expect(destination).toMatchObject({ href: url, label: 'Back to results' });
    destination.onclick(new MouseEvent('click', { ctrlKey: true }));
    expect(back).not.toHaveBeenCalled();
    destination.onclick(new MouseEvent('click'));
    expect(back).toHaveBeenCalledOnce();

    router.navigate(detail, { scroll: false });
    expect(resultsBack()).toBeUndefined();
    history.replaceState(original, '', url);
    window.dispatchEvent(new PopStateEvent('popstate', { state: original }));
    await mount(url);
    expect(document.activeElement).toBe(link());
    expect(input().value).toBe('NoDe-Di');
    expect([input().selectionStart, input().selectionEnd]).toEqual([1, 4]);
    expect(router.pathname + router.search).toBe(url);
  } finally {
    scroll.mockRestore();
    back.mockRestore();
  }
});

test('an unready enrollment link still offers a manual origin and a way to check permissions', async () => {
  await mount('/admin/servers/nodes?add=node&backend=panel-b&sort=name');
  const dialog = document.querySelector('[role=dialog]')!;
  expect(dialog.textContent).toContain('What are you adding?');
  expect(dialog.textContent).not.toContain('Step 1 of 4');
  expect(dialog.querySelector('a[href*="manage.enabled"]')?.getAttribute('target')).toBe('_blank');
  const manual = [...dialog.querySelectorAll('button')].find((b) =>
    b.textContent?.includes('An address I manage'),
  )!;
  manual.click();
  await settle();
  expect(router.searchParams.get('add')).toBe('origin');
  expect(router.searchParams.get('backend')).toBe('panel-b');
  expect(document.body.textContent).toContain('You distribute the connection plan');
  expect(post).not.toHaveBeenCalled();
});

test.each(['direct', 'by-hand'])(
  'adoption is the first choice and opens its review, keeping a %s filter',
  async (show) => {
    const summary = ANSWERS['/api/v1/admin/servers/summary'] as { config: Record<string, boolean> };
    const path = '/api/v1/admin/servers/panel-b/setup';
    try {
      summary.config['manage.enabled'] = true;
      ANSWERS[path] = { ...setup, modes: [DIRECT_MODE] };
      await mount('/admin/servers/nodes?add=node&server=panel-b&sort=name&show=' + show);
      const dialog = document.querySelector('[role=dialog]')!;
      expect(dialog.querySelector('select')?.value).toBe('panel-b');
      const choices = [...dialog.querySelectorAll('button b')].map((b) => b.textContent);
      expect(choices.slice(0, 3)).toEqual([
        'A node the backend already has',
        'A new machine',
        'An address I manage myself',
      ]);
      expect(dialog.textContent).toContain('node-b runs without FCP');
      expect(dialog.textContent).not.toContain('No existing nodes are available');
      const adopt = [...dialog.querySelectorAll('button')].find((b) =>
        b.textContent?.includes('A node the backend already has'),
      )!;
      adopt.click();
      await settle();
      // The review opens on that node at once: no table to search, no toast to follow.
      expect(router.searchParams.has('add')).toBe(false);
      expect(router.searchParams.get('show')).toBe(show);
      expect(router.searchParams.get('sort')).toBe('name');
      const review = document.querySelector('[role=dialog]')!;
      expect(review.textContent).toContain('node-b');
      expect(button('Review adoption')).toBeDefined();
      expect(post).not.toHaveBeenCalled();
    } finally {
      summary.config['manage.enabled'] = false;
      ANSWERS[path] = setup;
    }
  },
);

test('with several nodes to adopt, Add a node lists them and opens the one picked', async () => {
  const summary = ANSWERS['/api/v1/admin/servers/summary'] as { config: Record<string, boolean> };
  const panel = '/api/v1/admin/servers/panel-b';
  const previous = { ...ANSWERS };
  const managed = Array.from({ length: 15 }, (_, i) => node('m-' + i, 'managed-' + i, i));
  try {
    summary.config['manage.enabled'] = true;
    ANSWERS[panel + '/setup'] = {
      ...setup,
      modes: [DIRECT_MODE],
    };
    ANSWERS[panel + '/tree'] = tree('b-2', 'panel-b', [
      ...managed,
      node('new', 'unmanaged', 0),
      node('new-2', 'second', 0),
    ]);
    ANSWERS[panel + '/nodes/intents'] = {
      intents: managed.map(({ name, nodeUuid }) => ({
        nodeUuid,
        name,
        state: 'ready',
        stage: 'live',
        disposition: 'live',
        mode: { slug: 'direct', name: 'Direct', shape: { fronting: 'direct' } },
        extraModes: [],
      })),
      holds: [],
    };
    await mount('/admin/servers/nodes?backend=panel-b&sort=name&show=direct');
    expect(asked).toContain(panel + '/nodes/intents');
    button('Add a node')!.click();
    await settle();
    const pick = (label: string) =>
      [...document.querySelectorAll<HTMLButtonElement>('[role=dialog] button')].find((b) =>
        b.textContent?.includes(label),
      )!;
    expect(document.querySelector('[role=dialog]')?.textContent).toContain(
      '2 nodes run without FCP',
    );
    pick('A node the backend already has').click();
    await settle();
    expect(document.querySelector('[role=dialog]')?.textContent).toContain('Which node?');
    pick('second').click();
    await settle();
    expect(router.searchParams.has('add')).toBe(false);
    expect(document.querySelector('[role=dialog]')?.textContent).toContain('second');
    expect(button('Review adoption')).toBeDefined();
    expect(post).not.toHaveBeenCalled();
  } finally {
    Object.assign(ANSWERS, previous);
    summary.config['manage.enabled'] = false;
  }
});

test('a long inventory restores the selected page and still searches the entire fleet', async () => {
  const path = '/api/v1/admin/servers/panel-a/tree';
  const previous = ANSWERS[path];
  const url = '/admin/servers/nodes?backend=panel-a&sort=name';
  const scroll = vi.spyOn(window, 'scrollTo').mockImplementation(() => {});
  try {
    ANSWERS[path] = tree(
      'b-1',
      'panel-a',
      Array.from({ length: 22 }, (_, i) =>
        node('busy-' + i, 'sample-' + String(i).padStart(2, '0'), i),
      ),
    );
    router.navigate(url, { scroll: false });
    await mount(url);
    const original = history.state;
    const last = () =>
      [...document.querySelectorAll<HTMLAnchorElement>('.node-name a')].find((link) =>
        link.textContent?.includes('sample-21'),
      );
    expect(last()).toBeUndefined();
    document.querySelector<HTMLButtonElement>('[aria-label="Next nodes"]')!.click();
    await settle();
    last()!.click();
    await unmount(app!);
    app = null;
    history.replaceState(original, '', url);
    window.dispatchEvent(new PopStateEvent('popstate', { state: original }));
    await mount(url);
    expect(last()).toBeDefined();
    expect(document.activeElement).toBe(last());
    const input = document.querySelector<HTMLInputElement>('#node-filter')!;
    input.value = 'sample-01';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
    expect(document.querySelector('.node-name a')?.textContent).toContain('sample-01');
    expect(document.querySelector('[aria-label="Next nodes"]')).toBeNull();
  } finally {
    ANSWERS[path] = previous;
    scroll.mockRestore();
  }
});
