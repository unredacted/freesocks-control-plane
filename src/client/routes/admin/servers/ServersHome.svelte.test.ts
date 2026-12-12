import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '../../../testing/mountWithQuery';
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

const ANSWERS: Record<string, unknown> = {
  '/api/v1/admin/servers/summary': {
    config: { 'manage.observe': true, 'manage.enabled': false },
    instances: [instance('b-1', 'panel-a', 'Panel A'), instance('b-2', 'panel-b', 'Panel B')],
  },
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
    post: () => Promise.reject(new Error('no writes')),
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
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

afterEach(() => {
  asked.length = 0;
  failing.clear();
  if (app) unmount(app);
  app = null;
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
    expect(text).toContain('Columns');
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
    expect(text).toContain('Changes from here are off');
    const link = [...document.querySelectorAll('a')].find((a) =>
      a.textContent?.includes('Turn them on in Settings'),
    );
    expect(link?.getAttribute('href')).toContain('/settings');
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
    expect(text).toContain('Only Panel B');
  });

  test('Technical details bring the All origins columns, without a second Action needed', async () => {
    const text = await mount('/admin/servers/nodes?columns=technical');
    expect(text).toContain('Provider check');
    expect(text).toContain('Qualification');
    expect(text).toContain('Members dark');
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

  test('no backend: one empty state that opens Add a backend', async () => {
    const summary = ANSWERS['/api/v1/admin/servers/summary'] as { instances: unknown[] };
    const kept = summary.instances;
    summary.instances = [];
    try {
      const text = await mount('/admin/servers/nodes');
      expect(text).toContain('No backend yet');
      // An origin added by hand needs no backend: it is still listed.
      expect(text).toContain('office-box');
      const add = [...document.querySelectorAll('button')].find(
        (b) => b.textContent?.trim() === 'Add a backend',
      );
      expect(add).toBeDefined();
    } finally {
      summary.instances = kept;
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
