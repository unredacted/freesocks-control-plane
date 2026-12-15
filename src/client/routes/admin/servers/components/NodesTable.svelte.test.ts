import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { OriginAdmin, OriginStatus } from '@shared/contracts/edges';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import type { NodeRow } from '../lib/nodesTable';
import NodesTable from './NodesTable.svelte';

const NOW = '2026-11-09T00:00:00.000Z';
const relay = (slug: string) =>
  OriginAdmin.parse({
    id: `id-${slug}`,
    slug,
    origin: { kind: 'manual' },
    originAddress: '198.51.100.10',
    locationCode: null,
    hostMode: 'none',
    delivery: 'edge-required',
    enabled: true,
    autoRotate: false,
    providerPreference: null,
    desiredPublished: 2,
    wantedPublished: 2,
    standbyPerRelay: 0,
    cooldownMinutes: 120,
    maxRotationsPerDay: 3,
    drainMinutes: 60,
    publicationEpoch: 1,
    publishedEdgeIds: [],
    publishedCount: 1,
    standbyEdgeIds: [],
    activeRotationId: null,
    cooldownUntil: null,
    rotationsToday: 0,
    lastRotatedAt: null,
    quarantine: null,
    deleting: false,
    suspicion: null,
    updatedAt: NOW,
  });
const status = OriginStatus.parse({
  kind: 'protected',
  dot: 'green',
  code: null,
  runId: null,
  runKind: null,
  step: null,
  published: 3,
  standbys: 1,
  offline: 0,
  worstHealth: 'online',
  layers: ['l4'],
  attention: false,
  delivery: { kind: 'serving', code: null },
  failedRunId: null,
  fronted: true,
});

const base: NodeRow = {
  key: 'node:a:n-1',
  kind: 'node',
  byHand: false,
  name: 'node-one',
  machine: 'vm-a1',
  backend: { slug: 'panel-a', name: 'Panel A' },
  nodeUuid: 'n-1',
  countryCode: 'NL',
  modes: ['Freedom'],
  usersOnline: 412,
  online: true,
  bars: [...Array.from({ length: 46 }, () => 'ok' as const), 'warn', 'bad'],
  load: 0.3,
  origin: null,
  status: null,
  dot: 'green',
  sentence: 'Online, 412 people connected.',
  attention: false,
  retiring: false,
  adoptable: false,
  runId: null,
};

let app: ReturnType<typeof mountWithQuery> | null = null;
const onAdopt = vi.fn();
const onOpenRun = vi.fn();

function mount(props: Record<string, unknown>): string {
  app = mountWithQuery(new QueryClient(), NodesTable, {
    technical: false,
    showBackend: false,
    canAdopt: () => true,
    onAdopt,
    onOpenRun,
    onProvision: vi.fn(),
    onProbe: vi.fn(),
    ...props,
  } as never);
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  onAdopt.mockReset();
  onOpenRun.mockReset();
});

describe('NodesTable', () => {
  test('a direct node: flag, name, place, machine name, mode, Direct, users online, bars, load, a link', () => {
    const text = mount({ rows: [base] });
    expect(text).toContain('node-one');
    expect(text).toContain('Netherlands');
    expect(text).toContain('vm-a1');
    expect(text).toContain('Freedom');
    expect(text).toContain('Direct');
    expect(text).toContain('412');
    expect(text).toContain('OK');
    // A fine row keeps its sentence on hover only.
    expect(text).not.toContain('Online, 412 people connected.');
    expect(document.querySelector('[title="Online, 412 people connected."]')).not.toBeNull();
    expect(
      document.querySelector('[data-slot="check-bars"] [aria-label^="Last 24 hours: 46 passed"]'),
    ).not.toBeNull();
    expect(document.querySelector('[data-slot="load-meter"]')?.getAttribute('aria-label')).toBe(
      'Load low',
    );
    expect(text).not.toContain('Panel A');
    const link = document.querySelector('a[href="/admin/servers/nodes/n-1?backend=panel-a"]');
    expect(link?.textContent?.trim()).toBe('node-one');
    expect(text).not.toContain('Provider check');
  });

  test('a fronted origin added by hand, with more than one backend and the technical columns', () => {
    const text = mount({
      rows: [
        { ...base, backend: { slug: 'panel-a', name: 'Panel A' } },
        {
          ...base,
          key: 'origin:m',
          kind: 'origin',
          byHand: true,
          name: 'Office box',
          machine: null,
          backend: null,
          nodeUuid: null,
          usersOnline: null,
          origin: {
            relay: relay('manual-a'),
            pool: [],
            standbys: 1,
            draining: 0,
            needsOperator: 0,
            rotation: null,
          },
          status,
          runId: 'run-1',
        },
      ],
      technical: true,
      showBackend: true,
    });
    expect(text).toContain('Panel A');
    expect(text).toContain('Added by hand');
    expect(text).toContain('Fronted · 3');
    expect(document.querySelector('[title="3 fronted, 1 spare"]')).not.toBeNull();
    expect(text).toContain('Provider check');
    const details = document.querySelector('[aria-label="Technical details for Office box"]');
    expect(details?.querySelectorAll('dt')).toHaveLength(8);
    expect(details?.querySelector('[aria-label="Actions for origin manual-a"]')).not.toBeNull();
    expect(text).toContain('manual-a');
    expect(text).toContain('Not fronted: members connect directly.');
    const progress = [...document.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('Show progress'),
    )!;
    progress.click();
    expect(onOpenRun).toHaveBeenCalledWith('run-1');
  });

  test('Adopt shows only when the row can be adopted and the page allows it', () => {
    expect(mount({ rows: [{ ...base, adoptable: true }] })).toContain('Adopt as an enrolled node');
    const button = [...document.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('Adopt'),
    )!;
    button.click();
    expect(onAdopt).toHaveBeenCalledOnce();
    unmount(app!);
    app = null;
    document.body.innerHTML = '';
    expect(mount({ rows: [{ ...base, adoptable: true }], canAdopt: () => false })).not.toContain(
      'Adopt',
    );
  });

  test('a number the server does not know leaves its cell empty', () => {
    const text = mount({ rows: [{ ...base, usersOnline: null, bars: null, load: null }] });
    expect(text).not.toContain('412');
    expect(document.querySelector('[data-slot="check-bars"]')).toBeNull();
    expect(document.querySelector('[data-slot="load-meter"]')).toBeNull();
    expect(document.querySelectorAll('[data-slot="nodes-table"] tbody td').length).toBeGreaterThan(
      5,
    );
  });

  test('a row that is not fine says its sentence under the pill', () => {
    const text = mount({
      rows: [{ ...base, dot: 'amber', sentence: 'No config profile, so it serves nothing.' }],
    });
    expect(text).toContain('Warning');
    expect(text).toContain('No config profile, so it serves nothing.');
  });

  test('the Columns menu hides columns; the headers sort', () => {
    const onSort = vi.fn();
    const text = mount({ rows: [base], hidden: ['checks', 'load', 'modes'], onSort });
    expect(text).not.toContain('Checks, 24 h');
    expect(text).not.toContain('Freedom');
    expect(document.querySelector('[data-slot="load-meter"]')).toBeNull();
    expect(document.querySelector('[data-slot="check-bars"]')).toBeNull();
    expect(text).toContain('Ways in');
    const online = [...document.querySelectorAll('th button')].find((b) =>
      b.textContent?.includes('Online'),
    ) as HTMLButtonElement;
    online.click();
    expect(onSort).toHaveBeenCalledWith('online');
  });
});

test('the winning issue and next step stay together without empty metric columns', () => {
  const text = mount({
    rows: [
      {
        ...base,
        dot: 'red',
        hint: { label: 'No address for members', next: 'Check addresses and rendering' },
        sentence: 'Members get nothing. Check addresses and rendering.',
        load: null,
        bars: null,
        modes: [],
      },
    ],
  });
  const condition = document.querySelector('.node-status')?.textContent;
  expect(condition).toContain('No address for members');
  expect(condition).toContain('Check addresses and rendering');
  expect(text).not.toContain('Checks, 24 h');
  expect(document.querySelector('.node-load, .node-modes')).toBeNull();
});

test('opening a row or its name records the same selection, while Adopt keeps its own click', () => {
  const onOpenNode = vi.fn();
  mount({ rows: [{ ...base, adoptable: true }], onOpenNode });
  document.querySelector<HTMLButtonElement>('.node-action button')!.click();
  expect(onAdopt).toHaveBeenCalledOnce();
  expect(onOpenNode).not.toHaveBeenCalled();
  document.querySelector<HTMLElement>('.node-status')!.click();
  document.querySelector<HTMLAnchorElement>('.node-name a')!.click();
  expect(onOpenNode.mock.calls).toEqual([
    ['/admin/servers/nodes/n-1?backend=panel-a', base.key],
    ['/admin/servers/nodes/n-1?backend=panel-a', base.key],
  ]);
});

test('an identical setup fix appears once, and distinct advice stays with the affected row', () => {
  const guidance = { label: 'No profile', fix: 'Choose a profile.' };
  const rows = [1, 2, 3].map((i) => ({ ...base, key: String(i), dot: 'amber' as const, guidance }));
  const text = mount({ rows });
  expect(text.match(/Choose a profile\./g)).toHaveLength(1);
  expect(document.querySelectorAll('.node-status [data-slot="status-pill"]')).toHaveLength(3);
});
