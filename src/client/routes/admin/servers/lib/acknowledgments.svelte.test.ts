import { QueryClient } from '@tanstack/svelte-query';
import { tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { AttentionItem } from '@shared/contracts/edges';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import { acknowledgeForeignEdit, releaseHold } from '@client/lib/serversApi';
import ActionNeeded from '../overview/ActionNeeded.svelte';
import { actionSummary, fleetChipWords, overviewVerdict } from '../overview/fleetModel';
import {
  backendRows,
  mergeAttention,
  type BackendInput,
  type OverviewRow,
} from '../overview/overviewModel';
import { Acknowledgments } from './acknowledgments.svelte';
import { acknowledgedOrigins, actionQueue, edgeAlert, overviewAlert } from './alerts';

vi.mock('./acknowledgments.svelte', async (load) => ({
  ...(await load<typeof import('./acknowledgments.svelte')>()),
  useAcknowledgments: () => () => prefs,
}));
vi.mock('@client/lib/serversApi', async (load) => ({
  ...(await load<typeof import('@client/lib/serversApi')>()),
  releaseHold: vi.fn(),
  acknowledgeForeignEdit: vi.fn(),
}));

const reality = (id: string, patch: Partial<AttentionItem> = {}) =>
  AttentionItem.parse({
    id,
    relayId: id,
    relaySlug: 'node-' + id,
    kind: 'reality_refuses_clients',
    severity: 'warning',
    action: 'open_relay',
    since: '2026-01-01T00:00:00.000Z',
    facts: { count: 1, refuses: ['singbox', 'mihomo'] },
    ...patch,
  });
const backend: BackendInput = {
  slug: 'test',
  name: 'Test',
  canWrite: true,
  manageOn: true,
  setUp: true,
  setupRow: null,
  holds: [{ id: 'h', heldNodeNames: ['test-node'], since: '2026-01-01T00:00:00Z' }],
  needs: [{ key: 'edit:p', text: 'Profile edit.', condition: 'edit-1' }],
  names: [{ key: 'names-test:t', text: 'Test the name.', transport: 'Test', generation: 2 }],
  ops: [],
  portChanges: [],
  unadopted: [],
  readFailed: false,
};
const rows = (edge: AttentionItem[]) =>
  mergeAttention({ edge, backends: [], countries: [], providers: [], now: 0 });
let prefs: Acknowledgments;
let app: ReturnType<typeof mountWithQuery> | undefined;
const onAction = vi.fn();
const mount = async (input: OverviewRow[]) => {
  app = mountWithQuery(new QueryClient(), ActionNeeded, {
    rows: input,
    variant: 'panel' as const,
    onAction,
  });
  await tick();
};
const button = (label: RegExp) =>
  [...document.querySelectorAll('button')].find((b) =>
    label.test(b.getAttribute('aria-label') ?? b.textContent?.trim() ?? ''),
  );
async function click(label: RegExp) {
  const target = button(label);
  expect(target, label.source).toBeDefined();
  target!.focus();
  target!.click();
  await tick();
}
beforeEach(() => {
  localStorage.clear();
  prefs = new Acknowledgments('admin-a');
});
afterEach(() => {
  if (app) unmount(app);
  app = undefined;
  vi.restoreAllMocks();
  localStorage.clear();
});

test('a group snapshots its current members only, persists privately and restores individually', async () => {
  const original = rows([reality('one'), reality('two')]);
  await mount(original);
  await click(/^Review: REALITY/);
  await click(/^Acknowledge all 2/);
  expect(document.activeElement).toBe(button(/^Acknowledged/));
  expect(button(/^Review:/)).toBeUndefined();
  expect(localStorage.getItem(prefs.key!)).not.toMatch(/one|two|reality|singbox|node|2026/i);
  const current = [...original, ...rows([reality('three')])];
  const restored = new Acknowledgments('admin-a');
  expect(actionQueue(current, restored).groups[0]?.rows.map((r) => r.key)).toEqual(['edge:three']);
  expect(actionQueue(current, new Acknowledgments('admin-b')).acknowledged).toEqual([]);
  await click(/^Acknowledged/);
  await click(/^Restore .*node-one/);
  expect(actionQueue(original, prefs).acknowledged).toEqual([original[1]]);
  await click(/^Restore .*node-two/);
  expect(document.activeElement?.tagName).toBe('SECTION');
  expect(actionQueue(original, new Acknowledgments('admin-a')).acknowledged).toEqual([]);
  expect(onAction).not.toHaveBeenCalled();
});

test('a changed incident, a new occurrence and a recurrence after recovery return', () => {
  const same = reality('one');
  prefs.change([edgeAlert(same)], true);
  expect(
    prefs.has(
      edgeAlert(
        reality('one', { facts: { refuses: ['singbox', 'mihomo'], count: 1, nextTryInMs: 5 } }),
      ),
    ),
  ).toBe(true);
  for (const patch of [
    { since: '2026-02-01T00:00:00Z' },
    { severity: 'critical' as const },
    { code: 'changed' },
    { facts: { count: 1, refuses: ['mihomo'] } },
    { edgeId: 'new' },
  ]) {
    expect(prefs.has(edgeAlert(reality('one', patch)))).toBe(false);
  }
  expect(acknowledgedOrigins([same], prefs).has('node-one')).toBe(true);
  expect(acknowledgedOrigins([same, reality('other', { relaySlug: 'node-one' })], prefs).size).toBe(
    0,
  );
  prefs.reconcile('country', []);
  expect(prefs.has(edgeAlert(same))).toBe(true);
  prefs.reconcile('edge', []);
  expect(new Acknowledgments('admin-a').has(edgeAlert(same))).toBe(false);
});

test('no server action or confirmation runs when acknowledging an edit, hold, or billable action', async () => {
  const result = backendRows(backend, false, Date.now());
  await mount([
    ...result,
    ...rows([reality('billable', { kind: 'pool_below_desired', action: 'provision' })]),
  ]);
  await click(/Show details: Profile edited/);
  await click(/^Acknowledge: Profile edited/);
  await click(/Show details: Node held/);
  await click(/^Acknowledge: Node held/);
  await click(/^Review:/);
  await click(/^Acknowledge:/);
  expect(document.querySelector('[role="alertdialog"]')).toBeNull();
  expect(acknowledgeForeignEdit).not.toHaveBeenCalled();
  expect(releaseHold).not.toHaveBeenCalled();
  expect(onAction).not.toHaveBeenCalled();
  await click(/^Undo/);
  expect(actionQueue(result, prefs).acknowledged).toHaveLength(2);
  expect(
    actionQueue(backendRows(backend, true, Date.now() + 86400000), prefs).acknowledged,
  ).toHaveLength(2);
  const changed = { ...backend, needs: [{ ...backend.needs[0]!, condition: 'edit-2' }] };
  expect(actionQueue(backendRows(changed, false, Date.now()), prefs).acknowledged).toHaveLength(1);
});

test('all five sources use the same counts and later steps never count', () => {
  const all = mergeAttention({
    now: 0,
    edge: [reality('one')],
    backends: [backend],
    countries: [
      {
        country: 'XA',
        totals: { originsAtRisk: 2, addresses: { blocked: 0 }, names: { blocked: 0 } },
        meantFor: { locations: 0, blocked: 0 },
      },
    ],
    providers: [
      {
        id: 'a',
        name: 'A',
        enabled: true,
        cost: {
          currency: 'USD',
          monthlyCap: 10,
          spend: { atCap: true, monthly: 11, totals: [], unpriced: 0 },
        },
      },
    ],
  });
  expect(new Set(all.map((r) => r.source)).size).toBe(5);
  prefs.change(all.map(overviewAlert), true);
  const queue = actionQueue(all, prefs);
  const summary = actionSummary(queue.groups.map((g) => g.severity));
  expect(summary).toMatchObject({ total: 0, notes: 0 });
  const acknowledged = queue.acknowledged[0]!.severity;
  expect(fleetChipWords(summary, ['ok'], false, acknowledged)).toEqual({
    tone: 'bad',
    label: 'Reviewed',
  });
  const verdict = {
    nodes: { total: 1, online: 1 },
    acknowledged,
    severities: [],
    anyBackend: true,
    incomplete: false,
    nodesUnread: false,
  };
  expect(overviewVerdict(verdict).tone).toBe('bad');
  expect(overviewVerdict({ ...verdict, nodes: { total: 1, online: 0 } }).label).toBe(
    'No nodes online',
  );
  const changed = backendRows(
    { ...backend, names: [{ ...backend.names[0]!, generation: 3 }] },
    false,
    0,
  );
  expect(actionQueue(changed, prefs).groups[0]?.rows[0]?.source).toBe('snis');
  const later = backendRows(
    { ...backend, names: [{ ...backend.names[0]!, later: true }] },
    false,
    0,
  );
  expect(actionQueue(later, prefs).later).toHaveLength(1);
});

test('the same country total on different affected nodes is a new alert', () => {
  const country = (affectedDigest: string) =>
    mergeAttention({
      edge: [],
      backends: [],
      providers: [],
      now: 0,
      countries: [
        {
          country: 'XA',
          affectedDigest,
          totals: { originsAtRisk: 1, addresses: { blocked: 1 }, names: { blocked: 0 } },
          meantFor: { locations: 0, blocked: 0 },
        },
      ],
    });
  prefs.change(country('first').map(overviewAlert), true);
  expect(actionQueue(country('first'), prefs).groups).toHaveLength(0);
  expect(actionQueue(country('second'), prefs).groups).toHaveLength(1);
});

test('unavailable identity, malformed data and blocked writes fail safely', () => {
  const alert = edgeAlert(reality('one'));
  const anonymous = new Acknowledgments();
  anonymous.change([alert], true);
  expect(anonymous.has(alert)).toBe(false);
  localStorage.setItem(prefs.key!, 'bad data');
  prefs.sync();
  expect(prefs.has(alert)).toBe(false);
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
    throw new Error('blocked');
  });
  prefs.change([alert], true);
  expect(prefs.temporary).toBe(true);
  expect(prefs.has(alert)).toBe(true);
  expect(new Acknowledgments('admin-a').has(alert)).toBe(false);
  prefs.change([alert], false);
  expect(prefs.has(alert)).toBe(false);
});
