/// <reference types="vite/client" />
/**
 * The dashboard's node count (lib/fleetStats.ts): the healthcheck reads a panel
 * whose `/api/system/stats` calls the number of PEOPLE online `nodes.totalOnline`,
 * and the admin status must still say how many NODES are online, or that it does
 * not know.
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { AdminStatusSummary } from '../src/shared/contracts/admin';
import { fleetNodeCounts } from './lib/fleetStats';

const modules = import.meta.glob('./**/*.*s');
const MIN = 60_000;

afterEach(() => {
  vi.unstubAllGlobals();
});

const PEOPLE = 412;
/** Four nodes: two online, one unreachable, one switched off on purpose. */
const NODES = [
  { uuid: 'n1', name: 'node-1', isConnected: true, isDisabled: false, usersOnline: 230 },
  { uuid: 'n2', name: 'node-2', isConnected: true, isDisabled: false, usersOnline: 182 },
  { uuid: 'n3', name: 'node-3', isConnected: false, isDisabled: false, usersOnline: 0 },
  { uuid: 'n4', name: 'node-4', isConnected: false, isDisabled: true, usersOnline: 0 },
];

/** A panel as remnawave/backend 3.4.11 answers; `nodes: null` = the node list fails. */
function stubPanel(nodes: typeof NODES | null) {
  const answers: Record<string, unknown> = {
    '/api/system/stats': {
      onlineStats: { onlineNow: PEOPLE },
      nodes: { totalOnline: PEOPLE, totalBytesLifetime: '5000' },
    },
    '/api/system/stats/recap': {
      thisMonth: { traffic: '1000' },
      total: { nodes: NODES.length, traffic: '5000', distinctCountries: 3 },
      version: '3.4.11',
    },
    ...(nodes ? { '/api/nodes': nodes } : {}),
  };
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL) => {
      const path = new URL(String(input)).pathname;
      if (path === '/api/system/health') return Response.json({ response: {} });
      return path in answers
        ? Response.json({ response: answers[path] })
        : new Response(null, { status: 404 });
    }),
  );
}

async function world() {
  const t = convexTest(schema, modules);
  const serverId = await t.run((ctx) =>
    ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'panel-a',
      slug: 'panel-a',
      config: { type: 'remnawave', baseUrl: 'https://panel.example', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: Date.now(),
    }),
  );
  const stats = async () =>
    AdminStatusSummary.parse(await t.query(internal.adminApi.statusSummary, {})).backends[0]!
      .fleetStats;
  return { t, serverId, stats };
}

describe('nodes online on the admin status', () => {
  test('counts nodes, not the people on them; a disabled node is in neither number', async () => {
    const { t, stats } = await world();
    stubPanel(NODES);
    expect(await t.action(internal.backendServers.healthcheck, {})).toMatchObject({ healthy: 1 });
    expect(await stats()).toMatchObject({ onlineNow: PEOPLE, nodesOnline: 2, nodesTotal: 3 });
  });

  test('unknown when the node list could not be read', async () => {
    const { t, stats } = await world();
    stubPanel(null);
    await t.action(internal.backendServers.healthcheck, {});
    expect(await stats()).toMatchObject({
      onlineNow: PEOPLE,
      nodesOnline: null,
      nodesTotal: null,
    });
  });

  test('a stored row from before the fix never shows its user count', async () => {
    const { t, serverId, stats } = await world();
    await t.run((ctx) =>
      ctx.db.insert('backendServerHealth', {
        backendServerId: serverId,
        lastHealthOkAt: Date.now(),
        fleetStats: {
          onlineNow: PEOPLE,
          nodesOnline: PEOPLE,
          nodesTotal: NODES.length,
          distinctCountries: 3,
          monthTrafficBytes: 1000,
          lifetimeTrafficBytes: 5000,
          panelVersion: '3.4.11',
        },
        updatedAt: Date.now(),
      }),
    );
    expect(await stats()).toMatchObject({ nodesOnline: null, nodesTotal: null });
    await t.mutation(internal.backendNodes.markNodeInventory, {
      backendServerId: serverId,
      nodes: [{ nodeUuid: 'n1', name: 'node-1', usersOnline: PEOPLE, online: true }],
    });
    expect(await stats()).toMatchObject({ nodesOnline: 1, nodesTotal: 1 });
  });
});

describe('fleetNodeCounts', () => {
  const now = Date.now();
  const row = (online: boolean, disabled?: boolean, ageMin = 1) => ({
    online,
    disabled,
    lastStatsAt: now - ageMin * MIN,
  });

  test('no rows: zero when the backend lists no node, else unknown', () => {
    expect(fleetNodeCounts([], 0, now)).toEqual({ online: 0, total: 0 });
    expect(fleetNodeCounts([], 2, now)).toBeNull();
  });

  test('a node list older than 30 minutes is unknown', () => {
    expect(fleetNodeCounts([row(true, false, 29)], 1, now)).toEqual({ online: 1, total: 1 });
    expect(fleetNodeCounts([row(true, false, 30)], 1, now)).toBeNull();
  });
});
