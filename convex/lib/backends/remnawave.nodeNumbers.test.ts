/**
 * The node numbers the Remnawave provider reads on the healthcheck cron
 * (docs/servers.md "Node numbers"): traffic today from
 * `GET /api/bandwidth-stats/nodes?start&end` and CPU from `GET /api/nodes`.
 *
 * Both answers have the same shape on the 2.x line (2.8) and the 3.x line
 * (3.4): `series[].{uuid,total}` as numbers, days in UTC, a node that moved
 * nothing left out; a node's `system.{info.cpus, stats.loadAvg}`, null while
 * it is disconnected. A panel before 2.7 has no `system` at all.
 */
import { afterEach, describe, expect, test, vi } from 'vitest';
import {
  remnawaveGetNodeInventory,
  remnawaveNodesTrafficToday,
  utcDay,
  type RemnawaveConfig,
} from './remnawave';

const cfg: RemnawaveConfig = { baseUrl: 'https://panel.internal', apiToken: 'tok' };
const NOW = Date.UTC(2026, 11, 7, 0, 20); // just after midnight UTC

afterEach(() => {
  vi.unstubAllGlobals();
});

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** Answers by path; records the full URLs asked. */
function stub(routes: Record<string, () => Response>): string[] {
  const urls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL) => {
      const url = new URL(typeof input === 'string' ? input : input.toString());
      urls.push(url.toString());
      const r = routes[url.pathname];
      return r ? r() : json({ message: 'Not Found' }, 404);
    }),
  );
  return urls;
}

/** `GET /api/bandwidth-stats/nodes` as both lines answer it. */
const usage = (series: { uuid: string; total: number | string }[]) =>
  json({
    response: {
      categories: ['2026-12-07'],
      sparklineData: [series.reduce((a, s) => a + Number(s.total), 0)],
      topNodes: series
        .slice(0, 1)
        .map((s) => ({ ...s, color: '#000', name: 'x', countryCode: 'NL' })),
      series: series.map((s) => ({
        ...s,
        name: 'x',
        color: '#000',
        countryCode: 'NL',
        data: [Number(s.total)],
      })),
    },
  });

const node = (uuid: string, system: unknown) => ({
  uuid,
  name: uuid,
  isConnected: true,
  isDisabled: false,
  usersOnline: 3,
  system,
});
const system = (loadAvg: number[], cpus: number) => ({
  info: { arch: 'x64', cpus, cpuModel: 'x', memoryTotal: 1, hostname: 'h' },
  stats: { memoryFree: 1, memoryUsed: 1, uptime: 1, loadAvg, interface: null },
});

describe('traffic today', () => {
  test('asks for today (UTC) as both start and end, and reads series per node', async () => {
    const urls = stub({
      '/api/bandwidth-stats/nodes': () =>
        usage([
          { uuid: 'n-1', total: 5_000_000_000 },
          { uuid: 'n-2', total: 12 },
        ]),
    });
    const got = await remnawaveNodesTrafficToday(cfg, NOW);
    expect(got).toEqual(
      new Map([
        ['n-1', 5_000_000_000],
        ['n-2', 12],
      ]),
    );
    const u = new URL(urls[0]!);
    expect(u.searchParams.get('start')).toBe('2026-12-07');
    expect(u.searchParams.get('end')).toBe('2026-12-07');
    expect(utcDay(NOW)).toBe('2026-12-07');
  });

  test('a total sent as a string still reads as a number', async () => {
    stub({ '/api/bandwidth-stats/nodes': () => usage([{ uuid: 'n-1', total: '77' }]) });
    expect((await remnawaveNodesTrafficToday(cfg, NOW))!.get('n-1')).toBe(77);
  });

  test('a panel without the route, or an odd answer: no figure, never an error', async () => {
    stub({});
    expect(await remnawaveNodesTrafficToday(cfg, NOW)).toBeNull();
    stub({ '/api/bandwidth-stats/nodes': () => json({ response: { series: 'busy' } }) });
    expect(await remnawaveNodesTrafficToday(cfg, NOW)).toBeNull();
  });
});

describe('the node inventory carries traffic today and CPU', () => {
  test('3.x / 2.8 shape: load and cores from system; a node that moved nothing reads 0', async () => {
    stub({
      '/api/nodes': () =>
        json({ response: [node('n-1', system([0.9, 1.5, 1.2], 2)), node('n-2', null)] }),
      '/api/bandwidth-stats/nodes': () => usage([{ uuid: 'n-1', total: 900 }]),
    });
    const rows = await remnawaveGetNodeInventory(cfg);
    const today = utcDay(Date.now());
    expect(rows.map((r) => [r.nodeUuid, r.cpuLoad5, r.cpuCores, r.trafficToday])).toEqual([
      ['n-1', 1.5, 2, { bytes: 900, day: today }],
      ['n-2', undefined, undefined, { bytes: 0, day: today }],
    ]);
  });

  test('a panel before 2.7 (no system, no usage route): the nodes still list, without either', async () => {
    stub({
      '/api/nodes': () =>
        json({
          response: [{ uuid: 'n-1', name: 'a', isConnected: true, cpuCount: 2, totalRam: '2 GB' }],
        }),
    });
    const rows = await remnawaveGetNodeInventory(cfg);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.cpuLoad5).toBeUndefined();
    expect(rows[0]!.trafficToday).toBeUndefined();
  });
});
