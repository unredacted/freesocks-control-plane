/**
 * A node's numbers (lib/nodeNumbers.ts): people online and their peak, traffic
 * today, CPU, keys, the check bars per transport and address, and that the
 * output parses under the zod contract the SPA reads (src/shared/contracts/servers.ts).
 */
import { describe, expect, test } from 'vitest';
import { NodeChecks, NodeNumbers, NodeView } from '../../src/shared/contracts/servers';
import { CHECK_SLOTS, slotOf, type CheckSlot } from './checkHistory';
import {
  cpuView,
  foldOnline,
  keysView,
  nodeChecksView,
  onlineView,
  trafficView,
  type SeriesRow,
} from './nodeNumbers';
import { nodeKeyBucket, nodeKeysOfServer } from './nodeKeyCounts';

const NOW = Date.UTC(2026, 11, 7, 12, 10);
const HOUR = 3_600_000;

describe('people online', () => {
  test('the most per half hour is kept, a day back', () => {
    let slots = foldOnline(undefined, 40, NOW - 3 * HOUR);
    slots = foldOnline(slots, 90, NOW - 3 * HOUR + 60_000);
    slots = foldOnline(slots, 70, NOW - 3 * HOUR + 120_000);
    slots = foldOnline(slots, 20, NOW);
    expect(slots).toEqual([
      { s: slotOf(NOW - 3 * HOUR), max: 90 },
      { s: slotOf(NOW), max: 20 },
    ]);
    const old = foldOnline([{ s: slotOf(NOW - 30 * HOUR), max: 500 }], 5, NOW);
    expect(old).toEqual([{ s: slotOf(NOW), max: 5 }]);
  });

  test('now, the peak and when it was', () => {
    const slots = [
      { s: slotOf(NOW - 3 * HOUR), max: 90 },
      { s: slotOf(NOW), max: 20 },
    ];
    const v = onlineView(20, slots, NOW)!;
    expect(v.now).toBe(20);
    expect(v.peak24h).toBe(90);
    expect(v.peakAt).toBe(new Date(slotOf(NOW - 3 * HOUR) * 1_800_000).toISOString());
    expect(v.line).toHaveLength(2);
  });

  test('no reading of the node: unknown, never zero', () => {
    expect(onlineView(null, [], NOW)).toBeNull();
  });
});

describe('traffic today', () => {
  test('only while the reading is of today (UTC)', () => {
    const today = { bytes: 5e9, day: '2026-12-07', at: NOW - 600_000 };
    expect(trafficView(today, NOW)).toEqual({
      bytes: 5e9,
      day: '2026-12-07',
      at: new Date(NOW - 600_000).toISOString(),
    });
    expect(trafficView({ ...today, day: '2026-12-06' }, NOW)).toBeNull();
    expect(trafficView(undefined, NOW)).toBeNull();
  });
});

describe('cpu', () => {
  test('load over cores as a percent', () => {
    expect(cpuView(1, 4)).toEqual({ load5: 1, cores: 4, percent: 25 });
    expect(cpuView(6, 4)!.percent).toBe(150);
  });
  test('absent or nonsense: null', () => {
    expect(cpuView(undefined, 4)).toBeNull();
    expect(cpuView(1, 0)).toBeNull();
    expect(cpuView(-1, 2)).toBeNull();
  });
});

describe('keys per node', () => {
  const SID = 'srv1';
  test('a key counts on its node only while active and pinned', () => {
    const row = {
      state: 'active' as const,
      backendServerId: SID as never,
      backendPlacement: 'g1',
      pinnedNode: 'ams-1',
    };
    expect(nodeKeyBucket(row)).toBe('srv1|g1|ams-1');
    expect(nodeKeyBucket({ ...row, backendPlacement: undefined })).toBe('srv1||ams-1');
    expect(nodeKeyBucket({ ...row, pinnedNode: undefined })).toBeNull();
    expect(nodeKeyBucket({ ...row, state: 'disabled' })).toBeNull();
    expect(nodeKeyBucket({ ...row, backendServerId: undefined })).toBeNull();
    expect(nodeKeyBucket({ ...row, pinnedNode: 'a|b' })).toBeNull();
  });

  test('split per node of one server, by mode group', () => {
    const by = nodeKeysOfServer(
      { 'srv1|g1|ams-1': 5, 'srv1|g2|ams-1': 2, 'srv1||fra-1': 1, 'srv2|g1|ams-1': 9 },
      true,
      SID,
    )!;
    expect(by.get('ams-1')).toEqual({
      total: 7,
      byGroup: [
        { groupUuid: 'g1', keys: 5 },
        { groupUuid: 'g2', keys: 2 },
      ],
    });
    expect(by.get('fra-1')).toEqual({ total: 1, byGroup: [] });
    expect(nodeKeysOfServer({}, false, SID)).toBeNull();
  });

  test('before the first recount the count is unknown; after it a node with none is 0', () => {
    expect(keysView(undefined, false, null)).toBeNull();
    expect(keysView(undefined, true, NOW)).toEqual({
      total: 0,
      byGroup: [],
      countedAt: new Date(NOW).toISOString(),
    });
  });
});

describe('check bars of a node', () => {
  const s = slotOf(NOW);
  const slot = (ok: number, bad: number): CheckSlot[] => [{ s, ok, warn: 0, bad }];
  const rows: SeriesRow[] = [
    { lane: 'app', targetKind: 'edge', targetRef: 'e1', tag: 'REALITY', slots: slot(1, 0) },
    {
      lane: 'probe',
      targetKind: 'edge',
      targetRef: 'e1',
      port: 443,
      country: 'IR',
      tag: 'REALITY',
      slots: slot(0, 2),
    },
    {
      lane: 'probe',
      targetKind: 'relay',
      targetRef: 'r1',
      port: 443,
      country: 'IR',
      tag: 'REALITY',
      slots: slot(3, 0),
    },
    {
      lane: 'probe',
      targetKind: 'relay',
      targetRef: 'r1',
      port: 8443,
      country: 'RU',
      tag: 'WS',
      slots: slot(1, 0),
    },
    // An address whose transport is not known: in the node's bar only.
    { lane: 'probe', targetKind: 'edge', targetRef: 'e9', country: 'IR', slots: slot(1, 0) },
  ];

  test('per transport: the app check and each country, summed over its addresses', () => {
    const v = nodeChecksView(rows, NOW);
    expect(v.transports.map((t) => t.tag)).toEqual(['REALITY', 'WS']);
    const reality = v.transports[0]!;
    expect(reality.app!.at(-1)).toBe('ok');
    // IR: 3 ok through the origin, 2 bad through the edge -> a warning.
    expect(reality.countries).toEqual([{ country: 'IR', bars: expect.any(Array) }]);
    expect(reality.countries[0]!.bars.at(-1)).toBe('warn');
    expect(v.transports[1]!.app).toBeNull();
    expect(v.bars!).toHaveLength(CHECK_SLOTS);
  });

  test('per address: an edge is one address, the origin one per port', () => {
    const v = nodeChecksView(rows, NOW);
    const keys = v.addresses.map((a) => `${a.targetKind}:${a.targetRef}:${a.port}`);
    expect(keys.sort()).toEqual(['edge:e1:443', 'edge:e9:null', 'relay:r1:443', 'relay:r1:8443']);
    const e1 = v.addresses.find((a) => a.targetRef === 'e1')!;
    expect(e1.app!.at(-1)).toBe('ok');
    expect(e1.countries[0]!.bars.at(-1)).toBe('bad');
  });

  test('nothing checked: no bars', () => {
    const v = nodeChecksView([], NOW);
    expect(v.bars).toBeNull();
    expect(v.transports).toEqual([]);
  });

  test('the output parses under the SPA contract', () => {
    const checks = nodeChecksView(rows, NOW);
    expect(() => NodeChecks.parse(checks)).not.toThrow();
    const numbers = {
      keys: keysView({ total: 3, byGroup: [{ groupUuid: 'g', keys: 3 }] }, true, NOW),
      online: onlineView(4, foldOnline(undefined, 4, NOW), NOW),
      trafficToday: trafficView({ bytes: 1, day: '2026-12-07', at: NOW }, NOW),
      cpu: cpuView(0.5, 2),
      statsAt: new Date(NOW).toISOString(),
    };
    expect(NodeNumbers.parse(numbers)).toEqual(numbers);
  });

  test('a tree from a server without the numbers still parses (all unknown)', () => {
    const node = NodeView.parse({
      nodeUuid: 'u',
      name: 'n',
      address: null,
      port: null,
      countryCode: null,
      online: true,
      isDisabled: false,
      usersOnline: 0,
      tags: [],
      profile: null,
      transports: [],
    });
    expect(node.numbers).toEqual({
      keys: null,
      online: null,
      trafficToday: null,
      cpu: null,
      statsAt: null,
    });
    expect(node.checks).toBeNull();
  });
});
