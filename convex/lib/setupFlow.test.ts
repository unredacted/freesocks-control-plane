import { describe, expect, test } from 'vitest';
import { countServedNodes } from './remnawavePlacement';
import { pickServedDefault } from './setupFlow';

const G = (n: number) => `11111111-0000-4000-8000-00000000000${n}`;

describe('countServedNodes', () => {
  test('sums the read groups of a pool; an unread group is unknown, never nodes', () => {
    const counts = countServedNodes(
      [
        { modeSlug: 'privacy-reality', pool: [G(1), G(2)] },
        { modeSlug: 'freedom-ws', pool: [G(3)] },
        { modeSlug: 'freedom-reality', pool: [G(4)] },
      ],
      new Map([
        [G(1), { nodeCount: 2 }],
        [G(2), { nodeCount: 1 }],
        [G(4), { nodeCount: 5, nodeCountUnknown: true }],
      ]),
      new Map(),
    );
    expect(counts.get('privacy-reality')).toEqual({ nodes: 3, unknown: false });
    expect(counts.get('freedom-ws')).toEqual({ nodes: 0, unknown: true });
    expect(counts.get('freedom-reality')).toEqual({ nodes: 0, unknown: true });
  });

  test('live enrolled nodes count when the panel has not caught up yet', () => {
    const counts = countServedNodes(
      [{ modeSlug: 'privacy-reality', pool: [G(1)] }],
      new Map([[G(1), { nodeCount: 0 }]]),
      new Map([
        ['privacy-reality', 1],
        ['freedom-ws', 2],
      ]),
    );
    expect(counts.get('privacy-reality')).toEqual({ nodes: 1, unknown: false });
    expect(counts.get('freedom-ws')).toEqual({ nodes: 2, unknown: false });
  });
});

describe('pickServedDefault', () => {
  const modes = [
    { id: 'freedom-ws', available: true },
    { id: 'freedom-reality', available: false },
    { id: 'privacy-reality', available: true },
  ];
  const served = (entries: Array<[string, number, boolean?]>) =>
    new Map(entries.map(([id, nodes, unknown]) => [id, { nodes, unknown: unknown ?? false }]));

  test('the first served mode, in catalog order', () => {
    expect(pickServedDefault(modes, served([['privacy-reality', 1]]), 'freedom-ws')).toEqual({
      mode: 'privacy-reality',
      changed: true,
    });
  });

  test('the admin pick stays while it is served', () => {
    expect(
      pickServedDefault(
        modes,
        served([
          ['freedom-ws', 1],
          ['privacy-reality', 1],
        ]),
        'privacy-reality',
      ),
    ).toEqual({ mode: 'privacy-reality', changed: false });
  });

  test('never an unread or empty pool, nor a mode members cannot get', () => {
    expect(
      pickServedDefault(
        modes,
        served([
          ['freedom-ws', 0, true],
          ['freedom-reality', 3],
          ['privacy-reality', 0],
        ]),
        'freedom-ws',
      ),
    ).toEqual({ mode: null, changed: false });
  });
});
