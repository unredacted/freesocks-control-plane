import { describe, expect, test } from 'vitest';
import {
  INACTIVE_CHECKS,
  NODE_FAILURES,
  planDonations,
  type PlanInput,
  type PlanRow,
} from './plan';

let n = 0;
const row = (o: Partial<PlanRow> = {}): PlanRow => ({
  id: `r${++n}`,
  nodeId: 'a',
  state: 'live',
  createdAt: n,
  inactiveChecks: 0,
  outOfTraffic: false,
  refills: true,
  passed: true,
  deliveries: 0,
  ...o,
});
const dead = (o: Partial<PlanRow> = {}) => row({ inactiveChecks: INACTIVE_CHECKS, ...o });
const plan = (o: Partial<PlanInput> = {}) =>
  planDonations({
    open: true,
    target: 0,
    budget: 100,
    nodes: [
      { id: 'a', usable: true },
      { id: 'b', usable: true },
    ],
    resumedAt: 0,
    rows: [],
    ...o,
  });

describe('planDonations: how many', () => {
  test('makes what is missing, spread over the nodes', () => {
    expect(plan({ target: 5 }).create).toEqual(['a', 'b', 'a', 'b', 'a']);
    // Configs already on one node count: the emptier node fills first.
    expect(plan({ target: 4, rows: [row(), row()] }).create).toEqual(['b', 'b']);
  });

  test('never more than the daily limit leaves', () => {
    expect(plan({ target: 20, budget: 3 }).create).toHaveLength(3);
    expect(plan({ target: 20, budget: 0 }).create).toEqual([]);
    expect(plan({ target: 20, budget: -2 }).create).toEqual([]);
  });

  test('configs still on their way count, withdrawn and ended ones do not', () => {
    const rows = [
      row({ state: 'issuing' }),
      row({ state: 'submitting' }),
      row({ state: 'withdrawing' }),
      row({ state: 'done' }),
      row({ state: 'failed' }),
    ];
    expect(plan({ target: 3, rows }).create).toHaveLength(1);
  });

  test('lowering the number withdraws the ones that do the least', () => {
    const busy = row({ deliveries: 900 });
    const quiet = row({ deliveries: 1 });
    const gone = dead({ deliveries: 5_000 });
    const p = plan({ target: 1, rows: [quiet, busy, gone] });
    expect(p.withdraw).toEqual([
      { id: gone.id, reason: 'lowered' },
      { id: quiet.id, reason: 'lowered' },
    ]);
    expect(p.create).toEqual([]);
  });

  test('switched off or paused: nothing is made or replaced, lowering still works', () => {
    const rows = [dead(), row()];
    expect(plan({ open: false, target: 5, rows })).toMatchObject({ create: [], withdraw: [] });
    expect(plan({ open: false, target: 0, rows }).withdraw).toHaveLength(2);
  });
});

describe('planDonations: replacing', () => {
  test('one check out of the pool is not enough; the second one replaces it', () => {
    const once = row({ inactiveChecks: INACTIVE_CHECKS - 1 });
    expect(plan({ target: 1, rows: [once] })).toMatchObject({ withdraw: [], create: [] });
    const twice = dead();
    expect(plan({ target: 1, rows: [twice] })).toMatchObject({
      withdraw: [{ id: twice.id, reason: 'dropped' }],
      create: ['a'],
    });
  });

  test('dead ones leave only as fast as they can be replaced', () => {
    const rows = Array.from({ length: 6 }, () => dead());
    const p = plan({ target: 6, budget: 2, rows });
    expect(p.withdraw).toHaveLength(2);
    expect(p.create).toHaveLength(2);
    // What is missing comes before what is dead.
    const q = plan({ target: 8, budget: 2, rows });
    expect(q.withdraw).toEqual([]);
    expect(q.create).toHaveLength(2);
  });

  test('out of traffic: waits for a cap that refills, is replaced where it never does', () => {
    const waits = dead({ outOfTraffic: true, refills: true });
    expect(plan({ target: 1, rows: [waits] })).toMatchObject({ withdraw: [], create: [] });
    const spent = dead({ outOfTraffic: true, refills: false });
    expect(plan({ target: 1, rows: [spent] }).withdraw).toEqual([
      { id: spent.id, reason: 'dropped' },
    ]);
  });
});

describe('planDonations: nodes', () => {
  test('a node taken off the list loses its configs, even while switched off', () => {
    const r = row({ nodeId: 'gone' });
    expect(plan({ open: false, target: 1, rows: [r] }).withdraw).toEqual([
      { id: r.id, reason: 'node_removed' },
    ]);
  });

  test('a node that cannot take one now gets none, and keeps what it has', () => {
    const nodes = [
      { id: 'a', usable: false },
      { id: 'b', usable: true },
    ];
    const p = plan({ target: 3, nodes, rows: [row({ nodeId: 'a' })] });
    expect(p).toMatchObject({ withdraw: [], create: ['b', 'b'] });
    const none = [{ id: 'a', usable: false }];
    expect(plan({ target: 3, nodes: none, rows: [dead()] })).toMatchObject({
      withdraw: [],
      create: [],
    });
  });

  test('configs that never got in, in a row, hold their node; asking again releases it', () => {
    const failed = Array.from({ length: NODE_FAILURES }, () =>
      row({ state: 'done', passed: false, withdrawReason: 'refused' }),
    );
    expect(plan({ target: 2, rows: failed })).toMatchObject({
      heldNodeIds: ['a'],
      create: ['b', 'b'],
    });
    expect(plan({ target: 2, rows: failed, resumedAt: 1e9 }).heldNodeIds).toEqual([]);
    expect(plan({ target: 2, rows: failed.slice(1) }).heldNodeIds).toEqual([]);
  });

  test('one that worked since clears the count; a cap running out is not the node’s fault', () => {
    const bad = () => row({ state: 'done', passed: false, withdrawReason: 'dropped' });
    expect(plan({ target: 2, rows: [bad(), bad(), row(), bad()] }).heldNodeIds).toEqual([]);
    const capped = Array.from({ length: NODE_FAILURES }, () =>
      row({ state: 'done', passed: false, outOfTraffic: true, withdrawReason: 'dropped' }),
    );
    expect(plan({ target: 2, rows: capped }).heldNodeIds).toEqual([]);
  });
});
