import { describe, expect, it } from 'vitest';
import {
  RETIRE_AFTER_MS,
  certCovers,
  coherenceOf,
  convertStep,
  fallbackVerdict,
  foldThrough,
  frontsOffNetwork,
  guardBatches,
  guardDue,
  guardOwed,
  heldVerdicts,
  nodePortVerdict,
  offeredThrough,
  pickRouterPort,
  throughDue,
  type ThroughProof,
} from './router';
import { MAX_PATCH_OPS } from '../../backend/patchOps';

describe('pickRouterPort', () => {
  it('takes the lowest free port of the reserved range', () => {
    expect(pickRouterPort(new Set())).toBe(10400);
    expect(pickRouterPort(new Set([10400, 10401]))).toBe(10402);
  });
  it('takes only a port every reporting node has free', () => {
    expect(pickRouterPort(new Set(), [[10401, 10402], [10402]])).toBe(10402);
    expect(pickRouterPort(new Set(), [[10401], [10402]])).toBeNull();
  });
});

describe('nodePortVerdict', () => {
  const role = { machineRevision: 4, appliedRevision: 4 };
  it('needs a report on the current revision', () => {
    expect(
      nodePortVerdict({ ...role, routerPorts: { free: [10400], appliedRevision: 4 } }, 10400),
    ).toBe('free');
    expect(
      nodePortVerdict({ ...role, routerPorts: { free: [10400], appliedRevision: 3 } }, 10400),
    ).toBe('waiting');
    expect(
      nodePortVerdict({ ...role, routerPorts: { free: [10401], appliedRevision: 4 } }, 10400),
    ).toBe('waiting');
    expect(nodePortVerdict(role, 10400)).toBe('waiting');
  });
  it('asks for an acknowledgement where no role runs', () => {
    expect(nodePortVerdict({ ...role, adopted: true }, 10400)).toBe('unverified');
    expect(nodePortVerdict(null, 10400)).toBe('unverified');
  });
});

describe('foldThrough', () => {
  const fresh: ThroughProof = { through: 'pending', passes: 0, fails: 0 };
  it('retires only after three failures over thirty minutes', () => {
    let p = fresh;
    let r = foldThrough(p, false, 0);
    p = r.next;
    r = foldThrough(p, false, 60_000);
    p = r.next;
    r = foldThrough(p, false, 120_000);
    expect(r.retire).toBe(false);
    r = foldThrough(r.next, false, RETIRE_AFTER_MS);
    expect(r.retire).toBe(true);
    expect(r.next.retiredAt).toBe(RETIRE_AFTER_MS);
    // Retired once: further failures do not retire again.
    expect(foldThrough(r.next, false, RETIRE_AFTER_MS * 2).retire).toBe(false);
  });
  it('a pass resets the run of failures', () => {
    const failing = foldThrough(foldThrough(fresh, false, 0).next, false, 1).next;
    const passed = foldThrough(failing, true, 2).next;
    expect(passed).toEqual({ through: 'ok', passes: 1, fails: 0 });
  });
  it('offers a retired name again after two passes in a row', () => {
    const retired: ThroughProof = { through: 'failed', passes: 0, fails: 3, retiredAt: 5 };
    const one = foldThrough(retired, true, 10);
    expect(one.reoffer).toBe(false);
    expect(one.next.retiredAt).toBe(5);
    const two = foldThrough(one.next, true, 20);
    expect(two.reoffer).toBe(true);
    expect(two.next.retiredAt).toBeUndefined();
  });
});

describe('throughDue', () => {
  it('rechecks a proven name less often than a waiting one', () => {
    expect(throughDue(null, 0)).toBe(true);
    expect(throughDue({ through: 'ok', checkedAt: 0 }, 5 * 60_000)).toBe(false);
    expect(throughDue({ through: 'pending', checkedAt: 0 }, 5 * 60_000)).toBe(true);
  });
});

describe('certCovers', () => {
  it('matches exact names and one wildcard label', () => {
    expect(certCovers(['cover.example'], 'cover.example')).toBe(true);
    expect(certCovers(['*.cover.example'], 'www.cover.example')).toBe(true);
    expect(certCovers(['*.cover.example'], 'a.b.cover.example')).toBe(false);
    expect(certCovers(['other.example'], 'cover.example')).toBe(false);
  });
});

describe('convertStep', () => {
  const base = { now: 10, deadline: 100, write: 'landed' as const, nodesBack: 'yes' as const };
  it('goes active once every node proved every held name', () => {
    expect(convertStep({ ...base, nodes: [['ok', 'ok'], ['ok']] }).kind).toBe('active');
    expect(convertStep({ ...base, nodes: [['ok', 'waiting']] }).kind).toBe('wait');
    expect(convertStep({ ...base, nodes: [] }).kind).toBe('wait');
  });
  it('reverts when a node does not come back, a proof fails, or the deadline passes', () => {
    expect(convertStep({ ...base, nodesBack: 'no', nodes: [['ok']] })).toEqual({
      kind: 'revert',
      reason: 'node_not_back',
    });
    expect(convertStep({ ...base, nodes: [['failed']] })).toEqual({
      kind: 'revert',
      reason: 'proof_failed',
    });
    expect(convertStep({ ...base, now: 101, nodes: [['waiting']] })).toEqual({
      kind: 'revert',
      reason: 'deadline',
    });
    expect(
      convertStep({ ...base, write: 'writing', nodesBack: 'pending', now: 101, nodes: [] }).kind,
    ).toBe('revert');
  });
  it('a refused write fails with nothing to undo', () => {
    expect(convertStep({ ...base, write: 'refused', refusedCode: 'x', nodes: [] })).toEqual({
      kind: 'failed',
      code: 'x',
    });
  });
});

describe('fallbackVerdict', () => {
  it('needs only its through-node check: no member authenticates a random name', () => {
    expect(fallbackVerdict(undefined)).toBe('waiting');
    expect(fallbackVerdict({ through: 'pending', fails: 0 })).toBe('waiting');
    expect(fallbackVerdict({ through: 'ok', fails: 0 })).toBe('ok');
    expect(fallbackVerdict({ through: 'failed', fails: 1 })).toBe('waiting');
    expect(fallbackVerdict({ through: 'failed', fails: 3 })).toBe('failed');
  });
});

describe('heldVerdicts', () => {
  it('needs both proofs, and fails only on a retire-worthy run', () => {
    const proofs = new Map([
      ['a.example', { through: 'ok' as const, fails: 0, auth: true }],
      ['b.example', { through: 'ok' as const, fails: 0, auth: false }],
      ['c.example', { through: 'failed' as const, fails: 1, auth: true }],
      ['d.example', { through: 'failed' as const, fails: 3, auth: true }],
    ]);
    expect(
      heldVerdicts(['a.example', 'b.example', 'c.example', 'd.example', 'e.example'], proofs),
    ).toEqual(['ok', 'waiting', 'waiting', 'failed', 'waiting']);
  });
});

describe('coherence', () => {
  it('is per name and front', () => {
    expect(coherenceOf(['n1'], 'n1')).toBe('coherent');
    expect(coherenceOf(['n1'], 'n2')).toBe('off_network');
    expect(coherenceOf(undefined, 'n2')).toBe('unchecked');
    expect(coherenceOf(['n1'], undefined)).toBe('unchecked');
  });
  it('offers an off-network name through a front only once allowed', () => {
    expect(offeredThrough({ siteNetworks: ['n1'] }, 'n2')).toBe(false);
    expect(offeredThrough({ siteNetworks: ['n1'], offNetworkOk: true }, 'n2')).toBe(true);
    expect(offeredThrough({ siteNetworks: ['n1'] }, 'n1')).toBe(true);
    expect(offeredThrough({}, 'n2')).toBe(true);
    expect(offeredThrough({ siteNetworks: ['n1'] }, undefined)).toBe(true);
  });
  it("counts the fronts of a port on another network than the name's own site", () => {
    expect(frontsOffNetwork(['n1'], ['n1', 'n2', undefined, 'n3'])).toEqual({
      fronts: 4,
      offNetwork: 2,
    });
    expect(frontsOffNetwork(undefined, ['n2'])).toEqual({ fronts: 1, offNetwork: 0 });
    expect(frontsOffNetwork([], ['n2'])).toEqual({ fronts: 1, offNetwork: 1 });
    expect(frontsOffNetwork(['n1'], [])).toEqual({ fronts: 0, offNetwork: 0 });
  });
});

describe('guardOwed', () => {
  const at = (nodes: string[], edges: string[]) => ({ nodes, edges });

  it('owes only what the guard lacks, in any order', () => {
    expect(
      guardOwed(['192.0.2.1', '2001:db8::1'], at(['2001:db8::1'], ['192.0.2.1'])).missing,
    ).toEqual([]);
    expect(guardOwed(['192.0.2.1'], at(['192.0.2.1'], ['192.0.2.2', '192.0.2.2']))).toEqual({
      missing: ['192.0.2.2'],
      urgent: false,
    });
    expect(guardOwed([], at([], []))).toEqual({ missing: [], urgent: false });
  });

  it('owes nothing for an address that left', () => {
    expect(guardOwed(['192.0.2.1', '192.0.2.2'], at(['192.0.2.1'], []))).toEqual({
      missing: [],
      urgent: false,
    });
  });

  it("is urgent for a node's own address, also when an edge has it too", () => {
    expect(guardOwed(['192.0.2.1'], at(['192.0.2.9'], ['192.0.2.9']))).toEqual({
      missing: ['192.0.2.9'],
      urgent: true,
    });
  });
});

describe('addresses written another way', () => {
  const long = '2001:0DB8:0000:0000:0000:0000:0000:0001';

  it('is the same address in the guard, on an edge and in a DNS answer', () => {
    expect(guardOwed(['2001:db8::1'], { nodes: [long], edges: [long] })).toEqual({
      missing: [],
      urgent: false,
    });
    const owed = guardOwed([], { nodes: [], edges: [long] });
    expect(owed.missing).toEqual(['2001:db8::1']);
    const noon = { now: Date.UTC(2026, 0, 1, 12), hourUtc: 0 };
    expect(guardDue(owed, ['2001:db8::1'], noon)).toBe(true);
    expect(guardDue({ missing: ['2001:db8::1'], urgent: false }, [long], noon)).toBe(true);
  });
});

describe('guardBatches', () => {
  it('splits at the operation limit of one write', () => {
    const ids = Array.from({ length: MAX_PATCH_OPS + 1 }, (_, i) => i);
    expect(guardBatches(ids).map((b) => b.length)).toEqual([MAX_PATCH_OPS, 1]);
    expect(guardBatches(ids).flat()).toEqual(ids);
    expect(guardBatches([1, 2])).toEqual([[1, 2]]);
    expect(guardBatches([])).toEqual([]);
  });
});

describe('guardDue', () => {
  const noon = { now: Date.UTC(2026, 0, 1, 12, 30), hourUtc: 0 };
  const edge = { missing: ['192.0.2.2'], urgent: false };

  it("waits for the operator's hour with an edge's address", () => {
    expect(guardDue(edge, [], noon)).toBe(false);
    expect(guardDue(edge, [], { ...noon, hourUtc: 12 })).toBe(true);
    expect(guardDue(edge, [], { ...noon, hourUtc: 13 })).toBe(false);
  });

  it('never waits where a site it dials answers at the address, or for a node', () => {
    expect(guardDue(edge, ['198.51.100.1', '192.0.2.2'], noon)).toBe(true);
    expect(guardDue(edge, ['198.51.100.1'], noon)).toBe(false);
    expect(guardDue({ ...edge, urgent: true }, [], noon)).toBe(true);
  });

  it('writes nothing when nothing is missing, whatever the hour', () => {
    expect(guardDue({ missing: [], urgent: false }, ['192.0.2.2'], { ...noon, hourUtc: 12 })).toBe(
      false,
    );
  });
});
