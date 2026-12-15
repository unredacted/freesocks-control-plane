import { describe, expect, test } from 'vitest';
import { AttentionItem } from '../../shared/contracts/edges';
import { foldAttention } from './attentionFold';

const item = (o: Partial<AttentionItem> & Pick<AttentionItem, 'id' | 'kind'>): AttentionItem =>
  AttentionItem.parse({
    severity: 'warning',
    relaySlug: 'n1',
    relayId: 'r1',
    action: 'open_relay',
    ...o,
  });

describe('foldAttention', () => {
  test('a billed idle address folds into the stuck addresses of its node', () => {
    const stuck1 = item({ id: 'needs_operator:e1', kind: 'needs_operator', edgeId: 'e1' });
    const stuck2 = item({ id: 'needs_operator:e2', kind: 'needs_operator', edgeId: 'e2' });
    const idle = item({ id: 'billable_idle:r1', kind: 'billable_idle', code: 'needs_operator' });
    const out = foldAttention([stuck1, stuck2, idle]);
    expect(out.map((i) => i.id)).toEqual(['needs_operator:e1', 'needs_operator:e2']);
    expect(out[0]!.facts).toMatchObject({ billed: true, folded: ['billable_idle:r1'] });
    expect(out[1]!.facts.billed).toBe(true);
  });

  test('a frozen node keeps its billed row (nothing to fold into)', () => {
    const idle = item({ id: 'billable_idle:r1', kind: 'billable_idle', code: 'quarantine' });
    const stuck = item({ id: 'needs_operator:e1', kind: 'needs_operator', edgeId: 'e1' });
    expect(foldAttention([stuck, idle]).map((i) => i.id)).toEqual([
      'needs_operator:e1',
      'billable_idle:r1',
    ]);
  });

  test('another node is never folded in', () => {
    const stuck = item({ id: 'needs_operator:e1', kind: 'needs_operator', edgeId: 'e1' });
    const idle = item({
      id: 'billable_idle:r2',
      kind: 'billable_idle',
      code: 'needs_operator',
      relayId: 'r2',
    });
    expect(foldAttention([stuck, idle])).toHaveLength(2);
  });

  test('an unreachable address folds into the suspicion that names it', () => {
    const block = item({
      id: 'block_suspected:r1',
      kind: 'block_suspected',
      edgeId: 'e1',
      action: 'rotate',
    });
    const there = item({
      id: 'edge_unreachable:e1',
      kind: 'edge_unreachable',
      edgeId: 'e1',
      facts: { countries: ['CN', 'IR'], domainBlockedIn: ['IR'] },
    });
    const elsewhere = item({
      id: 'edge_unreachable:e2',
      kind: 'edge_unreachable',
      edgeId: 'e2',
      facts: { countries: ['RU'] },
    });
    const out = foldAttention([block, there, elsewhere]);
    expect(out.map((i) => i.id)).toEqual(['block_suspected:r1', 'edge_unreachable:e2']);
    expect(out[0]!.facts.unreachableIn).toEqual(['CN', 'IR']);
    // Whether the whole domain is blocked stays on the row.
    expect(out[0]!.facts.domainBlockedIn).toEqual(['IR']);
    expect(out[0]!.facts.nameBlockedIn).toBeUndefined();
  });

  test('a suspicion naming no address folds only a lone unreachable one', () => {
    const block = item({ id: 'block_suspected:r1', kind: 'block_suspected' });
    const one = item({
      id: 'edge_unreachable:e1',
      kind: 'edge_unreachable',
      edgeId: 'e1',
      facts: { countries: ['CN'] },
    });
    const two = item({ id: 'edge_unreachable:e2', kind: 'edge_unreachable', edgeId: 'e2' });
    expect(foldAttention([block, one]).map((i) => i.id)).toEqual(['block_suspected:r1']);
    expect(foldAttention([block, one, two])).toHaveLength(3);
  });

  test('untouched items come back as the same objects, in order', () => {
    const a = item({ id: 'quarantine:r1', kind: 'quarantine' });
    const b = item({ id: 'pool_below_desired:r1', kind: 'pool_below_desired' });
    const out = foldAttention([a, b]);
    expect(out[0]).toBe(a);
    expect(out[1]).toBe(b);
  });
});
