/**
 * A transport's allowlist and an operator's preferred names (docs/edges.md
 * "Names for the member's country"): retained names stay first, preferred
 * names take the free slots first, and when none is free a few names that
 * are neither preferred nor proven are named to drain.
 */
import { describe, expect, test } from 'vitest';
import { planAllowlist, type FamilyNameLike } from './family';
import { bestRanks, DISPLACE_PER_ROLLOUT } from './preferences';

const fam = (n: number, over: Partial<FamilyNameLike> = {}): FamilyNameLike[] =>
  Array.from({ length: n }, (_, i) => ({
    name: `n${i}.example`,
    seq: i + 1,
    status: 'active',
    qualified: true,
    ...over,
  }));

describe('free slots', () => {
  test('preferred names go first, best rank first; the rest in seq order', () => {
    const plan = planAllowlist(fam(6), ['legacy.example'], {
      max: 4,
      headroom: 0,
      preferred: new Map([
        ['n5.example', 1],
        ['n3.example', 2],
      ]),
    });
    expect(plan.names).toEqual(['legacy.example', 'n5.example', 'n3.example', 'n0.example']);
    expect(plan.waiting).toEqual([]);
    expect(plan.displace).toEqual([]);
  });

  test('without preferences the plan is what it always was', () => {
    const plan = planAllowlist(fam(5), ['legacy.example'], { max: 3, headroom: 0 });
    expect(plan).toEqual({
      names: ['legacy.example', 'n0.example', 'n1.example'],
      overflow: 3,
      familyBudget: 2,
      waiting: [],
      displace: [],
    });
  });

  test('the best rank in any country counts', () => {
    expect(
      bestRanks([
        { name: 'a', rank: 4 },
        { name: 'a', rank: 2 },
        { name: 'b', rank: 9 },
      ]),
    ).toEqual(
      new Map([
        ['a', 2],
        ['b', 9],
      ]),
    );
  });
});

describe('waiting for room', () => {
  // Full: four names handed out, none free.
  const family = fam(8);
  const retained = ['n0.example', 'n1.example', 'n2.example', 'n3.example'];
  const handedOut = new Map([
    ['n0.example', 3],
    ['n1.example', 1],
    ['n2.example', 1],
    ['n3.example', 2],
  ]);

  test('retained names are never pushed out; the preferred ones wait', () => {
    const plan = planAllowlist(family, retained, {
      max: 4,
      headroom: 0,
      preferred: new Map([
        ['n6.example', 1],
        ['n7.example', 2],
      ]),
      handedOut,
    });
    expect(plan.names).toEqual(retained);
    expect(plan.waiting).toEqual(['n6.example', 'n7.example']);
    // Fewest listeners first, then the newest.
    expect(plan.displace).toEqual(['n2.example', 'n1.example']);
  });

  test('never a preferred, proven, or address-only name; at most the cap', () => {
    const preferred = new Map<string, number>([['n1.example', 1]]);
    for (let i = 4; i < 8; i++) preferred.set(`n${i}.example`, i);
    const plan = planAllowlist(family, retained, {
      max: 4,
      headroom: 0,
      preferred,
      proven: new Set(['n2.example']),
      // n3 is held only by an address: nothing hands it out.
      handedOut: new Map([
        ['n0.example', 3],
        ['n1.example', 1],
        ['n2.example', 1],
      ]),
      displaceMax: 8,
    });
    expect(plan.waiting).toHaveLength(4);
    expect(plan.displace).toEqual(['n0.example']);
  });

  test('the cap holds, and names already draining count towards the wait', () => {
    const big = fam(40);
    const kept = big.slice(0, 20).map((n) => n.name);
    const preferred = new Map(big.slice(20).map((n, i) => [n.name, i + 1]));
    const counts = new Map(kept.map((n) => [n, 1]));
    const plan = planAllowlist(big, kept, { max: 20, headroom: 0, preferred, handedOut: counts });
    expect(plan.waiting).toHaveLength(20);
    expect(plan.displace).toHaveLength(DISPLACE_PER_ROLLOUT);
    // Five are draining already, so seven waiting names need two more.
    const draining = big.map((n, i) => (i >= 15 && i < 20 ? { ...n, displaced: true } : n));
    // Draining: marked, and no listener hands them out any more.
    const left = new Map(
      [...counts].filter(([n]) => !draining.find((d) => d.name === n)?.displaced),
    );
    const again = planAllowlist(draining, kept, {
      max: 20,
      headroom: 0,
      preferred: new Map([...preferred].slice(0, 7)),
      handedOut: left,
    });
    expect(again.waiting).toHaveLength(7);
    expect(again.displace).toHaveLength(2);
    expect(again.displace.every((n) => !draining.find((d) => d.name === n)?.displaced)).toBe(true);
  });

  test('a marked name a listener still hands out does not count as freeing; it is named again, first', () => {
    const marked = family.map((n) => (n.name === 'n0.example' ? { ...n, displaced: true } : n));
    const plan = planAllowlist(marked, retained, {
      max: 4,
      headroom: 0,
      preferred: new Map([['n6.example', 1]]),
      handedOut,
    });
    expect(plan.waiting).toEqual(['n6.example']);
    expect(plan.displace).toEqual(['n0.example']);
    // Once no listener hands it out, it is draining: nothing more to name.
    const draining = planAllowlist(marked, retained, {
      max: 4,
      headroom: 0,
      preferred: new Map([['n6.example', 1]]),
      handedOut: new Map([...handedOut].filter(([n]) => n !== 'n0.example')),
    });
    expect(draining.displace).toEqual([]);
  });

  test('a displaced name whose drain ended leaves; a preferred one takes its slot', () => {
    const after = family.map((n) => (n.name === 'n2.example' ? { ...n, displaced: true } : n));
    const plan = planAllowlist(after, ['n0.example', 'n1.example', 'n3.example'], {
      max: 4,
      headroom: 0,
      preferred: new Map([['n6.example', 1]]),
      handedOut,
    });
    expect(plan.names).toEqual(['n0.example', 'n1.example', 'n3.example', 'n6.example']);
    expect(plan.waiting).toEqual([]);
    expect(plan.displace).toEqual([]);
  });
});
