import { describe, expect, test } from 'vitest';
import type { SniPreferenceView } from '../../../../../../shared/contracts/sniPreferences';
import { bandsOf, preferenceBand, sampleTieWords, tieGroups, tieWords, usableOn } from './ties';

describe('preferenceBand', () => {
  test('bands of spread, as the server counts them', () => {
    expect([1, 2, 3, 4, 6, 7].map((p) => preferenceBand(p, 3))).toEqual([0, 0, 0, 1, 1, 2]);
    expect([1, 2].map((p) => preferenceBand(p, 1))).toEqual([0, 1]);
    expect(preferenceBand(0, 0)).toBe(0);
  });
});

describe('tieGroups', () => {
  test('one group at the first row of each band with two or more rows', () => {
    expect(tieGroups([1, 2, 3, 4, 5, 6, 7], 3)).toEqual([
      { from: 1, to: 3, size: 3, band: 0 },
      null,
      null,
      { from: 4, to: 6, size: 3, band: 1 },
      null,
      null,
      null,
    ]);
  });
  test('a filtered order groups only the rows shown', () => {
    expect(tieGroups([2, 3, 5], 3)).toEqual([{ from: 2, to: 3, size: 2, band: 0 }, null, null]);
  });
  test('no ties when each place has its own priority', () => {
    expect(tieGroups([1, 2, 3], 1)).toEqual([null, null, null]);
    expect(bandsOf([1, 2], 1)).toEqual([null, null]);
    expect(bandsOf([1, null, 4], 3)).toEqual([0, null, 1]);
  });
});

test('tieWords', () => {
  expect(tieWords({ from: 1, to: 3, size: 3 })).toBe(
    'Places 1 to 3 take turns. Each member gets them in their own order.',
  );
  expect(tieWords({ from: 4, to: 5, size: 2 })).toBe(
    'Places 4 and 5 take turns. Each member gets them in their own order.',
  );
});

describe('sampleTieWords', () => {
  const order = (
    country: string,
    names: Array<[string, SniPreferenceView['names'][number]['state']?]>,
    spread = 3,
  ): SniPreferenceView => ({
    country,
    spread,
    names: names.map(([name, state = 'active'], i) => ({ name, rank: i + 1, state })),
  });
  const ir = order('IR', [['a.example'], ['b.example'], ['c.example'], ['d.example']]);
  const ALL = new Set([
    'a.example',
    'b.example',
    'c.example',
    'd.example',
    'x.example',
    'y.example',
  ]);

  test('first pick is not the first of the order: says why', () => {
    expect(sampleTieWords('b.example', [ir], ALL)).toBe(
      'Tied: b.example shares one priority with a.example and c.example. That is why it comes before a.example, first in the order. Each member gets tied SNIs in their own order.',
    );
  });
  test('first pick is the first of the order: another member may differ', () => {
    expect(sampleTieWords('a.example', [ir], ALL)).toBe(
      'Tied: a.example shares one priority with b.example and c.example. Another member may get b.example or c.example first.',
    );
  });
  test('names not handed out do not count as tied', () => {
    const o = order('IR', [
      ['a.example'],
      ['b.example', 'blocked_there'],
      ['c.example', 'unusable'],
    ]);
    expect(sampleTieWords('a.example', [o], ALL)).toBeNull();
  });
  test('alone in its band, or in no order: nothing to say', () => {
    expect(sampleTieWords('d.example', [ir], ALL)).toBeNull();
    expect(sampleTieWords('x.example', [ir], ALL)).toBeNull();
    expect(
      sampleTieWords('a.example', [order('IR', [['a.example'], ['b.example']], 1)], ALL),
    ).toBeNull();
  });
  test('only names this port can hand out tie with it', () => {
    // a.example is in use, but on another transport: not a choice here.
    expect(sampleTieWords('b.example', [ir], new Set(['b.example', 'c.example']))).toBe(
      'Tied: b.example shares one priority with c.example. Another member may get c.example first.',
    );
    expect(sampleTieWords('b.example', [ir], new Set(['b.example']))).toBeNull();
  });

  test('a port can hand out what it handed and what it lists as also eligible', () => {
    expect(
      [
        ...usableOn({
          handed: ['a.example'],
          notHanded: [
            { name: 'b.example', reason: 'outside_slots' },
            { name: 'c.example', reason: 'blocked' },
          ],
        }),
      ].sort(),
    ).toEqual(['a.example', 'b.example']);
  });

  test('falls back to Everywhere when the country does not rank it', () => {
    const all = order('*', [['x.example'], ['y.example']]);
    expect(sampleTieWords('y.example', [ir, all], ALL)).toContain('first in the order');
  });
});
