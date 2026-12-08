/**
 * The 24-hour check bars (lib/checkHistory.ts): half-hour slots, the mark
 * rule, summing series, and the window.
 */
import { describe, expect, test } from 'vitest';
import {
  CHECK_SLOTS,
  CHECK_SLOT_MS,
  appCheckMark,
  checkBars,
  countryHistory,
  firstShownSlot,
  foldCheck,
  probeVerdictMark,
  slotMark,
  slotOf,
  sumSlots,
  type CheckSlot,
} from './checkHistory';

const NOW = Date.UTC(2026, 11, 7, 12, 10); // 12:10 UTC, inside the 12:00 slot
const HOUR = 3_600_000;

describe('slotMark: the rule', () => {
  test('no result is none', () => {
    expect(slotMark({ ok: 0, warn: 0, bad: 0 })).toBe('none');
  });
  test('every result ok is ok', () => {
    expect(slotMark({ ok: 5, warn: 0, bad: 0 })).toBe('ok');
  });
  test('a minority of failures is a warning, not a block', () => {
    expect(slotMark({ ok: 3, warn: 0, bad: 1 })).toBe('warn');
    expect(slotMark({ ok: 4, warn: 1, bad: 0 })).toBe('warn');
  });
  test('half or more failed is bad', () => {
    expect(slotMark({ ok: 1, warn: 0, bad: 1 })).toBe('bad');
    expect(slotMark({ ok: 0, warn: 0, bad: 1 })).toBe('bad');
    expect(slotMark({ ok: 1, warn: 1, bad: 2 })).toBe('bad');
  });
  test('only partial results is a warning', () => {
    expect(slotMark({ ok: 0, warn: 2, bad: 0 })).toBe('warn');
  });
});

describe('foldCheck', () => {
  test('results in one half hour add to one slot', () => {
    let slots: CheckSlot[] = [];
    slots = foldCheck(slots, NOW - 60_000, 'ok', NOW);
    slots = foldCheck(slots, NOW, 'bad', NOW);
    expect(slots).toEqual([{ s: slotOf(NOW), ok: 1, warn: 0, bad: 1 }]);
  });

  test('slots that fell out of the window are dropped; a result older than it is ignored', () => {
    const old = { s: firstShownSlot(NOW) - 1, ok: 3, warn: 0, bad: 0 };
    const slots = foldCheck([old], NOW - 25 * HOUR, 'bad', NOW);
    expect(slots).toEqual([]);
  });

  test('a result from the future lands in the current slot', () => {
    const slots = foldCheck([], NOW + 5 * HOUR, 'warn', NOW);
    expect(slots).toEqual([{ s: slotOf(NOW), ok: 0, warn: 1, bad: 0 }]);
  });

  test('slots stay ordered oldest first', () => {
    let slots: CheckSlot[] = [];
    slots = foldCheck(slots, NOW, 'ok', NOW);
    slots = foldCheck(slots, NOW - 2 * HOUR, 'ok', NOW);
    expect(slots.map((x) => x.s)).toEqual([slotOf(NOW - 2 * HOUR), slotOf(NOW)]);
  });
});

describe('checkBars', () => {
  test('48 marks, oldest first, the current half hour last', () => {
    const slots: CheckSlot[] = [
      { s: slotOf(NOW), ok: 1, warn: 0, bad: 0 },
      { s: firstShownSlot(NOW), ok: 0, warn: 0, bad: 2 },
    ];
    const bars = checkBars(slots, NOW);
    expect(bars).toHaveLength(CHECK_SLOTS);
    expect(bars[0]).toBe('bad');
    expect(bars[CHECK_SLOTS - 1]).toBe('ok');
    expect(bars.slice(1, -1).every((m) => m === 'none')).toBe(true);
  });

  test('the window is exactly 24 hours of half hours', () => {
    expect(CHECK_SLOTS * CHECK_SLOT_MS).toBe(24 * HOUR);
    expect(slotOf(NOW) - firstShownSlot(NOW)).toBe(CHECK_SLOTS - 1);
  });
});

describe('sumSlots', () => {
  test('series add slot by slot, so a wider bar is exact', () => {
    const s = slotOf(NOW);
    const a: CheckSlot[] = [{ s, ok: 3, warn: 0, bad: 0 }];
    const b: CheckSlot[] = [
      { s, ok: 0, warn: 0, bad: 3 },
      { s: s - 1, ok: 1, warn: 0, bad: 0 },
    ];
    expect(sumSlots([a, b], NOW)).toEqual([
      { s: s - 1, ok: 1, warn: 0, bad: 0 },
      { s, ok: 3, warn: 0, bad: 3 },
    ]);
    // One address fine, the other blocked in the same half hour: bad by the rule.
    expect(checkBars(sumSlots([a, b], NOW), NOW).at(-1)).toBe('bad');
  });

  test('slots outside the window are left out', () => {
    const a: CheckSlot[] = [{ s: firstShownSlot(NOW) - 3, ok: 1, warn: 0, bad: 0 }];
    expect(sumSlots([a], NOW)).toEqual([]);
  });
});

describe('result marks', () => {
  test('probe verdicts', () => {
    expect(probeVerdictMark('reachable')).toBe('ok');
    expect(probeVerdictMark('mixed')).toBe('warn');
    expect(probeVerdictMark('unreachable')).toBe('bad');
    expect(probeVerdictMark('unknown')).toBeNull();
  });
  test('app check verdicts', () => {
    expect(appCheckMark('passed')).toBe('ok');
    expect(appCheckMark('passed_with_refusals')).toBe('warn');
    expect(appCheckMark('address_failed')).toBe('bad');
    expect(appCheckMark('egress_mismatch')).toBe('bad');
    expect(appCheckMark('node_unreachable')).toBe('bad');
  });
});

describe('countryHistory (the Countries tab)', () => {
  const now = NOW;
  const s = slotOf(NOW);
  const slot = (ok: number, bad: number, at = s): CheckSlot => ({ s: at, ok, warn: 0, bad });
  const probe = (
    targetRef: string,
    country: string,
    slots: CheckSlot[],
    kind: 'edge' | 'relay' = 'edge',
  ) => ({
    lane: 'probe' as const,
    targetKind: kind,
    targetRef,
    country,
    slots,
  });

  test('a country sums every address checked from there; one blocked of four reads as warn', () => {
    const h = countryHistory(
      [
        probe('e1', 'IR', [slot(0, 1)]),
        probe('e2', 'IR', [slot(1, 0)]),
        probe('e3', 'IR', [slot(1, 0)]),
        probe('e4', 'IR', [slot(1, 0)]),
        probe('e1', 'RU', [slot(1, 0)]),
      ],
      now,
    );
    expect(h.countries.map((c) => [c.country, c.bars.at(-1)])).toEqual([
      ['IR', 'warn'],
      ['RU', 'ok'],
    ]);
    expect(h.countries[0]!.bars).toHaveLength(CHECK_SLOTS);
    expect(h.from).toBe(new Date(firstShownSlot(now) * CHECK_SLOT_MS).toISOString());
  });

  test('an address sums its ports per country; app checks stand apart and never join a country', () => {
    const h = countryHistory(
      [
        probe('r1', 'IR', [slot(1, 0)], 'relay'),
        probe('r1', 'IR', [slot(0, 1)], 'relay'),
        { lane: 'app', targetKind: 'edge', targetRef: 'e1', slots: [slot(1, 0)] },
      ],
      now,
    );
    expect(h.targets).toEqual([
      {
        targetKind: 'relay',
        targetRef: 'r1',
        countries: [{ country: 'IR', bars: expect.any(Array) }],
      },
    ]);
    // ok + bad in one half hour: half bad -> bad.
    expect(h.targets[0]!.countries[0]!.bars.at(-1)).toBe('bad');
    expect(h.app.map((a) => [a.targetRef, a.bars.at(-1)])).toEqual([['e1', 'ok']]);
    expect(h.countries.map((c) => c.country)).toEqual(['IR']);
  });

  test('nothing in the window is left out, so a page hides the line', () => {
    const old = slot(1, 0, s - CHECK_SLOTS - 2);
    const h = countryHistory(
      [
        probe('e1', 'IR', [old]),
        { lane: 'app', targetKind: 'edge', targetRef: 'e1', slots: [old] },
      ],
      now,
      true,
    );
    expect(h.countries).toEqual([]);
    expect(h.targets).toEqual([]);
    expect(h.app).toEqual([]);
    expect(h.truncated).toBe(true);
  });
});
