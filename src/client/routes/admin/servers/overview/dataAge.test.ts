import { describe, expect, test } from 'vitest';
import { NODE_NUMBERS_UNKNOWN } from '@shared/contracts/servers';
import { observation, observationSummary, providerChecks } from './dataAge';

const now = Date.parse('2026-10-11T12:00:00Z');
const hours = 3600000;
const at = (age: number) => new Date(now - age * hours).toISOString();
const tree = (age: number | null, ok: boolean | null = true) => ({
  state: { observedAt: age === null ? null : at(age), attemptedAt: at(0), ok },
  nodes: [],
});

describe('Overview observations', () => {
  test('the oldest snapshot wins and the same data ages without a new request', () => {
    const current = observation('a', 'A', tree(0), false, true);
    const old = observation('b', 'B', tree(38), false, true);
    expect(observationSummary([current], now)).toEqual({
      oldest: now,
      partial: false,
      stale: false,
    });
    expect(observationSummary([current], now + 2 * hours).stale).toBe(true);
    expect(observationSummary([old, current], now)).toEqual({
      oldest: now - 38 * hours,
      partial: false,
      stale: true,
    });
  });
  test('a failed attempt or reload retains its dated snapshot. A cold miss contributes no time', () => {
    const cached = observation('a', 'A', tree(38, false), false, true);
    const reload = observation('a', 'A', tree(38), true, true);
    const cold = observation('b', 'B', undefined, true, false);
    const unread = observation('c', 'C', tree(null, null), false, true);
    expect([cached, reload, cold, unread].map((s) => s.problem)).toEqual([
      'failed',
      'reload',
      'reload',
      'unread',
    ]);
    for (const source of [cached, reload]) {
      expect(observationSummary([source, unread], now)).toEqual({
        oldest: now - 38 * hours,
        partial: true,
        stale: true,
      });
    }
    expect(observationSummary([cold, unread], now)).toEqual({
      oldest: 0,
      partial: true,
      stale: false,
    });
    expect(observation('x', 'X', tree(null), false, true).problem).toBe('unread');
  });
  test('older traffic and people readings count, but a provider check has its own clock', () => {
    const source = observation(
      'a',
      'A',
      {
        ...tree(0),
        nodes: [
          {
            isDisabled: false,
            numbers: {
              ...NODE_NUMBERS_UNKNOWN,
              statsAt: at(2),
              online: { now: 4, peak24h: null, peakAt: null, line: [] },
              trafficToday: { at: at(3), day: at(3).slice(0, 10), bytes: 10 },
            },
          },
        ],
      },
      false,
      true,
    );
    expect(source.statsAt).toBe(now - 2 * hours);
    expect(observationSummary([source], now).oldest).toBe(now - 3 * hours);
    expect(
      providerChecks([
        { enabled: true, lastTestOkAt: at(24) },
        { enabled: false, lastTestOkAt: at(48) },
        { enabled: true, lastTestOkAt: null },
      ]),
    ).toMatch(/provider check .*1 of 2 accounts/);
  });
});
