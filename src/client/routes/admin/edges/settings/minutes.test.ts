import { describe, expect, test } from 'vitest';
import { fromHours, hoursBounds, inHours, minutesWords, toHours } from './minutes';

describe('long minutes read as hours', () => {
  test('120 minutes and more are hours, less stay minutes', () => {
    expect(inHours(119)).toBe(false);
    expect(inHours(120)).toBe(true);
    expect(inHours(Number.NaN)).toBe(false);
    expect(minutesWords(45)).toBe('45 min');
    expect(minutesWords(1440)).toBe('24 h');
    expect(minutesWords(150)).toBe('2.5 h');
  });

  test('hours go back to the same whole minutes', () => {
    for (const m of [120, 125, 150, 1440, 2879, 10080]) expect(fromHours(toHours(m))).toBe(m);
    expect(fromHours(1.5)).toBe(90);
  });

  test('hour bounds stay inside the minute range', () => {
    expect(hoursBounds({ min: 0, max: 10080 })).toEqual({ min: 0, max: 168 });
    const b = hoursBounds({ min: 1, max: 1441 });
    expect(fromHours(b.min)).toBeGreaterThanOrEqual(1);
    expect(fromHours(b.max)).toBeLessThanOrEqual(1441);
  });
});
