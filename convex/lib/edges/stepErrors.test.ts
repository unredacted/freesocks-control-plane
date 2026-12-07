import { ConvexError } from 'convex/values';
import { describe, expect, test } from 'vitest';
import {
  TRANSIENT_STEP_RETRIES,
  isTransientStepError,
  transientRetryDelayMs,
  transientStepClass,
} from './stepErrors';

const OCC = new Error(
  'Documents read from or written to the "probeRuns" table changed while this mutation was being run and on every subsequent retry.',
);

describe('isTransientStepError', () => {
  test('a write conflict Convex gave up on is retried', () => {
    expect(isTransientStepError(OCC)).toBe(true);
    expect(transientStepClass(OCC)).toBe('write_conflict');
  });

  test('a temporary system error is retried', () => {
    for (const m of ['Transient error while executing', 'System error', 'request timed out'])
      expect(isTransientStepError(new Error(m))).toBe(true);
    expect(transientStepClass(new Error('System error'))).toBe('system_error');
  });

  test('a refusal FCP raised on purpose ends the step, whatever it says', () => {
    expect(
      isTransientStepError(
        new ConvexError({
          code: 'edge.busy',
          message: 'changed while this mutation was being run',
        }),
      ),
    ).toBe(false);
    expect(isTransientStepError(new ConvexError('timeout'))).toBe(false);
  });

  test('a plain bug is not retried', () => {
    expect(
      isTransientStepError(new TypeError("Cannot read properties of undefined (reading 'x')")),
    ).toBe(false);
    expect(isTransientStepError(undefined)).toBe(false);
  });
});

describe('transientRetryDelayMs', () => {
  test('doubles from 5 s and stops at 2 min', () => {
    expect([1, 2, 3, 4, 5, 6, 7].map(transientRetryDelayMs)).toEqual([
      5_000, 10_000, 20_000, 40_000, 80_000, 120_000, 120_000,
    ]);
    expect(transientRetryDelayMs(0)).toBe(5_000);
  });

  test('every retry together stays under five minutes', () => {
    let total = 0;
    for (let n = 1; n <= TRANSIENT_STEP_RETRIES; n++) total += transientRetryDelayMs(n);
    expect(total).toBeLessThan(5 * 60_000);
  });
});
