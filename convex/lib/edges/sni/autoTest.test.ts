/**
 * FCP's own test of a send, its bounds (docs/edges.md "FCP's own test of a
 * send"): a round stops after `AUTO_MAX_FAILURES` tries that did not pass, and
 * FCP starts one more round by itself `edge.sni.autoTest.retryAfterHours`
 * after the round ended (0: never). `*.example` names only.
 */
import { describe, expect, test } from 'vitest';
import {
  AUTO_MAX_FAILURES,
  AUTO_RECEIPT_TTL_MS,
  AUTO_RETRY_MS,
  autoRetryDue,
  autoStoppedAt,
  autoTestDue,
  autoTestOf,
  type AutoReceipt,
} from './autoTest';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** A try that did not pass, settled `at` (the node refused the name). */
const failed = (at: number, o: Partial<AutoReceipt> = {}): AutoReceipt => ({
  state: 'failed',
  sni: 'new-1.example',
  issuedAt: at - 60_000,
  expiresAt: at - 60_000 + AUTO_RECEIPT_TTL_MS,
  check: { at, verdict: 'address_failed', code: null, engines: [] },
  ...o,
});
/** A round of tries that did not pass, the last one settled at `end`. */
const round = (end: number, o: Partial<AutoReceipt> = {}) =>
  Array.from({ length: AUTO_MAX_FAILURES }, (_, i) =>
    failed(end - (AUTO_MAX_FAILURES - 1 - i) * AUTO_RETRY_MS, o),
  );

describe('a round', () => {
  test('stops after the bounded tries; not due again by the ordinary wait', () => {
    const end = 10 * DAY;
    const rows = round(end);
    expect(autoTestOf(rows.slice(0, -1), end)?.state).toBe('failed');
    expect(autoTestOf(rows, end)).toMatchObject({ state: 'stopped', failures: AUTO_MAX_FAILURES });
    expect(autoTestDue(rows, end + 365 * DAY)).toBe(false);
  });

  test('it stopped when its newest try that counted settled; a lapsed run counts at its lapse', () => {
    const end = 10 * DAY;
    expect(autoStoppedAt(round(end), end)).toBe(end);
    const dead: AutoReceipt = {
      state: 'issued',
      sni: 'new-1.example',
      issuedAt: end + AUTO_RETRY_MS,
      expiresAt: end + AUTO_RETRY_MS + AUTO_RECEIPT_TTL_MS,
    };
    const rows = [...round(end).slice(1), dead];
    expect(autoStoppedAt(rows, end + DAY)).toBe(dead.expiresAt);
    // Set aside: none of it counts.
    expect(autoStoppedAt(round(end, { setAsideAt: end + 1 }), end + DAY)).toBe(0);
  });
});

describe('FCP tries again by itself', () => {
  const end = 10 * DAY;

  test('the view says when; off (0), it says nothing', () => {
    expect(autoTestOf(round(end), end, DAY)?.retryAt).toBe(end + DAY);
    expect(autoTestOf(round(end), end, 0)?.retryAt).toBeNull();
    expect(autoTestOf(round(end), end)?.retryAt).toBeNull();
    // Only a stopped round has a next one.
    expect(autoTestOf(round(end).slice(0, 2), end, DAY)?.retryAt).toBeNull();
  });

  test('due once the wait is over, never before, never with 0', () => {
    expect(autoRetryDue(round(end), end + DAY - 1, DAY)).toBe(false);
    expect(autoRetryDue(round(end), end + DAY, DAY)).toBe(true);
    expect(autoRetryDue(round(end), end + 365 * DAY, 0)).toBe(false);
  });

  test('not while a round is still going, nor after a pass', () => {
    expect(autoRetryDue(round(end).slice(0, 2), end + 2 * DAY, DAY)).toBe(false);
    const passed: AutoReceipt = {
      ...failed(end + HOUR),
      state: 'confirmed',
      check: { at: end + HOUR, verdict: 'passed', code: null, engines: [] },
    };
    expect(autoRetryDue([...round(end), passed], end + 2 * DAY, DAY)).toBe(false);
  });

  test('after a restart: the old round set aside, a test running, not due again', () => {
    const at = end + DAY;
    const restarted: AutoReceipt[] = [
      ...round(end, { setAsideAt: at }),
      {
        state: 'issued',
        sni: 'new-1.example',
        issuedAt: at,
        expiresAt: at + AUTO_RECEIPT_TTL_MS,
      },
    ];
    expect(autoTestOf(restarted, at + 1, DAY)?.state).toBe('testing');
    expect(autoRetryDue(restarted, at + 1, DAY)).toBe(false);
    expect(autoTestDue(restarted, at + 1)).toBe(false);
  });

  test('a person\'s "Test again" starts the wait over from where its round stops', () => {
    const pressed = end + 12 * HOUR;
    const second = pressed + (AUTO_MAX_FAILURES - 1) * AUTO_RETRY_MS;
    const rows = [...round(end, { setAsideAt: pressed }), ...round(second)];
    expect(autoRetryDue(rows, end + DAY, DAY)).toBe(false);
    expect(autoTestOf(rows, end + DAY, DAY)?.retryAt).toBe(second + DAY);
    expect(autoRetryDue(rows, second + DAY, DAY)).toBe(true);
  });
});
