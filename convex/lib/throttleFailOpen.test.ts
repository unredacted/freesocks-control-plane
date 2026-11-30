import { afterEach, describe, expect, test, vi } from 'vitest';
import { throttleFailOpen } from './throttleFailOpen';

describe('throttleFailOpen', () => {
  afterEach(() => vi.restoreAllMocks());

  test('passes the check result through, refusals included', async () => {
    const ok = { allowed: true, remaining: 3, retryAfterMs: 0 };
    const no = { allowed: false, remaining: 0, retryAfterMs: 900 };
    expect(await throttleFailOpen('x', async () => ok)).toBe(ok);
    expect(await throttleFailOpen('x', async () => no)).toBe(no);
  });

  test('a check that throws allows the request and logs the label only', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const res = await throttleFailOpen('subscription.fetch', async () => {
      throw new Error('Documents read from or written to the "rateLimits" table changed m97secret');
    });
    expect(res).toBeNull();
    const logged = warn.mock.calls.flat().join(' ');
    expect(logged).toContain('[subscription.fetch]');
    expect(logged).not.toContain('m97secret');
  });
});
