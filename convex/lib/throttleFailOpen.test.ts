import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { RATE_LIMIT_DEFAULTS } from './rateLimitPolicy';
import { FAIL_OPEN_POLICIES, throttleFailOpen } from './throttleFailOpen';

describe('throttleFailOpen', () => {
  afterEach(() => vi.restoreAllMocks());

  test('passes the check result through, refusals included', async () => {
    const ok = { allowed: true, remaining: 3, retryAfterMs: 0 };
    const no = { allowed: false, remaining: 0, retryAfterMs: 900 };
    expect(await throttleFailOpen('account.read', async () => ok)).toBe(ok);
    expect(await throttleFailOpen('account.read', async () => no)).toBe(no);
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

describe('which limits fail open', () => {
  const http = readFileSync(fileURLToPath(new URL('../http.ts', import.meta.url)), 'utf8');

  test('every listed policy is a real policy', () => {
    for (const key of FAIL_OPEN_POLICIES) expect(Object.keys(RATE_LIMIT_DEFAULTS)).toContain(key);
  });

  test('each listed policy is enforced in http.ts only through throttleFailOpen', () => {
    for (const key of FAIL_OPEN_POLICIES) {
      const needle = `policyKey: '${key}',`;
      const sites: number[] = [];
      for (let i = http.indexOf(needle); i >= 0; i = http.indexOf(needle, i + 1)) sites.push(i);
      expect(sites.length, key).toBeGreaterThan(0);
      for (const at of sites) {
        // The enforce call opens at most a few lines above its policyKey.
        const before = http.slice(Math.max(0, at - 200), at);
        expect(before, key).toContain(`throttleFailOpen('${key}'`);
      }
    }
  });

  test('no other policy is wrapped', () => {
    const wrapped = [...http.matchAll(/throttleFailOpen\('([^']+)'/g)].map((m) => m[1]);
    for (const key of wrapped) expect(FAIL_OPEN_POLICIES as readonly string[]).toContain(key);
  });
});
