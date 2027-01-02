import { afterEach, describe, expect, test } from 'vitest';
import { ApiCallError } from './api';
import { apiErrorMessage } from './errors';
import { setLocale, t } from './i18n/index.svelte';

const fail = (code: string, status = 400) =>
  new ApiCallError(status, { error: { code, message: 'Words from the server' } });

afterEach(() => {
  setLocale('en');
  window.history.replaceState(null, '', '/');
});

describe('a server error with no text of its own', () => {
  test("shows the server's words on an English page", () => {
    expect(apiErrorMessage(fail('new.code'))).toBe('Words from the server');
  });

  test('shows the general message in any other language', () => {
    for (const locale of ['fa', 'ar', 'ru', 'zh'] as const) {
      setLocale(locale);
      expect(apiErrorMessage(fail('new.code'))).toBe(t('error.generic'));
      expect(apiErrorMessage(fail('new.code'))).not.toMatch(/server/);
    }
  });

  test("keeps the server's words in the admin console, which is English only", () => {
    setLocale('zh');
    window.history.replaceState(null, '', '/admin/settings');
    expect(apiErrorMessage(fail('new.code'))).toBe('Words from the server');
  });
});

test('a daily limit is not called a one-minute wait', () => {
  expect(apiErrorMessage(fail('freetier.cap_reached', 429))).toBe(t('error.freeCapReached'));
  expect(apiErrorMessage(fail('rate_limit.exceeded', 429))).toBe(t('error.rateLimited'));
});
