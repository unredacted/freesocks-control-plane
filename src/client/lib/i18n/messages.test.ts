/// <reference types="vite/client" />
/**
 * i18n catalog integrity (replaces the old hand-written catalogs.test.ts).
 * Paraglide shows the English for a missing translation (translations.test.ts
 * fails on one), so this just guards the contract between the
 * base catalog (messages/en.json) and the compiled output: every key resolves to
 * a callable message returning a non-empty string, and the dynamic `t()`-style
 * lookup by the original dotted id works (the shim relies on it).
 *
 * Requires the Paraglide output (gitignored) - `bun run test` compiles it first.
 */
import { describe, expect, test } from 'vitest';
import { m } from '../../../lib/paraglide/messages.js';
import en from '../../../../messages/en.json';

type MsgFn = (i?: Record<string, unknown>, o?: { locale?: string }) => string;
const messages = m as unknown as Record<string, MsgFn>;

// The inlang store is nested; flatten to the dotted message ids Paraglide exports.
function flattenKeys(obj: Record<string, unknown>, prefix = ''): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (!prefix && k === '$schema') continue;
    const full = prefix ? `${prefix}.${k}` : k;
    if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
      out.push(...flattenKeys(v as Record<string, unknown>, full));
    } else {
      out.push(full);
    }
  }
  return out;
}

/** The messages whose words change with a number (stored as an array of variants). */
function pluralKeys(obj: Record<string, unknown>): string[] {
  return flattenKeys(obj).filter((key) =>
    Array.isArray(key.split('.').reduce<unknown>((o, k) => (o as Record<string, unknown>)[k], obj)),
  );
}

// Covers every placeholder used across the catalog so interpolated messages
// render a non-empty string regardless of which params they read.
const SAMPLE = {
  count: 2,
  days: 1,
  devices: '1 device',
  months: 1,
  pct: 1,
  tier: 'Member',
  label: 'Outline',
  to: 'Outline',
  from: 'Xray',
  backend: 'Xray',
  suffix: 'abc123',
  filename: 'f.txt',
  amount: '1.2 GB',
  gb: 50,
  date: '2026-06-10',
  price: '$5',
  primary: '🇧🇷 via Example City',
  backup: '🌐 via CDN 1',
};

describe('paraglide messages', () => {
  test('every base-catalog key compiles to a callable, non-empty message', () => {
    const keys = flattenKeys(en as Record<string, unknown>);
    expect(keys.length).toBeGreaterThan(200);
    for (const key of keys) {
      const fn = messages[key];
      expect(typeof fn, `missing compiled message for "${key}"`).toBe('function');
      const out = fn!(SAMPLE, { locale: 'en' });
      expect(typeof out, `"${key}" did not return a string`).toBe('string');
      expect(out.length, `"${key}" returned empty`).toBeGreaterThan(0);
    }
  });

  test('plural messages render distinct one/other forms', () => {
    expect(messages['common.deviceCount']!({ count: 1 }, { locale: 'en' })).toBe('1 device');
    expect(messages['common.deviceCount']!({ count: 5 }, { locale: 'en' })).toContain('5');
  });

  // Russian and Arabic have more plural forms than English. A number whose form
  // a locale lacks renders the message id itself, so each locale needs either
  // every form or a catch-all (`countPlural=*`).
  test.each(['en', 'fa', 'ar', 'ru', 'zh'])('%s has words for every number', (locale) => {
    const plurals = pluralKeys(en as Record<string, unknown>);
    expect(plurals.length).toBeGreaterThan(0);
    for (const key of plurals) {
      for (let count = 0; count <= 111; count++) {
        const out = messages[key]!({ ...SAMPLE, count }, { locale });
        expect(out, `"${key}" for ${count} in ${locale}`).not.toBe(key);
        // Russian uses its singular form for 21, 31 and so on, so that form
        // can't have a typed-in "1".
        // Arabic has a word form that means exactly two.
        if (count > (locale === 'ar' ? 2 : 1))
          expect(out, `"${key}" for ${count} in ${locale}`).toContain(String(count));
      }
    }
  });

  test('a non-base locale resolves (translated or base fallback)', () => {
    const out = messages['nav.signIn']!({}, { locale: 'fa' });
    expect(typeof out).toBe('string');
    expect(out.length).toBeGreaterThan(0);
  });
});
