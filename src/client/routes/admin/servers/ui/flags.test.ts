import { describe, expect, test } from 'vitest';
import { FLAG_CODES, flagSvg, normalizeCountry, realCountry } from './flags';

describe('flags', () => {
  test('codes are read as upper-case alpha-2, with the usual aliases', () => {
    expect(normalizeCountry(' ir ')).toBe('IR');
    expect(normalizeCountry('UK')).toBe('GB');
    expect(normalizeCountry('IRN')).toBeNull();
    expect(normalizeCountry('')).toBeNull();
    expect(normalizeCountry(null)).toBeNull();
    expect(normalizeCountry('1A')).toBeNull();
  });

  test("the backend's unknown country (XX) and empty codes are no country at all", () => {
    expect(realCountry('XX')).toBeNull();
    expect(realCountry(' xx ')).toBeNull();
    expect(realCountry('')).toBeNull();
    expect(realCountry(null)).toBeNull();
    expect(realCountry(undefined)).toBeNull();
    expect(realCountry('USA')).toBeNull();
    expect(realCountry('nl')).toBe('NL');
    expect(realCountry('uk')).toBe('GB');
    // A real code with no drawn flag is still a country (Flag draws its letters).
    expect(realCountry('ZZ')).toBe('ZZ');
  });

  test('every censored country FCP checks from has a drawn flag', () => {
    for (const c of ['IR', 'RU', 'CN', 'TR', 'BY', 'TM', 'MM', 'VN', 'PK', 'EG']) {
      expect(flagSvg(c), c).toContain('<');
    }
  });

  test('an unknown or malformed code has no flag (Flag draws its letters instead)', () => {
    expect(flagSvg('ZZ')).toBeNull();
    expect(flagSvg('XK')).toBeNull();
    expect(flagSvg('nope')).toBeNull();
    expect(flagSvg(undefined)).toBeNull();
  });

  test('every flag is fixed markup in its 30 x 20 box: no script, no outside reference', () => {
    expect(FLAG_CODES.length).toBeGreaterThan(60);
    for (const c of FLAG_CODES) {
      const svg = flagSvg(c)!;
      expect(svg, c).not.toMatch(/<script|on[a-z]+=|href|url\(/i);
      expect(svg, c).toMatch(/^<(rect|path|polygon|circle|svg)/);
    }
  });
});
