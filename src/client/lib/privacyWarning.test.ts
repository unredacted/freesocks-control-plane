import { describe, expect, test } from 'vitest';
import { isPrivacyMode, privacyWarningCountry } from './privacyWarning';

const view = (over: { choice?: string | null; guess?: string } = {}) => ({
  choice: over.choice ?? null,
  guess: over.guess ? { country: over.guess } : null,
  options: ['IR', 'CN'],
});
const abroad = { geoCountry: 'US', geoCountryCensored: false };

describe('privacyWarningCountry', () => {
  test("the member's word comes first", () => {
    expect(privacyWarningCountry({ answer: 'IR', ...abroad })).toBe('IR');
    expect(privacyWarningCountry({ view: view({ choice: 'CN', guess: 'IR' }), ...abroad })).toBe(
      'CN',
    );
    // "Somewhere else", even where this request comes from a listed country.
    const here = { geoCountry: 'IR', geoCountryCensored: true };
    expect(privacyWarningCountry({ answer: 'ZZ', ...here })).toBeNull();
    expect(
      privacyWarningCountry({ view: view({ choice: 'ZZ', guess: 'IR' }), ...here }),
    ).toBeNull();
    // A stored answer whose country has left the list.
    expect(privacyWarningCountry({ view: view({ choice: 'TR' }), ...here })).toBeNull();
  });

  test('then the guess, which outlives a VPN abroad, then this request', () => {
    expect(privacyWarningCountry({ view: view({ guess: 'IR' }), ...abroad })).toBe('IR');
    expect(
      privacyWarningCountry({
        view: view({ guess: 'US' }),
        geoCountry: 'CN',
        geoCountryCensored: true,
      }),
    ).toBe('CN');
    expect(privacyWarningCountry({ geoCountry: 'CN', geoCountryCensored: true })).toBe('CN');
  });

  test('no known censored country, no warning', () => {
    expect(privacyWarningCountry({ view: view(), ...abroad })).toBeNull();
    expect(privacyWarningCountry({ geoCountry: 'IR' })).toBeNull();
    expect(privacyWarningCountry({})).toBeNull();
  });
});

test('a Privacy mode is told by its family, not by its raw configuration', () => {
  expect(isPrivacyMode({ family: 'privacy' })).toBe(true);
  expect(isPrivacyMode({ family: 'freedom' })).toBe(false);
  expect(isPrivacyMode(undefined)).toBe(false);
});
