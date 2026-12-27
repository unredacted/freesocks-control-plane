import { describe, expect, test } from 'vitest';
import { cleanCountryCodes, missingFromStore } from './appStores';

describe('App Store countries', () => {
  test('codes are upper-cased, deduped and sorted; anything else is refused', () => {
    expect(cleanCountryCodes([' ru', 'CN', 'ru', ''])).toEqual(['CN', 'RU']);
    expect(cleanCountryCodes([])).toEqual([]);
    expect(cleanCountryCodes(['Russia'])).toBeNull();
  });

  test('only an iPhone in a listed, known country lacks the app', () => {
    const app = { appStoreMissing: ['RU'] };
    expect(missingFromStore(app, 'ios', 'RU')).toBe(true);
    expect(missingFromStore(app, 'ios', 'TR')).toBe(false);
    expect(missingFromStore(app, 'ios', null)).toBe(false);
    expect(missingFromStore(app, 'android', 'RU')).toBe(false);
    expect(missingFromStore({}, 'ios', 'RU')).toBe(false);
  });
});
