import { afterEach, expect, test } from 'vitest';
import en from '../../../messages/en.json';
import { BUILT_IN_TIER_TEXT } from '../../shared/builtInTiers';
import { setLocale } from './i18n/index.svelte';
import { tierSentence, tierText } from './tierCopy';

afterEach(() => setLocale('en'));

test('a built-in plan text is translated, and its English is the stored one', () => {
  expect(en.tiers.builtIn).toEqual(BUILT_IN_TIER_TEXT);
  for (const text of Object.values(BUILT_IN_TIER_TEXT)) {
    setLocale('en');
    expect(tierText(text)).toBe(text);
    setLocale('zh');
    expect(tierText(text)).toMatch(/\p{sc=Han}/u);
  }
});

test('what an admin typed shows as typed', () => {
  setLocale('zh');
  expect(tierText('Supporter plan')).toBe('Supporter plan');
});

test('inside a paragraph, a plan text ends like a sentence', () => {
  expect(tierSentence(BUILT_IN_TIER_TEXT.memberBody)).toMatch(/supporters\.$/);
  expect(tierSentence('For supporters!')).toBe('For supporters!');
  setLocale('zh');
  expect(tierSentence(BUILT_IN_TIER_TEXT.memberBody)).toMatch(/\p{sc=Han}\u3002$/u);
});
