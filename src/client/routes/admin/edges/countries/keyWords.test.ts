/**
 * Keys by country in words: one country's count, the numbers no country owns,
 * and what the count is not. Plain words, no em-dashes, no key or member.
 */
import { describe, expect, test } from 'vitest';
import { KEYS_NOT_COUNTED, KEYS_SCOPE, KEYS_UNLISTED, keysCard, keysLine } from './keyWords';
import { splitLead } from '@client/lib/splitLead';

const NOW = Date.UTC(2026, 10, 10, 12);

describe("one country's keys", () => {
  test('says how many, and how each was set', () => {
    expect(keysLine({ answered: 1180, guessed: 32 }, true)).toBe(
      "1,212 keys are set to it: 1,180 by the member's own answer, 32 by FCP's guess.",
    );
    expect(keysLine({ answered: 3, guessed: 0 }, true)).toBe(
      "3 keys are set to it, by the member's own answer.",
    );
    expect(keysLine({ answered: 0, guessed: 1 }, true)).toBe("1 key is set to it, by FCP's guess.");
    expect(keysLine({ answered: 0, guessed: 0 }, true)).toBe('No key is set to it.');
    expect(keysLine({ answered: 2, guessed: 1 }, true, 'this country')).toBe(
      "3 keys are set to this country: 2 by the member's own answer, 1 by FCP's guess.",
    );
  });

  test('says nothing before the first count: zero would read as "nobody"', () => {
    expect(keysLine({ answered: 0, guessed: 0 }, false)).toBeNull();
  });
});

describe('the numbers no country owns', () => {
  const totals = {
    counted: true,
    countedAt: NOW - 3 * 3_600_000,
    optOut: 40,
    neither: 20150,
    otherGuessed: 0,
  };

  test('three tiles and one lead line; the rest goes behind More', () => {
    const card = keysCard(totals, NOW);
    expect(card.stats).toEqual([
      { label: 'Opted out', value: 40, sub: 'chose no country' },
      { label: 'No answer or guess', value: 20150, sub: 'counted daily, last 3 h ago' },
      { label: 'Guessed elsewhere', value: 0, sub: 'not on this list' },
    ]);
    const { lead, rest } = splitLead(card.text);
    expect(lead).toBe(
      "Keys no country on the list holds; each country's own count is on its page.",
    );
    expect(rest).toMatch(/^Opted out: the member chose not to give a country\./);
    expect(rest.endsWith(KEYS_SCOPE)).toBe(true);
    expect(KEYS_SCOPE).toMatch(/privacy mode carries no country/);
    expect(KEYS_SCOPE).toMatch(/never answered and was never guessed is counted for no country/);
  });

  test('before the first count: dashes, never 0, and the lead says so', () => {
    const card = keysCard(
      { counted: false, countedAt: null, optOut: 0, neither: 0, otherGuessed: 0 },
      NOW,
    );
    expect(card.stats.map((t) => t.value)).toEqual([null, null, null]);
    expect(splitLead(card.text).lead).toBe('Keys by country are not counted yet.');
    expect(card.text.endsWith(KEYS_SCOPE)).toBe(true);
    expect(KEYS_NOT_COUNTED).toBe(
      'Keys by country are not counted yet. The first count runs a few minutes after an update.',
    );
    expect(KEYS_UNLISTED).toBe(
      'Keys are counted per country only for countries on the censored-country list.',
    );
  });

  test('plain words: no em-dash, no code, nothing about a member or a key by name', () => {
    for (const line of [
      keysCard(totals, NOW).text,
      ...keysCard(totals, NOW).stats.map((t) => `${t.label} ${t.sub ?? ''}`),
      keysLine({ answered: 5, guessed: 5 }, true)!,
    ])
      expect(line).not.toMatch(/—|sniRegion|regionSeen|support ID|ZZ|protected/);
  });
});
