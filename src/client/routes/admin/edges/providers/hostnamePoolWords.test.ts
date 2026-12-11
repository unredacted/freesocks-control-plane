import { describe, expect, it } from 'vitest';
import {
  POOL_STATE_WORDS,
  parsePoolText,
  poolSummary,
  poolTextOf,
  poolTextProblem,
} from './hostnamePoolWords';

describe('hostname pool words', () => {
  it('counts what is left', () => {
    expect(poolSummary([])).toBe('No hostname listed');
    expect(
      poolSummary([
        { hostname: 'a.example.org', state: 'free' },
        { hostname: 'b.example.org', state: 'taken' },
        { hostname: 'c.example.net', state: 'other_zone' },
      ]),
    ).toBe('1 of 3 left');
  });

  it('reads names separated by commas, spaces or lines, once each, in order', () => {
    expect(parsePoolText(' B.example.org,\na.example.org.  b.example.org ; ')).toEqual([
      'b.example.org',
      'a.example.org',
    ]);
    expect(parsePoolText('')).toEqual([]);
  });

  it('shows the list one name a line', () => {
    expect(
      poolTextOf([
        { hostname: 'a.example.org', state: 'free' },
        { hostname: 'b.example.org', state: 'taken' },
      ]),
    ).toBe('a.example.org\nb.example.org');
  });

  it('refuses what is not a hostname under a zone', () => {
    expect(poolTextProblem('a.example.org b.example.org')).toBeNull();
    expect(poolTextProblem('example.org')).toMatch(/example\.org/);
    expect(poolTextProblem('*.example.org')).toMatch(/\*\.example\.org/);
    expect(poolTextProblem('')).toBeNull();
  });

  it('has words for every state, without an em-dash', () => {
    for (const w of Object.values(POOL_STATE_WORDS)) {
      expect(w.label.length).toBeGreaterThan(0);
      expect(`${w.label}${w.hint}`).not.toContain('—');
    }
  });
});
