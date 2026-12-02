import { describe, expect, test } from 'vitest';
import en from '../../messages/en.json';
import {
  CLIENT_GUIDANCE_DEFAULTS,
  CLIENT_GUIDANCE_FIELDS,
  CLIENT_GUIDANCE_MAX,
  notRecommendedReason,
  recommendationRank,
  sanitizeClientGuidance,
} from './clientRecommendation';

describe('which apps are recommended', () => {
  test('only an app that refreshes by itself is recommended; each other value has its reason', () => {
    expect(notRecommendedReason({ autoRefresh: 'on' })).toBeNull();
    expect(notRecommendedReason({ autoRefresh: 'off' })).toBe('refreshOff');
    expect(notRecommendedReason({ autoRefresh: 'never' })).toBe('manualOnly');
    // Not verified is never a recommendation.
    expect(notRecommendedReason({})).toBe('unverified');
    expect(notRecommendedReason({ autoRefresh: null })).toBe('unverified');
  });

  test('an app that refreshes only through the header has refresh off on a mirror link', () => {
    const viaHeader = { autoRefresh: 'on' as const, refreshViaHeader: true };
    expect(notRecommendedReason(viaHeader)).toBeNull();
    expect(notRecommendedReason(viaHeader, { noRefreshHeader: false })).toBeNull();
    expect(notRecommendedReason(viaHeader, { noRefreshHeader: true })).toBe('refreshOff');
    // An app with its own schedule refreshes a mirror too.
    expect(notRecommendedReason({ autoRefresh: 'on' }, { noRefreshHeader: true })).toBeNull();
  });

  test('recommended first, then by reason in display order', () => {
    const ranks = (['on', 'off', 'never', undefined] as const).map((autoRefresh) =>
      recommendationRank({ autoRefresh }),
    );
    expect(ranks).toEqual([0, 1, 2, 3]);
  });
});

describe('the "Not recommended" wording', () => {
  test('the English defaults are word for word the setup.notRecommended strings', () => {
    const strings = (en as { setup: { notRecommended: Record<string, string> } }).setup
      .notRecommended;
    for (const field of CLIENT_GUIDANCE_FIELDS)
      expect(strings[field], field).toBe(CLIENT_GUIDANCE_DEFAULTS[field]);
  });

  test('no em-dash in member copy', () => {
    for (const value of Object.values(CLIENT_GUIDANCE_DEFAULTS)) expect(value).not.toMatch(/—/);
  });

  test('sanitize keeps known non-blank strings, trimmed and capped', () => {
    expect(
      sanitizeClientGuidance({
        title: '  Older apps ',
        intro: '   ',
        manualOnlyBody: 'x'.repeat(CLIENT_GUIDANCE_MAX + 50),
        unknown: 'dropped',
        refreshOffTitle: 7,
      }),
    ).toEqual({ title: 'Older apps', manualOnlyBody: 'x'.repeat(CLIENT_GUIDANCE_MAX) });
    expect(sanitizeClientGuidance(null)).toEqual({});
    expect(sanitizeClientGuidance('text')).toEqual({});
  });
});
