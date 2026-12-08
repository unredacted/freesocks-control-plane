import { describe, expect, test } from 'vitest';
import {
  BACKENDS_PAGE,
  EGRESS_ABOUT,
  EGRESS_QUIC_HELP,
  EGRESS_SITES_HELP,
  LOGGING_ABOUT,
  backendFacts,
  backendHealth,
  loggingStatus,
  notSetUpLine,
} from './backendSettingsWords';

const NOW = Date.parse('2026-12-08T12:00:00Z');
const ago = (min: number) => new Date(NOW - min * 60_000).toISOString();

describe('backendHealth', () => {
  test('fresh, late, not reached, never checked, switched off', () => {
    expect(backendHealth(ago(3), true, NOW)).toEqual({ tone: 'ok', word: 'Reached' });
    expect(backendHealth(ago(30), true, NOW)).toEqual({ tone: 'warn', word: 'Check is late' });
    expect(backendHealth(ago(90), true, NOW)).toEqual({ tone: 'bad', word: 'Not reached' });
    expect(backendHealth(null, true, NOW)).toEqual({ tone: 'muted', word: 'Not checked yet' });
    // Switched off wins over any check.
    expect(backendHealth(ago(3), false, NOW)).toEqual({ tone: 'muted', word: 'Switched off' });
  });

  test('the edges of the windows belong to the later word', () => {
    expect(backendHealth(ago(15), true, NOW).tone).toBe('warn');
    expect(backendHealth(ago(60), true, NOW).tone).toBe('bad');
  });
});

describe('backendFacts', () => {
  test('place, keys, priority and round trip, in that order', () => {
    expect(
      backendFacts({
        locationLabel: 'Kansas City, MO',
        location: 'mci',
        priority: 1,
        keyCount: 1204,
        lastHealthRttMs: 84,
      }),
    ).toBe('Kansas City, MO · 1,204 keys · priority 1 · 84 ms');
  });

  test('a key cap reads "of", and says full when reached', () => {
    expect(backendFacts({ priority: 2, keyCount: 10, maxKeys: 50 })).toBe(
      '10 of 50 keys · priority 2',
    );
    expect(backendFacts({ priority: 2, keyCount: 50, maxKeys: 50 })).toBe(
      '50 of 50 keys, full · priority 2',
    );
  });

  test('the code stands in for a place without a label; one key is singular', () => {
    expect(backendFacts({ location: 'ist', priority: 0, keyCount: 1 })).toBe(
      'ist · 1 key · priority 0',
    );
  });
});

test('the page words are one sentence each, never "instance"', () => {
  for (const w of [BACKENDS_PAGE.meta, BACKENDS_PAGE.empty.body]) {
    expect(w.split(/\.\s/).length).toBe(1);
    expect(w).not.toMatch(/\binstance\b/i);
  }
});

describe('the For every backend cards', () => {
  const clean = {
    panels: 1,
    panelsUnreadable: 0,
    profilesLogging: 0,
    profilesTurnedOff: 0,
    profilesSkipped: 0,
  };

  test('the logging pill follows the newest check', () => {
    expect(loggingStatus(null)).toEqual({ kind: 'muted', label: 'Not checked' });
    expect(loggingStatus({ ...clean, panels: 0 })).toEqual({ kind: 'muted', label: 'No backends' });
    expect(loggingStatus(clean)).toEqual({ kind: 'ok', label: 'No logging' });
    // Turned off by this very check: not logging any more.
    expect(loggingStatus({ ...clean, profilesLogging: 1, profilesTurnedOff: 1 }).kind).toBe('ok');
    expect(loggingStatus({ ...clean, profilesLogging: 2, profilesTurnedOff: 1 })).toEqual({
      kind: 'warn',
      label: 'Logging',
    });
    expect(loggingStatus({ ...clean, panelsUnreadable: 1 }).label).toBe('Partly checked');
  });

  test('backends FCP has not set up fold into one line', () => {
    expect(notSetUpLine([])).toBeNull();
    expect(notSetUpLine(['west'])).toBe('FCP has not set up west.');
    expect(notSetUpLine(['a', 'b', 'c'])).toBe('FCP has not set up 3 backends: a, b and c.');
  });

  test("the cards' copy leads with one sentence and never points at a file", () => {
    for (const w of [LOGGING_ABOUT, EGRESS_ABOUT, EGRESS_SITES_HELP, EGRESS_QUIC_HELP]) {
      expect(w).not.toMatch(/docs\/|\.md|§|—/);
      expect(w.split(/\.\s+(?=[A-Z])/).length).toBeGreaterThan(1);
    }
  });
});
