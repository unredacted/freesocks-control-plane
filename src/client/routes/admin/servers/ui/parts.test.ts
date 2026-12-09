import { describe, expect, test } from 'vitest';
import {
  advancedFoldLabel,
  barsSummary,
  barTitle,
  BAR_SPAN_MS,
  bucketChecks,
  changedCount,
  fitBars,
  fleetWords,
  loadLevel,
  problemAge,
  stepStates,
  toneOfBadge,
  toneOfDot,
  worstTone,
  type CheckState,
} from './parts';

describe('tones', () => {
  test('a status dot and a badge tone map onto the five tones', () => {
    expect(['green', 'amber', 'red', 'blue', 'grey'].map((d) => toneOfDot(d as never))).toEqual([
      'ok',
      'warn',
      'bad',
      'info',
      'muted',
    ]);
    expect(toneOfBadge('neutral')).toBe('muted');
    expect(toneOfBadge('danger')).toBe('bad');
  });

  test('the worst tone wins; nothing is muted', () => {
    expect(worstTone(['ok', 'warn', 'info'])).toBe('warn');
    expect(worstTone(['ok', 'bad', 'warn'])).toBe('bad');
    expect(worstTone([])).toBe('muted');
  });
});

describe('check bars', () => {
  const NOW = Date.UTC(2026, 11, 7, 12, 0, 0);
  const ago = (min: number) => NOW - min * 60_000;

  test('a short history is padded with empty bars at the old end', () => {
    const bars = fitBars(['ok', 'bad'], 48);
    expect(bars).toHaveLength(48);
    expect(bars.slice(0, 46).every((b) => b === 'none')).toBe(true);
    expect(bars.slice(46)).toEqual(['ok', 'bad']);
  });

  test('a long history keeps the newest bars', () => {
    const long: CheckState[] = [...Array<CheckState>(50).fill('ok'), 'warn'];
    const bars = fitBars(long, 48);
    expect(bars).toHaveLength(48);
    expect(bars.at(-1)).toBe('warn');
  });

  test('results fall into half hours ending now, oldest first', () => {
    const bars = bucketChecks(
      [
        { at: ago(5), state: 'ok' },
        { at: ago(35), state: 'warn' },
        { at: ago(24 * 60 - 10), state: 'bad' },
      ],
      NOW,
    );
    expect(bars).toHaveLength(48);
    expect(bars[47]).toBe('ok');
    expect(bars[46]).toBe('warn');
    expect(bars[0]).toBe('bad');
    expect(bars.filter((b) => b === 'none')).toHaveLength(45);
  });

  test('a half hour takes its worst result', () => {
    const bars = bucketChecks(
      [
        { at: ago(2), state: 'ok' },
        { at: ago(10), state: 'bad' },
        { at: ago(20), state: 'warn' },
        { at: ago(25), state: 'none' },
      ],
      NOW,
    );
    expect(bars[47]).toBe('bad');
  });

  test('results outside the window, in the future or with no time are left out', () => {
    const bars = bucketChecks(
      [
        { at: ago(24 * 60 + 1), state: 'bad' },
        { at: NOW + 60_000, state: 'bad' },
        { at: Number.NaN, state: 'bad' },
      ],
      NOW,
    );
    expect(bars.every((b) => b === 'none')).toBe(true);
  });

  test('a result exactly on a boundary belongs to the half hour it ends', () => {
    const bars = bucketChecks(
      [
        { at: NOW - BAR_SPAN_MS, state: 'warn' },
        { at: NOW, state: 'bad' },
      ],
      NOW,
    );
    expect(bars[46]).toBe('warn');
    expect(bars[47]).toBe('bad');
  });

  test('the bars read as one sentence, and each bar says its age', () => {
    expect(barsSummary(['ok', 'ok', 'warn', 'bad', 'none'])).toBe(
      'Last 24 hours: 2 passed, 1 failed on some networks, 1 failed, 1 not checked.',
    );
    expect(barsSummary(['none', 'none'])).toBe('Last 24 hours: no checks yet.');
    expect(barTitle(47, 48, 'ok')).toBe('Last half hour: passed');
    expect(barTitle(44, 48, 'bad')).toBe('1 h 30 min ago: failed');
    // Hourly bars (24 over the same day): the oldest is about 23 h old.
    expect(barTitle(23, 24, 'ok', 60 * 60_000)).toBe('Last hour: passed');
    expect(barTitle(0, 24, 'bad', 60 * 60_000)).toBe('23 h ago: failed');
  });
});

describe('load meter', () => {
  test('a share becomes one of three steps; no reading is 0', () => {
    expect(loadLevel(0.1)).toBe(1);
    expect(loadLevel(0.4)).toBe(2);
    expect(loadLevel(0.74)).toBe(2);
    expect(loadLevel(0.75)).toBe(3);
    expect(loadLevel(1.4)).toBe(3);
    expect(loadLevel(null)).toBe(0);
    expect(loadLevel(Number.NaN)).toBe(0);
  });
});

describe('problem age', () => {
  const NOW = Date.UTC(2026, 11, 7, 12, 0, 0);
  test('says how long, never a time in the future', () => {
    expect(problemAge(NOW - 41 * 60_000, NOW)).toBe('for 41 min');
    expect(problemAge(new Date(NOW - 130 * 60_000).toISOString(), NOW)).toBe('for 2 h 10 min');
    expect(problemAge(NOW - 20_000, NOW)).toBe('just now');
    expect(problemAge(NOW + 60_000, NOW)).toBe('');
    expect(problemAge(null, NOW)).toBe('');
    expect(problemAge('not a date', NOW)).toBe('');
  });
});

describe('fleet chip', () => {
  test('problems first, in the worst colour', () => {
    expect(fleetWords({ ok: 8, warn: 1, bad: 0 })).toEqual({ label: '1 problem', tone: 'warn' });
    expect(fleetWords({ ok: 5, warn: 1, bad: 1 })).toEqual({ label: '2 problems', tone: 'bad' });
    expect(fleetWords({ ok: 9, warn: 0, bad: 0 })).toEqual({ label: 'All working', tone: 'ok' });
    expect(fleetWords({ ok: 0, warn: 0, bad: 0, unknown: 2 }).label).toBe('Not checked yet');
    expect(fleetWords({ ok: 0, warn: 0, bad: 0 }).label).toBe('No nodes');
  });
});

describe('step dialog rail', () => {
  const steps = [
    { id: 'mode', title: 'What it serves' },
    { id: 'name', title: 'Name' },
    { id: 'run', title: 'Run' },
    { id: 'watch', title: 'Watch it come online' },
  ];

  test('steps before the current one are done, after it upcoming', () => {
    expect(stepStates(steps, 'run')).toEqual({
      mode: 'done',
      name: 'done',
      run: 'current',
      watch: 'upcoming',
    });
    expect(stepStates(steps, 'mode').mode).toBe('current');
  });

  test('a later step already finished stays done when going back', () => {
    expect(stepStates(steps, 'name', ['run']).run).toBe('done');
    expect(stepStates(steps, 'name', ['run']).watch).toBe('upcoming');
  });
});

describe('advanced fold', () => {
  test('says how many fields under it changed', () => {
    expect(advancedFoldLabel('Advanced', 0)).toBe('Advanced');
    expect(advancedFoldLabel('Advanced', 2)).toBe('Advanced (2 changed)');
  });

  test('counts fields that differ from their defaults, by content', () => {
    const defaults = { slug: 'remnawave-primary', priority: 0, tiers: ['free'], lat: null };
    expect(changedCount(defaults, defaults)).toBe(0);
    expect(changedCount({ ...defaults, priority: 5, tiers: ['free'] }, defaults)).toBe(1);
    expect(changedCount({ ...defaults, tiers: ['free', 'paid'], lat: 12 }, defaults)).toBe(2);
    // Empty and unset are the same; a key with no default counts once set.
    expect(changedCount({ lat: '' }, { lat: null })).toBe(0);
    expect(changedCount({ extra: 'x', other: '' }, {})).toBe(1);
  });
});
