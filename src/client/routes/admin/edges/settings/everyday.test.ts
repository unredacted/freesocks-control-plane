import { describe, expect, test } from 'vitest';
import {
  EVERYDAY,
  EVERYDAY_HEADINGS,
  EVERYDAY_IDS,
  everydayMatches,
  isEverydayField,
  spendLimitWords,
} from './everyday';
import { ALL_FIELDS, ENTRY_IDS, settingEntries } from './fields';

describe('the Everyday list', () => {
  test('about fifteen lines, each under a known heading, ids unique', () => {
    expect(EVERYDAY.length).toBeGreaterThanOrEqual(12);
    expect(EVERYDAY.length).toBeLessThanOrEqual(18);
    expect(new Set(EVERYDAY.map((r) => r.id)).size).toBe(EVERYDAY.length);
    const headings = EVERYDAY_HEADINGS.map((h) => h.id);
    for (const r of EVERYDAY) expect(headings).toContain(r.heading);
    // Every heading holds at least one line, so no empty card shows.
    for (const h of headings) expect(EVERYDAY.some((r) => r.heading === h)).toBe(true);
  });

  test('each line is one short sentence and a name without an em-dash', () => {
    for (const r of EVERYDAY) {
      expect(r.hint.trim().split(/\.\s+/).length).toBe(1);
      expect(r.hint.endsWith('.')).toBe(true);
      expect(`${r.label} ${r.hint}`).not.toContain(String.fromCharCode(0x2014));
      // Ranges belong in the input, never in the words.
      expect(r.hint).not.toMatch(/\d+ to \d+|allowed/i);
    }
  });

  test('an edge-config line names a real knob', () => {
    const paths = new Set(ALL_FIELDS.map((f) => f.path));
    for (const r of EVERYDAY)
      if (r.kind === 'edge-switch' || r.kind === 'edge-number') {
        expect(paths.has(r.path)).toBe(true);
        expect(r.id).toBe(r.path);
      }
  });

  test('the mockup lines are there: automation, spare, spend, both backend switches', () => {
    const ids = EVERYDAY.map((r) => r.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'automation',
        'standbyPerRelay',
        'spend',
        ENTRY_IDS.panelRead,
        ENTRY_IDS.panelChanges,
      ]),
    );
    expect(EVERYDAY.find((r) => r.id === ENTRY_IDS.panelChanges)?.label).toBe(
      'Allow changes from here',
    );
  });
});

describe('Advanced leaves Everyday out', () => {
  test('a knob on Everyday is in no Advanced group, the rest stay', () => {
    const advanced = settingEntries().filter((e) => !EVERYDAY_IDS.has(e.id));
    for (const e of advanced) expect(EVERYDAY_IDS.has(e.id)).toBe(false);
    expect(advanced.some((e) => e.id === 'drainMinutes')).toBe(false);
    expect(advanced.some((e) => e.id === 'burnedDrainMinutes')).toBe(true);
    // The finer automation switches stay under Advanced.
    expect(advanced.some((e) => e.id === 'autoRotate')).toBe(true);
  });

  test('isEverydayField routes a deep link', () => {
    expect(isEverydayField('manage.observe')).toBe(true);
    expect(isEverydayField('edge.drainMinutes')).toBe(true);
    expect(isEverydayField('burnedDrainMinutes')).toBe(false);
    expect(isEverydayField('')).toBe(false);
    expect(isEverydayField(null)).toBe(false);
  });

  test('a search over Advanced names the Everyday lines it also matches', () => {
    expect(everydayMatches('retiring').map((r) => r.id)).toEqual(['drainMinutes']);
    expect(everydayMatches('changes from here').map((r) => r.id)).toEqual([ENTRY_IDS.panelChanges]);
    expect(everydayMatches('')).toEqual([]);
    expect(everydayMatches('nothing matches this')).toEqual([]);
  });
});

describe('spendLimitWords', () => {
  const money = (n: number, c: string) => `${c} ${n}`;
  test('none set, one currency, never added across currencies', () => {
    expect(spendLimitWords([], money)).toBe('None set');
    expect(spendLimitWords([{ currency: 'EUR', spend: 38, cap: 90 }], money)).toBe(
      'EUR 38 of EUR 90',
    );
    expect(
      spendLimitWords(
        [
          { currency: 'EUR', spend: 38, cap: 90 },
          { currency: 'USD', spend: 5, cap: 20 },
        ],
        money,
      ),
    ).toBe('EUR 38 of EUR 90 + USD 5 of USD 20');
  });
});
