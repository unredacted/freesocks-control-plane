import { describe, expect, test } from 'vitest';
import {
  rankModesFor,
  suggestModeFor,
  withBundleCells,
  type SuggestibleMode,
} from './modeSuggestion';

const MODES: SuggestibleMode[] = [
  { id: 'ws', isCensorshipRecommended: false, available: true },
  { id: 'reality', isCensorshipRecommended: true, available: true },
  { id: 'xhttp', isCensorshipRecommended: false, available: true },
];
const base = { listed: ['IR', 'RU'], modes: MODES, defaultId: 'ws' };

describe('suggestModeFor', () => {
  test('elsewhere, or with no country, the default', () => {
    expect(suggestModeFor({ ...base, country: null, cells: null })).toBe('ws');
    expect(suggestModeFor({ ...base, country: 'DE', cells: { reality: 'available' } })).toBe('ws');
  });

  test('a listed country with no row gets the censorship-recommended mode', () => {
    expect(suggestModeFor({ ...base, country: 'IR', cells: null })).toBe('reality');
  });

  test('available beats partial; blocked and missing cells never win', () => {
    expect(
      suggestModeFor({ ...base, country: 'IR', cells: { ws: 'partial', xhttp: 'available' } }),
    ).toBe('xhttp');
    expect(
      suggestModeFor({ ...base, country: 'IR', cells: { reality: 'blocked', ws: 'partial' } }),
    ).toBe('ws');
  });

  test('ties go to the recommended mode, then the default, then catalog order', () => {
    const all = { ws: 'available', reality: 'available', xhttp: 'available' } as const;
    expect(suggestModeFor({ ...base, country: 'IR', cells: all })).toBe('reality');
    expect(
      suggestModeFor({ ...base, country: 'IR', cells: { ws: 'available', xhttp: 'available' } }),
    ).toBe('ws');
    expect(
      suggestModeFor({
        ...base,
        defaultId: 'reality',
        modes: MODES.map((m) => ({ ...m, isCensorshipRecommended: false })),
        country: 'IR',
        cells: { ws: 'partial', xhttp: 'partial' },
      }),
    ).toBe('ws');
  });

  test('a mode the backend does not serve is never suggested', () => {
    const modes = MODES.map((m) => (m.id === 'reality' ? { ...m, available: false } : m));
    expect(suggestModeFor({ ...base, modes, country: 'IR', cells: { reality: 'available' } })).toBe(
      'ws',
    );
    expect(suggestModeFor({ ...base, modes, country: 'IR', cells: null })).toBe('ws');
  });

  test('every cell blocked: the recommended mode, else the default', () => {
    const blocked = { ws: 'blocked', reality: 'blocked', xhttp: 'blocked' } as const;
    expect(suggestModeFor({ ...base, country: 'RU', cells: blocked })).toBe('reality');
    expect(
      suggestModeFor({
        ...base,
        modes: MODES.map((m) => ({ ...m, isCensorshipRecommended: false })),
        country: 'RU',
        cells: blocked,
      }),
    ).toBe('ws');
  });

  test("the operator's modes for a country win, first available first, listed or not", () => {
    expect(
      suggestModeFor({ ...base, country: 'IR', cells: { ws: 'available' }, preferred: ['xhttp'] }),
    ).toBe('xhttp');
    // Not on the censored list: the preference still applies.
    expect(suggestModeFor({ ...base, country: 'CN', cells: null, preferred: ['reality'] })).toBe(
      'reality',
    );
    // An unavailable or unknown mode is skipped; none left keeps the matrix rule.
    const modes = MODES.map((m) => (m.id === 'xhttp' ? { ...m, available: false } : m));
    expect(
      suggestModeFor({ ...base, modes, country: 'IR', cells: null, preferred: ['xhttp', 'ws'] }),
    ).toBe('ws');
    expect(
      suggestModeFor({ ...base, modes, country: 'IR', cells: null, preferred: ['xhttp', 'gone'] }),
    ).toBe('reality');
    // No country: the caller passes the "Everywhere else" row, and it applies.
    expect(suggestModeFor({ ...base, country: null, cells: null, preferred: ['xhttp'] })).toBe(
      'xhttp',
    );
    expect(suggestModeFor({ ...base, country: null, cells: null, preferred: null })).toBe('ws');
  });
});

describe('rankModesFor', () => {
  test("the country's served modes, in the operator's order", () => {
    expect(
      rankModesFor({ ...base, country: 'IR', cells: null, preferred: ['xhttp', 'gone', 'ws'] }),
    ).toEqual(['xhttp', 'ws']);
  });

  test('a mode the backend does not serve is left out, and the next one leads', () => {
    const modes = MODES.map((m) => (m.id === 'xhttp' ? { ...m, available: false } : m));
    expect(
      rankModesFor({ ...base, modes, country: 'IR', cells: null, preferred: ['xhttp', 'reality'] }),
    ).toEqual(['reality']);
  });

  test('without a list (or none of it served), only the verdict', () => {
    expect(rankModesFor({ ...base, country: 'IR', cells: null })).toEqual(['reality']);
    expect(rankModesFor({ ...base, country: null, cells: null, preferred: null })).toEqual(['ws']);
    const modes = MODES.map((m) => (m.id === 'xhttp' ? { ...m, available: false } : m));
    expect(
      rankModesFor({ ...base, modes, country: 'IR', cells: null, preferred: ['xhttp'] }),
    ).toEqual(['reality']);
  });

  test('the first entry is always the verdict', () => {
    for (const preferred of [null, ['ws'], ['xhttp', 'reality'], ['nope']]) {
      for (const country of [null, 'IR', 'DE']) {
        const args = { ...base, country, cells: null, preferred };
        expect(rankModesFor(args)[0]).toBe(suggestModeFor(args));
      }
    }
  });
});

describe('a bundle ("Automatic")', () => {
  const AUTO: SuggestibleMode = {
    id: 'auto',
    isCensorshipRecommended: false,
    available: true,
    bundle: ['ws', 'reality'],
  };
  const withAuto = { ...base, modes: [AUTO, ...MODES] };

  test('suggested in a censored country with no matrix row; elsewhere the default', () => {
    expect(suggestModeFor({ ...withAuto, country: 'IR', cells: null })).toBe('auto');
    expect(suggestModeFor({ ...withAuto, country: 'DE', cells: null })).toBe('ws');
  });

  test('judged by its best member cell, first at an equal cell', () => {
    expect(
      suggestModeFor({ ...withAuto, country: 'IR', cells: { ws: 'blocked', reality: 'partial' } }),
    ).toBe('auto');
    // A non-member that is available beats a bundle whose best member is partial.
    expect(
      suggestModeFor({
        ...withAuto,
        country: 'IR',
        cells: { ws: 'partial', reality: 'blocked', xhttp: 'available' },
      }),
    ).toBe('xhttp');
    // Every member blocked: never the bundle.
    expect(
      suggestModeFor({
        ...withAuto,
        country: 'IR',
        cells: { ws: 'blocked', reality: 'blocked', xhttp: 'partial' },
      }),
    ).toBe('xhttp');
  });

  test("the operator's list for the country still wins; an unavailable bundle never does", () => {
    expect(
      suggestModeFor({ ...withAuto, country: 'IR', cells: null, preferred: ['reality'] }),
    ).toBe('reality');
    expect(
      suggestModeFor({
        ...base,
        modes: [{ ...AUTO, available: false }, ...MODES],
        country: 'IR',
        cells: null,
      }),
    ).toBe('reality');
  });

  test('a member not available here lends the bundle no cell', () => {
    // XHTTP is disabled but keeps an available cell; WebSocket and REALITY are blocked.
    expect(
      suggestModeFor({
        ...base,
        modes: [
          { ...AUTO, bundle: ['ws', 'reality', 'xhttp'] },
          ...MODES.map((m) => (m.id === 'xhttp' ? { ...m, available: false } : m)),
          { id: 'other', isCensorshipRecommended: false, available: true },
        ],
        country: 'IR',
        cells: { ws: 'blocked', reality: 'blocked', xhttp: 'available', other: 'partial' },
      }),
    ).toBe('other');
  });

  test('withBundleCells: the best member cell, an explicit cell kept, none from nothing', () => {
    const modes = [{ id: 'auto', bundle: ['ws', 'reality'] }, { id: 'ws' }];
    expect(withBundleCells({ ws: 'partial', reality: 'available' }, modes)).toMatchObject({
      auto: 'available',
    });
    expect(withBundleCells({ ws: 'partial', auto: 'blocked' }, modes).auto).toBe('blocked');
    expect(withBundleCells({ xhttp: 'available' }, modes).auto).toBeUndefined();
  });
});
