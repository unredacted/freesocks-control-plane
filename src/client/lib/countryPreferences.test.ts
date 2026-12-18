import { describe, expect, test } from 'vitest';
import { moved, preferencePatch, preferenceRows, withRow } from './countryPreferences';

describe('country preferences', () => {
  test('one row per country from both settings, mode countries first', () => {
    expect(
      preferenceRows(
        [
          { country: 'CN', modes: ['reality'] },
          { country: 'IR', modes: ['xhttp'] },
        ],
        [
          { country: 'IR', locations: ['loc-a'], leaveOut: [] },
          { country: 'RU', locations: ['loc-b'], leaveOut: [] },
        ],
      ),
    ).toEqual([
      { country: 'CN', modes: ['reality'], locations: [], leaveOut: [] },
      { country: 'IR', modes: ['xhttp'], locations: ['loc-a'], leaveOut: [] },
      { country: 'RU', modes: [], locations: ['loc-b'], leaveOut: [] },
    ]);
    expect(preferenceRows(undefined, null)).toEqual([]);
  });

  test('the patch holds the modes only, dropping empty lists; exits are never written', () => {
    expect(
      preferencePatch([
        { country: 'CN', modes: ['reality', 'reality'], locations: [], leaveOut: [] },
        { country: 'RU', modes: [], locations: ['a', 'b', 'c', 'd'], leaveOut: [] },
      ]),
    ).toEqual({
      'delivery.country.modes': [{ country: 'CN', modes: ['reality'] }],
      'delivery.auto.leaveOut': [],
    });
  });

  test("Automatic's leave-outs: read per country (a row of their own too), saved beside the modes", () => {
    const rows = preferenceRows(
      [{ country: 'IR', modes: ['xhttp'] }],
      [],
      [
        { country: 'IR', modes: ['ws'] },
        { country: 'RU', modes: ['xhttp'] },
      ],
    );
    expect(rows).toEqual([
      { country: 'IR', modes: ['xhttp'], locations: [], leaveOut: ['ws'] },
      { country: 'RU', modes: [], locations: [], leaveOut: ['xhttp'] },
    ]);
    expect(preferencePatch(rows)).toEqual({
      'delivery.country.modes': [{ country: 'IR', modes: ['xhttp'] }],
      'delivery.auto.leaveOut': [
        { country: 'IR', modes: ['ws'] },
        { country: 'RU', modes: ['xhttp'] },
      ],
    });
  });

  test('withRow replaces in place, adds at the end, removes with null; moved swaps', () => {
    const rows = [
      { country: 'CN', modes: ['a'], locations: [], leaveOut: [] },
      { country: 'IR', modes: ['b'], locations: [], leaveOut: [] },
    ];
    expect(
      withRow(rows, 'CN', { country: 'CN', modes: ['z'], locations: [], leaveOut: [] })[0]!.modes,
    ).toEqual(['z']);
    expect(
      withRow(rows, 'RU', { country: 'RU', modes: ['c'], locations: [], leaveOut: [] }).at(-1)!
        .country,
    ).toBe('RU');
    expect(withRow(rows, 'CN', null).map((r) => r.country)).toEqual(['IR']);
    expect(moved(['a', 'b', 'c'], 0, 1)).toEqual(['b', 'a', 'c']);
    expect(moved(['a', 'b'], 0, -1)).toEqual(['a', 'b']);
  });

  test('the patch keeps at most the server limit of countries per setting', () => {
    const rows = Array.from({ length: 70 }, (_, i) => ({
      country: `C${i}`,
      modes: ['m'],
      locations: ['l'],
      leaveOut: [],
    }));
    const patch = preferencePatch(rows);
    expect(patch['delivery.country.modes']).toHaveLength(64);
    expect(patch).not.toHaveProperty('delivery.country.exits');
  });
});
