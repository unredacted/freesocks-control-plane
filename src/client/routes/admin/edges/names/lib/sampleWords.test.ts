/**
 * "What a member gets": one label and one sentence per reason, endpoints in
 * the order the member's app holds them. Short plain words, no em-dashes.
 */
import { describe, expect, test } from 'vitest';
import { SNI_NOT_HANDED_REASONS } from '../../../../../../shared/contracts/sni';
import {
  NOT_HANDED_LABEL,
  NOT_HANDED_ORDER,
  endpointWords,
  groupNotHanded,
  modeOption,
  moreWords,
  noPortsWords,
  portKeysWords,
  SAMPLE_UNLISTED,
  portTitle,
  reasonWords,
  sampleFootnote,
  sampleLine,
  skipWords,
} from './sampleWords';

describe('reasons', () => {
  test('every reason has a label, a sentence and a place in the order', () => {
    for (const r of SNI_NOT_HANDED_REASONS) {
      expect(NOT_HANDED_LABEL[r]).toBeTruthy();
      expect(reasonWords(r)).toBeTruthy();
      expect(NOT_HANDED_ORDER).toContain(r);
    }
    expect(NOT_HANDED_ORDER).toHaveLength(SNI_NOT_HANDED_REASONS.length);
  });

  test('the cover site refusing it says why, by its check code, and the fix', () => {
    expect(reasonWords('cover_refuses', 'q_cert')).toBe(
      'The cover site has no valid certificate for this SNI. Find a list whose cover site serves it.',
    );
    expect(reasonWords('cover_refuses', 'q_unknown_code')).toBe(
      'The list’s cover site does not serve it. Find a list whose cover site serves it.',
    );
  });

  test('grouped by reason, the fixable ones first', () => {
    const g = groupNotHanded({
      notHanded: [
        { name: 'slot.example', reason: 'outside_slots', code: null },
        { name: 'refused.example', reason: 'cover_refuses', code: 'q_unreachable' },
        { name: 'blocked.example', reason: 'blocked', code: null },
      ],
    });
    expect(g.map((x) => x.reason)).toEqual(['cover_refuses', 'blocked', 'outside_slots']);
    expect(g[0]!.names[0]!.name).toBe('refused.example');
  });

  test('plain words: no em-dash, no codes', () => {
    const all = [
      ...Object.values(NOT_HANDED_LABEL),
      ...SNI_NOT_HANDED_REASONS.map((r) => reasonWords(r, 'q_timeout')),
      skipWords('not_usable')!,
      skipWords('no_address')!,
      skipWords('no_names')!,
      skipWords('render_off')!,
      moreWords(3)!,
      noPortsWords(true),
      noPortsWords(false),
      noPortsWords(false, 2),
      SAMPLE_UNLISTED,
    ];
    for (const w of all) expect(w).not.toMatch(/—|q_[a-z]|\bundefined\b/);
  });
});

describe('no port shown', () => {
  test('ports with no fronted node say so; "no port" only when there is none', () => {
    const unfronted =
      "No node on this mode's transports is fronted yet, so members get the SNI set on the backend.";
    expect(noPortsWords(false, 3)).toBe(unfronted);
    expect(noPortsWords(true, 1)).toBe(unfronted);
    expect(noPortsWords(false, 0)).toBe('No transport of this mode presents SNIs.');
    expect(noPortsWords(true)).toBe('No transport of this mode uses this list.');
  });
});

describe('endpoints and the sample line', () => {
  const e = {
    role: 'primary' as const,
    first: true,
    edgeId: 'e1',
    location: 'Place one',
    meantFor: true,
    names: ['a.example'],
    front: null,
  };

  test('first or backup, from where, and set for the country', () => {
    expect(endpointWords(e)).toBe('First: Place one (set for this country).');
    expect(endpointWords({ ...e, first: false, meantFor: false, location: null })).toBe(
      'Backup: an address.',
    );
    expect(endpointWords({ ...e, front: 'front.example', meantFor: false })).toBe(
      'First: Place one, through a front.',
    );
  });

  test('the line says what shaped the member’s SNIs', () => {
    const mode = { slug: 'free', label: 'Free', family: 'freedom' };
    expect(sampleLine({ country: null, namesByCountry: true, steered: false, mode })).toBe(
      'A member of Free with no country.',
    );
    expect(sampleLine({ country: 'AA', namesByCountry: true, steered: true, mode })).toBe(
      'A member of Free in AA. Addresses and SNIs are chosen for AA.',
    );
    expect(sampleLine({ country: 'AA', namesByCountry: false, steered: false, mode })).toBe(
      'A member of Free in AA. This mode does not choose SNIs by country.',
    );
  });

  test('footnotes and the port title', () => {
    expect(sampleFootnote({ byMode: true, truncated: false, ports: [] })).toEqual([]);
    expect(sampleFootnote({ byMode: false, truncated: false, ports: [] })).toHaveLength(1);
    expect(
      portTitle({ relayLabel: null, relaySlug: 'node-1', transportTag: null, listenerKey: 'a' }),
    ).toBe('node-1 · a');
  });
});

describe('the mode shown and who is on the node', () => {
  test('a mode with no SNI here says so in the picker', () => {
    expect(modeOption({ slug: 'a', label: 'Mode A', family: 'freedom', ports: true })).toBe(
      'Mode A',
    );
    expect(modeOption({ slug: 'b', label: null, family: 'freedom', ports: false })).toBe(
      'b (hands out no SNIs)',
    );
  });

  test('a default that was passed over is named', () => {
    expect(
      sampleFootnote({
        byMode: true,
        truncated: false,
        ports: [],
        skippedDefault: { slug: 'a', label: 'Mode A' },
      }),
    ).toEqual(['The default mode, Mode A, hands out no SNIs here, so this shows another mode.']);
  });

  test('keys on the node: a count, a warning at none, nothing when unknown', () => {
    expect(portKeysWords(null)).toBeNull();
    expect(portKeysWords(0)).toBe(
      'No member has a key of this mode on this node now. This is what one would get.',
    );
    expect(portKeysWords(1)).toBe('1 key of this mode on this node.');
    expect(portKeysWords(8037)).toBe('8,037 keys of this mode on this node.');
  });
});

describe('cut explanations', () => {
  test('the count of what was left out, or nothing', () => {
    expect(moreWords(0)).toBeNull();
    expect(moreWords(1)).toBe('1 more SNI not shown.');
    expect(moreWords(12)).toBe('12 more SNIs not shown.');
  });
});
