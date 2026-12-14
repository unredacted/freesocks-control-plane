import { describe, expect, test } from 'vitest';
import type { SniNameRow, SniVantageRow } from '@shared/contracts/sni';
import {
  SNI_STATUS_WORDS,
  factsOfCountryName,
  factsOfNameRow,
  sniStatus,
  sniStatusBy,
  type SniStatusFacts,
} from './sniStatus';

const NONE: SniStatusFacts = {
  mark: null,
  markBy: null,
  suggestion: null,
  suggestedBy: null,
  reported: false,
};

function vantage(country: string, over: Partial<SniVantageRow> = {}): SniVantageRow {
  return {
    country,
    latest: 'ok',
    suggestion: null,
    reason: null,
    provenance: null,
    decision: 'none',
    okVantages: 0,
    okNetworks: 0,
    failVantages: 0,
    failNetworks: 0,
    pathFailures: 0,
    reportsAgree: false,
    lastAt: null,
    lastOkAt: null,
    lastRequestedAt: null,
    ...over,
  };
}

type Row = Pick<SniNameRow, 'blockedIn' | 'provenIn' | 'probeMarkedIn' | 'suspectIn' | 'vantage'>;
const row = (over: Partial<Row> = {}): Row => ({
  blockedIn: [],
  provenIn: [],
  probeMarkedIn: [],
  suspectIn: [],
  vantage: [],
  ...over,
});

describe('sniStatus', () => {
  test('a mark wins, then a suggestion, then reports', () => {
    expect(sniStatus({ ...NONE, mark: 'blocked', suggestion: 'proven', reported: true })).toBe(
      'blocked',
    );
    expect(sniStatus({ ...NONE, mark: 'proven', suggestion: 'blocked' })).toBe('works');
    expect(sniStatus({ ...NONE, suggestion: 'proven', reported: true })).toBe('may_work');
    expect(sniStatus({ ...NONE, suggestion: 'blocked' })).toBe('may_be_blocked');
    expect(sniStatus({ ...NONE, reported: true })).toBe('reported');
    expect(sniStatus(NONE)).toBe('unknown');
  });

  test('words and tones', () => {
    expect(SNI_STATUS_WORDS.may_work).toEqual({ label: 'May work', tone: 'warn' });
    expect(SNI_STATUS_WORDS.unknown).toEqual({ label: 'Not known', tone: 'none' });
    for (const w of Object.values(SNI_STATUS_WORDS)) expect(w.label).not.toMatch(/—/);
  });

  test('who says so', () => {
    expect(sniStatusBy({ ...NONE, mark: 'blocked', markBy: 'operator' })).toBe('You');
    expect(sniStatusBy({ ...NONE, mark: 'blocked', markBy: 'checks' })).toBe('The checks');
    expect(sniStatusBy({ ...NONE, suggestion: 'blocked', suggestedBy: 'list' })).toBe(
      'A country list',
    );
    expect(sniStatusBy({ ...NONE, suggestion: 'proven', suggestedBy: 'checks' })).toBe(
      'The checks',
    );
    expect(sniStatusBy({ ...NONE, reported: true })).toBe('Member reports');
    expect(sniStatusBy(NONE)).toBeNull();
  });
});

describe('factsOfNameRow', () => {
  test('reads the mark, who wrote it, the suggestion and reports', () => {
    const r = row({
      blockedIn: ['CN'],
      provenIn: ['RU'],
      probeMarkedIn: ['CN'],
      suspectIn: ['MM'],
      vantage: [
        vantage('IR', { suggestion: 'proven', provenance: 'probe', decision: 'suggest' }),
        vantage('TM', { suggestion: 'blocked', provenance: 'list', decision: 'suggest' }),
      ],
    });
    expect(sniStatus(factsOfNameRow(r, 'CN'))).toBe('blocked');
    expect(factsOfNameRow(r, 'CN').markBy).toBe('checks');
    expect(factsOfNameRow(r, 'RU').markBy).toBe('operator');
    expect(sniStatus(factsOfNameRow(r, 'IR'))).toBe('may_work');
    expect(factsOfNameRow(r, 'TM')).toMatchObject({ suggestion: 'blocked', suggestedBy: 'list' });
    expect(sniStatus(factsOfNameRow(r, 'MM'))).toBe('reported');
    expect(sniStatus(factsOfNameRow(r, 'BY'))).toBe('unknown');
  });
});

describe('factsOfCountryName', () => {
  test('a mark, a mark by the checks, a suggestion, nothing', () => {
    expect(factsOfCountryName({ state: 'blocked', basis: 'mark' })).toMatchObject({
      mark: 'blocked',
      markBy: 'operator',
    });
    expect(factsOfCountryName({ state: 'proven', basis: 'checks_mark' })).toMatchObject({
      mark: 'proven',
      markBy: 'checks',
    });
    expect(sniStatus(factsOfCountryName({ state: 'proven', basis: 'checks' }))).toBe('may_work');
    expect(
      factsOfCountryName({
        state: 'blocked',
        basis: 'checks',
        lists: { allow: false, block: true, suggestion: 'blocked' },
      }),
    ).toMatchObject({ suggestion: 'blocked', suggestedBy: 'list' });
    expect(sniStatus(factsOfCountryName({ state: 'unknown', basis: 'none' }))).toBe('unknown');
  });

  test('reports from the name, or passed for a summary', () => {
    expect(
      sniStatus(
        factsOfCountryName({
          state: 'unknown',
          basis: 'none',
          reports: { weight: 2, suspect: true },
        }),
      ),
    ).toBe('reported');
    expect(sniStatus(factsOfCountryName({ state: 'unknown', basis: 'none' }, true))).toBe(
      'reported',
    );
  });
});

describe('one word per SNI and country, from either source', () => {
  // The walk found "May work" on a country's SNIs tab and "not known" on the
  // SNIs page for the same SNI in the same country: the SNIs page skipped the
  // checks' suggestion. Each case is the same fact as both sources carry it.
  const cases: Array<{ what: string; row: Row; view: Parameters<typeof factsOfCountryName> }> = [
    {
      what: 'checks suggest it works, no mark',
      row: row({
        vantage: [
          vantage('IR', { suggestion: 'proven', provenance: 'probe', decision: 'suggest' }),
        ],
      }),
      view: [{ state: 'proven', basis: 'checks' }],
    },
    {
      what: 'a block list suggests it is blocked',
      row: row({
        vantage: [
          vantage('IR', { suggestion: 'blocked', provenance: 'list', decision: 'suggest' }),
        ],
      }),
      view: [
        {
          state: 'blocked',
          basis: 'checks',
          lists: { allow: false, block: true, suggestion: 'blocked' },
        },
      ],
    },
    {
      what: 'marked blocked by an operator, checks disagree',
      row: row({
        blockedIn: ['IR'],
        vantage: [
          vantage('IR', { suggestion: 'proven', provenance: 'probe', decision: 'conflict' }),
        ],
      }),
      view: [{ state: 'blocked', basis: 'mark' }],
    },
    {
      what: 'marked works by the checks',
      row: row({ provenIn: ['IR'], probeMarkedIn: ['IR'] }),
      view: [{ state: 'proven', basis: 'checks_mark' }],
    },
    {
      what: 'members report it',
      row: row({ suspectIn: ['IR'] }),
      view: [{ state: 'unknown', basis: 'none', reports: { weight: 3, suspect: true } }],
    },
    { what: 'nothing known', row: row(), view: [{ state: 'unknown', basis: 'none' }] },
  ];
  for (const c of cases)
    test(c.what, () => {
      const page = factsOfNameRow(c.row, 'IR');
      const tab = factsOfCountryName(...c.view);
      expect(sniStatus(tab)).toBe(sniStatus(page));
      expect(sniStatusBy(tab)).toBe(sniStatusBy(page));
    });
});
