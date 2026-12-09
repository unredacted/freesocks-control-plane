/**
 * The Countries tab's model: the card's pill and lines, one matrix cell per
 * country, worst rows first, and a column that counts what the totals count
 * (convex/edgeCountryView.test.ts pins the same against the real server view).
 */
import { describe, expect, it } from 'vitest';
import type {
  CountryViewAddress,
  CountryViewResponse,
  CountryViewTotals,
} from '@shared/contracts/edges';
import {
  blockedIn,
  cellCounts,
  countriesMeta,
  countryPill,
  failingLine,
  MATRIX_ROWS,
  matrixMore,
  networksChecked,
  rowWorst,
  wayCell,
  waysLine,
  waysReachable,
  waysMatrix,
} from './countriesWords';

const totals = (
  proven: number,
  blocked: number,
  unknown: number,
  atRisk = 0,
): CountryViewTotals => ({
  addresses: { proven, blocked, unknown },
  servedOverV6: 0,
  names: { proven: 0, blocked: 0, unknown: 0 },
  originsAtRisk: atRisk,
  lastEvidenceAt: null,
});

const addr = (
  edgeId: string,
  state: 'proven' | 'blocked' | 'unknown',
  over: Partial<CountryViewAddress> & { networks?: number; verdict?: string; at?: number } = {},
): CountryViewAddress =>
  ({
    edgeId,
    kind: 'edge',
    publication: 'published',
    address: `${edgeId}.example`,
    state,
    v6: null,
    evidence: {
      probes: over.verdict ? { verdict: over.verdict, lastAt: over.at ?? 0 } : null,
      round: over.networks ? { networks: over.networks, at: over.at ?? 0 } : null,
    },
    ...over,
  }) as unknown as CountryViewAddress;

const view = (country: string, addresses: CountryViewAddress[]): CountryViewResponse =>
  ({
    country,
    origins: [
      {
        slug: 'node-a',
        label: null,
        nodeName: 'node-a',
        listeners: [{ protocol: 'vless', streamTransport: 'raw', security: 'reality', addresses }],
      },
    ],
  }) as unknown as CountryViewResponse;

describe('the card', () => {
  it('pill: blocked first (red when a node has no working way in), then not known, then reachable', () => {
    expect(countryPill(totals(8, 1, 0))).toEqual({ kind: 'warn', label: '1 blocked' });
    expect(countryPill(totals(0, 2, 0, 1))).toEqual({ kind: 'bad', label: '2 blocked' });
    expect(countryPill(totals(9, 0, 0))).toEqual({ kind: 'ok', label: 'Reachable' });
    expect(countryPill(totals(1, 0, 2))).toEqual({ kind: 'info', label: '2 not known' });
    expect(countryPill(totals(0, 0, 3))).toEqual({ kind: 'muted', label: 'Not known yet' });
    expect(countryPill(totals(0, 0, 0))).toEqual({ kind: 'muted', label: 'No ways in' });
  });

  it('ways line: N of M reachable, networks only when a round reached some', () => {
    expect(waysLine(totals(8, 1, 0), 5)).toBe('8 of 9 ways in reachable · 5 networks checked');
    // The one phrase, shared with the Overview's country cards.
    expect(waysReachable({ proven: 1, blocked: 1, unknown: 1 })).toBe('1 of 3 ways in reachable');
    expect(waysReachable({ proven: 0, blocked: 0, unknown: 0 })).toBeNull();
    expect(waysLine(totals(1, 0, 0), 1)).toBe('1 of 1 way in reachable · 1 network checked');
    expect(waysLine(totals(1, 0, 0), null)).toBe('1 of 1 way in reachable');
    expect(waysLine(totals(0, 0, 0), 3)).toBeNull();
  });

  it('networks checked: the most one round reached, over the ways in only', () => {
    expect(networksChecked(undefined)).toBeNull();
    expect(networksChecked(view('IR', [addr('a', 'proven')]))).toBeNull();
    expect(
      networksChecked(
        view('IR', [addr('a', 'proven', { networks: 3 }), addr('b', 'proven', { networks: 5 })]),
      ),
    ).toBe(5);
  });

  it('failing line names the blocked ways in, or says nothing is blocked', () => {
    expect(failingLine(totals(8, 1, 0), ['q.example'])).toBe('Blocked: q.example');
    expect(failingLine(totals(1, 4, 0), ['a', 'b', 'c', 'd'])).toBe('Blocked: a, b and 2 more');
    expect(failingLine(totals(1, 2, 0), [])).toBe('2 ways in blocked');
    expect(failingLine(totals(3, 0, 1), [])).toBe('Nothing blocked');
    expect(failingLine(totals(0, 0, 0), [])).toBeNull();
  });

  it('the page line counts countries with a block', () => {
    expect(countriesMeta([])).toBe('No censored country yet');
    expect(countriesMeta([totals(1, 1, 0), totals(2, 0, 0)])).toBe(
      '2 censored countries · 1 with a block',
    );
    expect(countriesMeta([totals(1, 0, 0)])).toBe('1 censored country · nothing blocked');
  });
});

describe('the matrix', () => {
  it('a cell is the server state; a blocked way in served over IPv6 works; mixed checks colour an unknown one', () => {
    expect(wayCell(addr('a', 'proven'))).toEqual({ state: 'ok', label: 'Works' });
    expect(wayCell(addr('a', 'blocked'))).toEqual({ state: 'bad', label: 'Blocked' });
    expect(
      wayCell(
        addr('a', 'blocked', { v6: { address: '2001:db8::1', state: 'proven', serves: true } }),
      ),
    ).toEqual({ state: 'ok', label: 'Works over IPv6' });
    expect(wayCell(addr('a', 'unknown', { verdict: 'mixed' }))).toEqual({
      state: 'warn',
      label: 'Some networks',
    });
    expect(wayCell(addr('a', 'unknown'))).toEqual({ state: 'none', label: 'Not known' });
  });

  it('every way in against every country, worst first; spares and direct addresses are no way in', () => {
    const spare = addr('s', 'blocked', { publication: 'unpublished' });
    const direct = { ...addr('d', 'blocked'), kind: 'origin' } as CountryViewAddress;
    const m = waysMatrix([
      view('IR', [
        addr('ok', 'proven', { at: 5 }),
        addr('bad', 'blocked', { at: 9 }),
        spare,
        direct,
      ]),
      view('RU', [addr('ok', 'proven'), addr('bad', 'proven', { verdict: 'mixed', at: 12 })]),
    ]);
    expect(m.countries).toEqual(['IR', 'RU']);
    expect(m.rows.map((r) => r.id)).toEqual(['bad', 'ok']);
    expect(m.rows[0]!.lastAt).toBe(12);
    expect(rowWorst(m.rows[0]!)).toBe('bad');
    expect(rowWorst(m.rows[1]!)).toBe('ok');
    expect(cellCounts(m, 'IR')).toEqual({ ok: 1, bad: 1, other: 0 });
    expect(blockedIn(m, 'IR')).toEqual(['bad.example']);
    expect(blockedIn(m, 'RU')).toEqual([]);
    expect(m.rows[0]!.node).toBe('node-a');
    expect(m.rows[0]!.transport).toMatch(/VLESS/);
  });
});

describe('the matrix head counts only the rows it draws', () => {
  it('says how many show of how many, and never "Show all N" over fewer rows', () => {
    expect(MATRIX_ROWS).toBe(8);
    expect(matrixMore(8, false)).toBeNull();
    expect(matrixMore(9, false)).toEqual({ shown: '8 of 9 shown', button: 'Show all' });
    expect(matrixMore(9, true)).toEqual({ shown: 'All 9 shown', button: 'Show fewer' });
  });
});
