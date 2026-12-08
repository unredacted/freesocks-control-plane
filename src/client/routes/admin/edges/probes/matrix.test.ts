import { describe, expect, it } from 'vitest';
import type { ProbeMatrixTarget, ProbeRunAdmin } from '../../../../../shared/contracts/edges';
import {
  countryTally,
  familyLabel,
  groupRounds,
  groupTargets,
  matrixCell,
  matrixColumns,
  networkMix,
  parseSkipped,
  probeRequestSummary,
  skipNotes,
  targetDetail,
} from './matrix';

const target = (
  key: string,
  kind: ProbeMatrixTarget['kind'],
  byCountry: ProbeMatrixTarget['reachability']['byCountry'] = [],
): ProbeMatrixTarget => ({
  key,
  kind,
  ref: key.split(':')[1] ?? '',
  label: key,
  address: null,
  node: null,
  detail: kind === 'edge' ? 'published · upcloud' : 'x',
  enabled: true,
  reachability: { byCountry, updatedAt: null },
});

describe('groupTargets', () => {
  const all = [target('custom:c1', 'custom'), target('edge:e1', 'edge'), target('edge:e2', 'edge')];
  it('orders edges first and drops empty groups', () => {
    const g = groupTargets(all);
    expect(g.map((x) => x.kind)).toEqual(['edge', 'custom']);
    expect(g[0]?.targets.map((t) => t.key)).toEqual(['edge:e1', 'edge:e2']);
  });
  it('applies the key filter', () => {
    const g = groupTargets(all, (k) => k === 'edge:e2');
    expect(g).toHaveLength(1);
    expect(g[0]?.targets.map((t) => t.key)).toEqual(['edge:e2']);
  });
});

describe('matrixColumns', () => {
  it('shows every country, or only one (a country page)', () => {
    expect(matrixColumns(['AA', 'BB'])).toEqual(['AA', 'BB']);
    expect(matrixColumns(['AA', 'BB'], 'bb')).toEqual(['BB']);
    expect(matrixColumns(['AA', 'BB'], 'CC')).toEqual([]);
  });
});

describe('matrixCell', () => {
  it('says "Not probed" without a row for the country', () => {
    expect(matrixCell(target('edge:e1', 'edge'), 'AA')).toMatchObject({
      probed: false,
      label: 'Not probed',
      tone: 'muted',
    });
  });
  it('puts the verdict and the extra paths in words', () => {
    const t = target('edge:e1', 'edge', [
      {
        country: 'AA',
        verdict: 'unreachable',
        v6Verdict: 'reachable',
        nameVerdict: 'mixed',
        okVantages: 0,
        failVantages: 1,
        lastAt: '2026-01-01T00:00:00.000Z',
      },
    ]);
    const c = matrixCell(t, 'AA');
    expect(c.label).toBe('Unreachable');
    expect(c.tone).toBe('danger');
    expect(c.extras).toEqual(['IPv6 reachable', 'by hostname mixed']);
    expect(c.vantages).toBe('0 ok, 1 failing vantage');
  });
});

describe('skipped entries', () => {
  it('maps the UDP refusal to words', () => {
    expect(parseSkipped('edge:abc: probe.udp_unsupported')).toEqual({
      key: 'edge:abc',
      code: 'probe.udp_unsupported',
      words: 'not probed (UDP)',
    });
  });
  it('never shows a bare code for an unknown reason', () => {
    const p = parseSkipped('relay:r1: probe.something_new');
    expect(p.key).toBe('relay:r1');
    expect(p.words).not.toContain('_');
    expect(p.words).not.toContain('probe.');
  });
  it('builds notes and a summary line', () => {
    const skipped = ['edge:a: probe.udp_unsupported', 'edge:b: probe.budget_exhausted'];
    expect(skipNotes(skipped)['edge:a']).toBe('not probed (UDP)');
    expect(probeRequestSummary({ runIds: ['1'], skipped })).toContain('1 probe run requested');
    expect(probeRequestSummary({ runIds: ['1', '2'], skipped: [] })).toBe('2 probe runs requested');
  });
});

describe('small labels', () => {
  it('folds vantage results per country', () => {
    const base = {
      asn: null,
      network: null,
      vantageClass: 'unknown' as const,
      rttMs: null,
      error: null,
      control: false,
    };
    expect(
      countryTally([
        { ...base, country: 'AA', ok: true },
        { ...base, country: 'AA', ok: false },
        { ...base, country: 'BB', ok: true },
      ]),
    ).toMatchObject([
      { country: 'AA', control: false, ok: 1, fail: 1 },
      { country: 'BB', control: false, ok: 1, fail: 0 },
    ]);
    // A control vantage is counted apart, after the checked countries, even for the same code.
    expect(
      countryTally([
        { ...base, country: 'DE', ok: true, control: true },
        { ...base, country: 'AA', ok: false },
        { ...base, country: 'DE', ok: false },
      ]),
    ).toMatchObject([
      { country: 'AA', control: false, ok: 0, fail: 1 },
      { country: 'DE', control: false, ok: 0, fail: 1 },
      { country: 'DE', control: true, ok: 1, fail: 0 },
    ]);
  });
  it("says which networks a country's results came from", () => {
    const base = { asn: null, network: null, rttMs: null, error: null, control: false };
    const [ir] = countryTally([
      { ...base, country: 'IR', ok: true, vantageClass: 'eyeball' },
      { ...base, country: 'IR', ok: false, vantageClass: 'eyeball' },
      { ...base, country: 'IR', ok: true, vantageClass: 'datacenter' },
    ]);
    expect(ir).toMatchObject({ home: 2, datacentre: 1, unknown: 0 });
    expect(networkMix(ir!)).toBe('2 home, 1 data centre');
    expect(networkMix({ home: 0, datacentre: 3, unknown: 1 })).toBe('3 data centre, 1 not known');
    // A source that does not tag its vantages: nothing to say.
    expect(networkMix({ home: 0, datacentre: 0, unknown: 4 })).toBe('');
  });
  it('labels the address family', () => {
    expect(familyLabel(4)).toBe('IPv4');
    expect(familyLabel(null)).toBe('by hostname');
  });
  it('puts an edge detail in words', () => {
    expect(targetDetail({ kind: 'edge', detail: 'published · adopted' })).toContain('Imported');
    expect(targetDetail({ kind: 'custom', detail: '198.51.100.9:443' })).toBe('198.51.100.9:443');
  });
  it('puts a base domain detail in words', () => {
    expect(targetDetail({ kind: 'domain', detail: '1' })).toBe('Base domain of 1 front');
    expect(targetDetail({ kind: 'domain', detail: '3' })).toBe('Base domain of 3 fronts');
    expect(targetDetail({ kind: 'domain', detail: '0' })).toBe('No front uses it now');
  });
  it('groups base domains right after the edges', () => {
    const g = groupTargets([
      target('custom:c1', 'custom'),
      target('domain:d1', 'domain'),
      target('edge:e1', 'edge'),
    ]);
    expect(g.map((x) => x.kind)).toEqual(['edge', 'domain', 'custom']);
  });
});

describe('groupRounds', () => {
  const run = (id: string, roundId: string | null, requestedAt: string, status = 'finished') =>
    ({
      id,
      roundId,
      requestedAt,
      status,
    }) as unknown as ProbeRunAdmin;
  it('groups the runs of one request, newest round first, and keeps old runs alone', () => {
    const rounds = groupRounds([
      run('a', 'r2', '2026-10-18T10:00:02Z', 'running'),
      run('b', 'r2', '2026-10-18T10:00:01Z'),
      run('c', 'r1', '2026-10-18T09:00:00Z'),
      run('d', null, '2026-10-17T09:00:00Z'),
      run('e', null, '2026-10-17T08:00:00Z'),
      run('f', 'r1', '2026-10-18T08:59:59Z'),
    ]);
    expect(rounds.map((r) => [r.roundId, r.runs.map((x) => x.id), r.open])).toEqual([
      ['r2', ['a', 'b'], true],
      ['r1', ['c', 'f'], false],
      [null, ['d'], false],
      [null, ['e'], false],
    ]);
    expect(rounds[0]!.requestedAt).toBe('2026-10-18T10:00:01Z');
    expect(rounds[1]!.requestedAt).toBe('2026-10-18T08:59:59Z');
  });
});
