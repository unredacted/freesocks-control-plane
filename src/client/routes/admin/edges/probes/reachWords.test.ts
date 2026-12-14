/**
 * Reachability's words and model: a cell per verdict, rows named by their
 * address (never an id), grouped with glossary words, worst row first, a
 * source's pill, and the page's one line.
 */
import { describe, expect, it } from 'vitest';
import type { ProbeMatrixTarget } from '@shared/contracts/edges';
import {
  APP_CHECK,
  CHART_VIEWS,
  FCP_COLUMN,
  REACH_GROUPS,
  chartSeriesLabel,
  chartTiles,
  comparedWith,
  failedShare,
  reachCountry,
  probeButton,
  reachCell,
  reachGroups,
  reachMeta,
  rowWorst,
  sourcePill,
  targetName,
  targetWhere,
} from './reachWords';

const at = '2026-12-07T10:00:00.000Z';
const target = (
  key: string,
  kind: ProbeMatrixTarget['kind'],
  verdicts: Record<string, 'reachable' | 'unreachable' | 'mixed' | 'unknown'> = {},
  over: Partial<ProbeMatrixTarget> = {},
): ProbeMatrixTarget => ({
  key,
  kind,
  ref: key.split(':')[1] ?? '',
  label: `${key} label`,
  address: `${key.split(':')[1]}.example`,
  node: kind === 'edge' || kind === 'relay' ? 'node-a' : null,
  detail: kind === 'edge' ? 'published · prov' : kind === 'domain' ? '3' : 'x',
  enabled: true,
  reachability: {
    updatedAt: at,
    byCountry: Object.entries(verdicts).map(([country, verdict]) => ({
      country,
      verdict,
      okVantages: 1,
      failVantages: 0,
      lastAt: at,
    })),
  },
  ...over,
});

describe('a cell', () => {
  it('reads the verdict in words, and says when a country never checked it', () => {
    const t = target('edge:a', 'edge', {
      IR: 'unreachable',
      RU: 'mixed',
      CN: 'unknown',
      TR: 'reachable',
    });
    expect(reachCell(t, 'IR')).toEqual({ state: 'bad', label: 'Unreachable' });
    expect(reachCell(t, 'RU')).toEqual({ state: 'warn', label: 'Some networks' });
    expect(reachCell(t, 'CN')).toEqual({ state: 'none', label: 'Not known' });
    expect(reachCell(t, 'TR')).toEqual({ state: 'ok', label: 'Reachable' });
    expect(reachCell(t, 'DE')).toEqual({ state: 'none', label: 'Not checked' });
  });
});

describe('a row', () => {
  it('is named by its address, else the label; its second line names the node and its use', () => {
    expect(targetName(target('edge:a', 'edge'))).toBe('a.example');
    expect(targetName(target('edge:a', 'edge', {}, { address: null }))).toBe('edge:a label');
    expect(targetWhere(target('edge:a', 'edge'))).toBe('node-a · Published');
    expect(targetWhere(target('relay:r', 'relay'))).toBe('node-a · Checked every round');
    expect(targetWhere(target('domain:d', 'domain'))).toBe('3 names under it');
    expect(targetWhere(target('custom:c', 'custom', {}, { enabled: false }))).toBe(
      'Checked on demand',
    );
  });

  it('worst cell over the shown countries; a row never checked there reads none', () => {
    const t = target('edge:a', 'edge', { IR: 'unreachable', RU: 'reachable' });
    expect(rowWorst(t, ['IR', 'RU'])).toBe('bad');
    expect(rowWorst(t, ['RU'])).toBe('ok');
    expect(rowWorst(t, ['CN'])).toBe('none');
  });
});

describe('groups', () => {
  it('use the glossary words, in order, empty ones left out, worst row first', () => {
    expect(REACH_GROUPS.map((g) => g.label)).toEqual([
      'Fronted addresses',
      "Nodes' own addresses",
      'Base domains',
      'Custom targets',
    ]);
    const groups = reachGroups(
      [
        target('edge:b', 'edge', { IR: 'reachable' }),
        target('edge:a', 'edge', { IR: 'unreachable' }),
        target('custom:c', 'custom', { IR: 'reachable' }),
      ],
      ['IR'],
    );
    expect(groups.map((g) => g.kind)).toEqual(['edge', 'custom']);
    expect(groups[0]!.targets.map((t) => t.key)).toEqual(['edge:a', 'edge:b']);
  });

  it('one country keeps only the rows it has a verdict on', () => {
    const groups = reachGroups(
      [
        target('edge:a', 'edge', { IR: 'reachable' }),
        target('edge:b', 'edge', { RU: 'reachable' }),
      ],
      ['IR', 'RU'],
      'IR',
    );
    expect(groups[0]!.targets.map((t) => t.key)).toEqual(['edge:a']);
  });
});

describe('the page', () => {
  it("a source's pill is its state, the reason stays in the detail", () => {
    expect(sourcePill({ label: 'Failing: credential refused', tone: 'danger' })).toEqual({
      kind: 'bad',
      label: 'Failing',
    });
    expect(sourcePill({ label: 'Working', tone: 'success' })).toEqual({
      kind: 'ok',
      label: 'Working',
    });
    expect(sourcePill({ label: 'No runs yet', tone: 'muted' }).kind).toBe('muted');
  });

  it('one line, FCP own check not counted as a country; Probe now counts what is picked', () => {
    expect(
      reachMeta({
        countries: ['IR', 'RU', 'XX'],
        targets: [target('edge:a', 'edge')],
        sources: [],
      }),
    ).toBe('0 sources · 1 address from 2 countries');
    expect(probeButton(0)).toBe('Probe now');
    expect(probeButton(2)).toBe('Probe 2 now');
  });
});

describe('Results over time and run history words', () => {
  const name = (c: string) =>
    ({ DE: 'Germany', FR: 'France', NL: 'Netherlands', IR: 'Iran' })[c] ?? c;

  it('names the App check, never "FCP", in the column and per country', () => {
    expect(APP_CHECK).toBe('App check');
    expect(FCP_COLUMN.startsWith('App check:')).toBe(true);
    expect(reachCountry('XX', name)).toBe('App check');
    expect(reachCountry('IR', name)).toBe('Iran');
  });

  it('says control countries in plain words', () => {
    expect(comparedWith([], name)).toBe('');
    expect(comparedWith(['DE'], name)).toBe('compared with Germany');
    expect(comparedWith(['DE', 'FR'], name)).toBe('compared with Germany and France');
    expect(comparedWith(['DE', 'FR', 'NL'], name)).toBe(
      'compared with Germany, France and Netherlands',
    );
  });

  it('tiles count networks and drop the share when nothing answered (never a lone dot)', () => {
    expect(failedShare(0, 0)).toBeNull();
    expect(failedShare(1, 3)).toBe('25%');
    expect(chartTiles({ runs: 4, ok: 3, fail: 1 })).toEqual([
      { label: 'Runs finished', value: 4 },
      { label: 'Networks reached', value: 3 },
      { label: 'Networks failed', value: 1 },
      { label: 'Failed share', value: '25%' },
    ]);
    const empty = chartTiles({ runs: 0, ok: 0, fail: 0 });
    expect(empty.map((t) => t.label)).toEqual([
      'Runs finished',
      'Networks reached',
      'Networks failed',
    ]);
    for (const t of empty) expect(String(t.value)).not.toBe('·');
  });

  it('chips and legend in plain words: networks, not vantages', () => {
    expect(CHART_VIEWS.map((v) => v.label)).toEqual(['Failed by country', 'Reached and failed']);
    expect(chartSeriesLabel('ok')).toBe('networks that reached it');
    expect(chartSeriesLabel('fail')).toBe('networks that failed');
    for (const w of [
      ...CHART_VIEWS.map((v) => v.label),
      chartSeriesLabel('ok'),
      chartSeriesLabel('fail'),
    ])
      expect(w).not.toMatch(/vantage|—/);
  });
});
