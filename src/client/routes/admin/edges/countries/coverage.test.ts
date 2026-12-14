import { expect, test } from 'vitest';
import type { CountryViewCoverage, ProbeSourceHealth } from '@shared/contracts/edges';
import { checkCoverage } from './coverage';

const now = Date.UTC(2026, 10, 1);
const coverage: CountryViewCoverage = {
  asked: true,
  windowMs: 600000,
  sources: [{ source: 'globalping', lastAt: now - 300000, fresh: true }],
};
test('coverage reports check configuration and age separately', () => {
  expect(checkCoverage(coverage, [], false, now)).toMatchObject({
    label: 'Scheduled checks off',
    age: 'Last answer 5 min ago',
  });
  expect(checkCoverage({ ...coverage, asked: false }, [], true, now).label).toBe('Checks off here');
  expect(checkCoverage({ ...coverage, sources: [] }, [], true, now).label).toBe(
    'No source enabled',
  );
});
test('a failed source, a stale answer and an unanswered country are distinct', () => {
  const quiet = {
    ...coverage,
    sources: [{ source: 'globalping', lastAt: now - 300000, fresh: false }],
  };
  const failed = { source: 'globalping', failing: true } as ProbeSourceHealth;
  expect(checkCoverage(quiet, [failed], true, now).label).toBe('Sources unavailable');
  expect(checkCoverage(quiet, [], true, now).label).toBe('No recent answers');
  expect(
    checkCoverage(
      { ...quiet, sources: [{ source: 'globalping', lastAt: null, fresh: false }] },
      [],
      true,
      now,
    ).label,
  ).toBe('Waiting for evidence');
  expect(checkCoverage(coverage, [], true, now).label).toBe('1 of 1 source current');
});
