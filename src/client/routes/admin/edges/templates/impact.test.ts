import { describe, expect, test } from 'vitest';
import { templateImpact } from './impact';

const shared = {
  provider: 'upcloud' as const,
  id: 'base',
  name: 'Standard',
  accountId: null,
  isDefault: true,
  paramsHash: 'a',
};
const alternate = { ...shared, id: 'alternate', isDefault: false, paramsHash: 'b' };
const location = {
  label: 'East',
  defaultTemplateId: null,
  qualified: true,
  qualifiedTemplateHash: 'a',
};
const account = {
  id: 'one',
  name: 'One',
  provider: shared.provider,
  defaultTemplateId: null,
  locations: [
    location,
    { ...location, label: 'West', defaultTemplateId: 'alternate', qualifiedTemplateHash: 'b' },
    { ...location, label: 'South', qualified: false },
  ],
};
const all = [shared, alternate];

describe('location trust impact', () => {
  test('resolves default users and skips overrides and untrusted locations for retest', () => {
    expect(templateImpact([account], all, shared)).toEqual({
      users: ['One'],
      places: ['One · East', 'One · South'],
      retest: ['One · East'],
    });
    expect(templateImpact([account], all, alternate).retest).toEqual(['One · West']);
  });
  test('matching evidence may need a retest even with another default', () => {
    const oldProof = { ...account, defaultTemplateId: 'alternate' };
    expect(templateImpact([oldProof], all, shared)).toEqual({
      users: [],
      places: [],
      retest: ['One · East'],
    });
  });
  test('a rename preserves trust and an account-specific default only affects that account', () => {
    expect(
      templateImpact([account], all, shared, { ...shared, paramsChanged: false }).retest,
    ).toEqual([]);
    const other = { ...account, id: 'two', name: 'Two' };
    expect(
      templateImpact([account, other], all, null, {
        provider: shared.provider,
        accountId: 'two',
        isDefault: true,
        paramsChanged: true,
      }).retest,
    ).toEqual(['Two · East']);
  });
});
