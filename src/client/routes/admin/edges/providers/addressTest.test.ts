import { describe, expect, test } from 'vitest';
import type { SetupPlanSet } from '@shared/contracts/edges';
import { testAccounts, testTargets } from './addressTest';

const set: SetupPlanSet = {
  picks: ['central', 'east', 'south'].map((id, i) => ({
    accountId: i === 0 ? 'one' : 'two',
    locationId: id,
    provider: 'upcloud',
    locationKey: id,
    label: id,
  })),
  targets: [
    { locationId: 'east', listenerKey: 'a' },
    { locationId: 'east', listenerKey: 'b' },
    { locationId: 'south', listenerKey: 'c' },
  ],
  uncovered: [],
  tooLarge: false,
  problems: [],
  reduced: [],
};

describe('testing an address through an account', () => {
  test('a picked account must actually receive a planned address', () => {
    expect(testTargets(set, 'one')).toBe(0);
    expect(testTargets(set, 'two')).toBe(3);
  });
  test('reports the combined daily allowance and a manual hold across locations', () => {
    const account = {
      id: 'two',
      name: 'Example',
      allocationsToday: 3,
      dailyAllocationBudget: 5,
      cost: null,
      locations: [
        { id: 'east', label: 'East', qualified: false, autoQualifyHold: false },
        { id: 'south', label: 'South', autoQualifyHold: true, qualified: false },
      ],
    };
    expect(testAccounts(set, [account])).toEqual([
      {
        id: 'two',
        name: 'Example',
        usage: '3 of 5',
        count: 3,
        limit: 'Monthly limit unknown',
        overBudget: true,
        held: ['South'],
        untrusted: ['East'],
      },
    ]);
    expect(testAccounts(set, [])[0]?.usage).toBe('Daily limit unknown');
  });
});
