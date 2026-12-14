import type { EdgeProviderAccountAdmin, SetupPlanSet } from '@shared/contracts/edges';
import { dailyUsage, monthlyCost } from './providerWords';

/** A test must actually create a candidate for the requested account.
 * A location may be selected without the plan assigning it any transport. */
export function testTargets(set: SetupPlanSet, accountId: string) {
  const locations = new Set(
    set.picks.filter((p) => p.accountId === accountId).map((p) => p.locationId),
  );
  return set.targets.filter((t) => locations.has(t.locationId)).length;
}

type Account = Pick<
  EdgeProviderAccountAdmin,
  'id' | 'name' | 'allocationsToday' | 'dailyAllocationBudget' | 'cost'
> & {
  locations: readonly Pick<
    EdgeProviderAccountAdmin['locations'][number],
    'id' | 'label' | 'qualified' | 'autoQualifyHold'
  >[];
};

export function testAccounts(set: SetupPlanSet, accounts: readonly Account[]) {
  return [...new Set(set.picks.map((p) => p.accountId))].flatMap((id) => {
    const count = testTargets(set, id);
    if (!count) return [];
    const account = accounts.find((a) => a.id === id);
    const locations =
      account?.locations.filter((l) => set.targets.some((t) => t.locationId === l.id)) ?? [];
    const remaining =
      account && account.dailyAllocationBudget > 0
        ? Math.max(0, account.dailyAllocationBudget - account.allocationsToday)
        : null;
    return [
      {
        id,
        count,
        name: account?.name ?? 'Account details unavailable',
        usage: account ? dailyUsage(account) : 'Daily limit unknown',
        limit: monthlyCost(account?.cost).limit,
        overBudget: remaining !== null && remaining < count,
        held: locations.filter((l) => l.autoQualifyHold).map((l) => l.label),
        untrusted: locations.filter((l) => !l.qualified && !l.autoQualifyHold).map((l) => l.label),
      },
    ];
  });
}
