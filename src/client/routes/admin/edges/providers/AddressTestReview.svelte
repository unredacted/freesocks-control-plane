<script lang="ts">
  import type { EdgeProviderAccountAdmin, SetupPlanSet } from '@shared/contracts/edges';
  import { testAccounts } from './addressTest';

  let { set, accounts }: { set: SetupPlanSet; accounts: EdgeProviderAccountAdmin[] } = $props();
</script>

<section
  class="bg-warning-soft border-warning/40 space-y-2 rounded-xl border px-4 py-3 text-[13px] [overflow-wrap:anywhere]"
  aria-label="Address test"
>
  <h3 class="text-sm font-bold">
    Before you create {set.targets.length === 1 ? 'an address' : set.targets.length + ' addresses'}
  </h3>
  {#each testAccounts(set, accounts) as item (item.id)}
    <div>
      <p><strong>{item.name}</strong> · {item.count} planned</p>
      <p>Created today · {item.usage}</p>
      <p>
        {item.limit}. {#if item.overBudget}This would exceed the daily limit.{/if}
      </p>
      {#if item.untrusted.length}
        <p>A passing address test can grant trust in {item.untrusted.join(', ')}.</p>
      {/if}
      {#if item.held.length}
        <p>Trust must be restored manually in {item.held.join(', ')}.</p>
      {/if}
    </div>
  {/each}
  {#if !set.cost || set.cost.total.unpriced}
    <p>Check unknown prices with the provider. They do not count toward the monthly limit.</p>
  {/if}
  <p>
    <strong>Cleanup</strong> · Closing the window leaves the run active. Cancel before go-live to start
    cleanup. Check the provider for remaining charges.
  </p>
</section>
