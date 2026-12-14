<script lang="ts">
  import type { OriginAdmin } from '@shared/contracts/edges';
  import { providersQuery } from '@client/lib/edgesApi';

  interface Props {
    relay: OriginAdmin;
    accountId?: string | null;
    locationId?: string | null;
    test: string;
    existing?: boolean;
    replacement?: boolean;
  }
  let {
    relay,
    accountId,
    locationId,
    test,
    existing = false,
    replacement = false,
  }: Props = $props();
  const providers = providersQuery();
  const account = $derived(providers.data?.accounts.find((a) => a.id === accountId));
  const location = $derived(account?.locations.find((l) => l.id === locationId));
</script>

<dl
  class="my-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 rounded-lg border p-3 text-[13px] [overflow-wrap:anywhere]"
>
  <dt class="text-muted-foreground">Node</dt>
  <dd class="font-medium">
    {relay.label ?? (relay.origin.kind === 'panel-node' ? relay.origin.nodeName : relay.slug)}
  </dd>
  <dt class="text-muted-foreground">Test</dt>
  <dd>{test}</dd>
  {#if replacement}
    <dt class="text-muted-foreground">Replacements</dt>
    <dd>{relay.rotationsToday} of {relay.maxRotationsPerDay} today</dd>
  {/if}
  {#if !existing}
    <dt class="text-muted-foreground">Daily quota</dt>
    <dd>
      {#if account}
        {account.name} · {account.allocationsToday}
        {account.dailyAllocationBudget > 0 ? `of ${account.dailyAllocationBudget}` : '(no limit)'} allocated
        today
      {:else}
        Provider quota unknown
      {/if}
    </dd>
    {#if !location?.pricing}
      <dt class="text-muted-foreground">Cost</dt>
      <dd>Price unavailable. A new address may add to the provider bill.</dd>
    {/if}
  {/if}
</dl>
