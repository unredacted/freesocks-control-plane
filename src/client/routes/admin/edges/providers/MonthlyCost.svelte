<script lang="ts">
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import type { EdgeProviderAccountAdmin } from '@shared/contracts/edges';
  import { edgesPaths } from '../lib/routes';
  import { monthlyCost } from './providerWords';

  let { account, settings = false }: { account: EdgeProviderAccountAdmin; settings?: boolean } =
    $props();
  const estimate = $derived(monthlyCost(account.cost));
</script>

<div
  class={cn(
    'flex flex-wrap items-center justify-between gap-x-5 rounded-xl border px-4 py-3 text-sm [overflow-wrap:anywhere]',
    estimate.warning ? 'bg-warning-soft border-warning/40' : 'bg-card',
  )}
>
  <div>
    <h2 class="font-display m-0 text-base font-bold">{estimate.title}</h2>
    <p class="mt-1">{estimate.detail} {estimate.limit}.</p>
  </div>
  {#if !settings}
    <Link
      href={edgesPaths.provider(account.id, { tab: 'settings', part: 'cost' })}
      class="text-primary inline-flex min-h-11 items-center text-[13px] font-semibold hover:underline"
    >
      Review prices and limit →
    </Link>
  {/if}
</div>
