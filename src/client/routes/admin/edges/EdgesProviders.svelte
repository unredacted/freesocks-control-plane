<script lang="ts">
  /**
   * Provider accounts (`/admin/servers/providers`): the addresses used and the
   * spend against the monthly caps over every account, then one card per
   * account (state, addresses used, spend against its cap, the trust line). A
   * card opens the account page. `?add=1` opens Add a provider account (a step
   * dialog), on the provider `?provider=` names when there is one (a DNS
   * account first, say: it opens on Connect).
   * The old `?edit=new` redirects to `?add=1` (servers/lib/legacyRoutes.ts).
   */
  import { untrack } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { router } from '../../../stores/router.svelte';
  import { searchParam } from '../../../lib/urlState.svelte';
  import { invalidateProviders, providersQuery, providersUsageQuery } from '../../../lib/edgesApi';
  import { EDGE_PROVIDER_IDS, type EdgeProviderId } from '@shared/contracts/edges';
  import AdminListState from '../AdminListState.svelte';
  import SectionHeader from './components/SectionHeader.svelte';
  import ProviderAccountDialog from './forms/ProviderAccountDialog.svelte';
  import { edgesPaths } from './lib/routes';
  import { sortAccounts } from './providers/accountList';
  import { holdsAddresses } from './providers/accountWords';
  import { spendSummary, spendSummaryWords } from './providers/spendWords';
  import ProviderCard from './simple/ProviderCard.svelte';

  const qc = useQueryClient();
  const providers = providersQuery();
  const usage = providersUsageQuery();
  const add = searchParam('add');
  const presetParam = searchParam('provider');
  const preset = $derived(
    (EDGE_PROVIDER_IDS as readonly string[]).includes(presetParam.value ?? '')
      ? (presetParam.value as EdgeProviderId)
      : undefined,
  );

  const accounts = $derived(sortAccounts(providers.data?.accounts ?? []));
  const spend = $derived(spendSummaryWords(spendSummary(accounts)));
  const usageOf = (id: string) => usage.data?.accounts.find((u) => u.id === id) ?? null;
  const used = $derived(usage.data?.totals.liveEdges ?? null);
  // Only accounts that hold addresses count (a DNS account writes hostnames, it holds none).
  const capacity = $derived(
    usage.data
      ? usage.data.accounts.reduce((n, u) => {
          const acc = accounts.find((x) => x.id === u.id);
          return n + (u.enabled && (!acc || holdsAddresses(acc)) ? u.maxLiveEdges : 0);
        }, 0)
      : null,
  );

  // The dialog follows `?add=1`; closing it clears the address.
  let addOpen = $state(false);
  let addSeen = '';
  $effect(() => {
    const v = add.value;
    if (v === addSeen) return;
    addSeen = v;
    addOpen = v === '1';
  });
  $effect(() => {
    if (!addOpen && untrack(() => add.value) === '1') {
      add.value = null;
      presetParam.value = null;
    }
  });

  function onCreated(accountId: string) {
    invalidateProviders(qc);
    router.navigate(edgesPaths.provider(accountId));
  }
</script>

<SectionHeader
  title="Providers"
  description={[
    used !== null && capacity !== null
      ? `${used} of ${capacity} addresses used across your accounts.`
      : 'The accounts FCP creates addresses in.',
    ...spend,
  ].join(' ')}
>
  {#snippet actions()}
    <!-- Every template in one list (the old Advanced -> Templates). -->
    <Button size="sm" variant="outline" onclick={() => router.navigate(edgesPaths.templates())}>
      All templates
    </Button>
    <Button size="sm" onclick={() => (add.value = '1')}>Add account</Button>
  {/snippet}
</SectionHeader>

{#if providers.isPending}
  <div class="space-y-2" role="status">
    <span class="sr-only">Loading provider accounts</span>
    <Skeleton class="h-16 w-full" />
    <Skeleton class="h-16 w-full" />
  </div>
{:else if providers.isError}
  <AdminListState error={providers.error} onRetry={() => void providers.refetch()} />
{:else if accounts.length === 0}
  <div class="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
    <p class="mx-auto max-w-prose">
      A provider account is one set of credentials at a cloud or CDN provider, plus where FCP
      creates addresses. It becomes trusted when a real session first tries one of its addresses.
    </p>
    <Button class="mt-4" size="sm" onclick={() => (add.value = '1')}>Add account</Button>
  </div>
{:else}
  <ul class="space-y-2" aria-label="Provider accounts">
    {#each accounts as a (a.id)}
      <li><ProviderCard account={a} usage={usageOf(a.id)} /></li>
    {/each}
  </ul>
{/if}

<ProviderAccountDialog bind:open={addOpen} provider={preset ?? null} {onCreated} />
