<script lang="ts">
  /**
   * Provider accounts. Only credential tests and enabling write from the list.
   * URL state: `?add=1` opens Add a provider account (a step dialog), on the
   * provider `?provider=` names when there is one; `?front=1&account=` /
   * `?run=` Front a node and its run. The old `?edit=new` redirects to
   * `?add=1` (servers/lib/legacyRoutes.ts).
   */
  import { untrack } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import Plus from '@lucide/svelte/icons/plus';
  import Building from '@lucide/svelte/icons/building-2';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { router } from '../../../stores/router.svelte';
  import { searchParam, setSearchParams } from '../../../lib/urlState.svelte';
  import { invalidateProviders, providersQuery, providersUsageQuery } from '../../../lib/edgesApi';
  import { EDGE_PROVIDER_IDS, type EdgeProviderId } from '@shared/contracts/edges';
  import AdminListState from '../AdminListState.svelte';
  import InventoryFilter from '../servers/components/InventoryFilter.svelte';
  import EmptyState from '../servers/ui/EmptyState.svelte';
  import PagedRows from '../servers/ui/PagedRows.svelte';
  import PageHeader from '../servers/ui/PageHeader.svelte';
  import ProviderAccountDialog from './forms/ProviderAccountDialog.svelte';
  import { edgesPaths } from './lib/routes';
  import AccountCard from './providers/AccountCard.svelte';
  import { sortAccounts } from './providers/accountList';
  import { holdsAddresses } from './providers/accountWords';
  import { providerLabel } from './lib/format';
  import { accountReadiness, headerLine, type NextAction } from './providers/providerWords';
  import { useAccountActions } from './providers/useAccountActions.svelte';
  import FrontNodeDialog from './simple/FrontNodeDialog.svelte';
  import UseOnNodeDialog from './providers/UseOnNodeDialog.svelte';

  const qc = useQueryClient();
  const providers = providersQuery();
  const usage = providersUsageQuery();
  const acct = useAccountActions();
  const add = searchParam('add');
  const presetParam = searchParam('provider');
  const frontParam = searchParam('front');
  const accountParam = searchParam('account');
  const runParam = searchParam('run');
  const preset = $derived(
    (EDGE_PROVIDER_IDS as readonly string[]).includes(presetParam.value ?? '')
      ? (presetParam.value as EdgeProviderId)
      : undefined,
  );

  const accounts = $derived(sortAccounts(providers.data?.accounts ?? []));
  const countsOf = (id: string) => usage.data?.accounts.find((u) => u.id === id) ?? null;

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

  // "Use on a node" for one account: a fronted node gets it from its page, a new one is fronted here.
  let useFor = $state<{ id: string; name: string } | null>(null);
  let useOpen = $state(false);
  // Front a node, opened from "Use on a node" for one account.
  const frontOpen = $derived(frontParam.value === '1' || runParam.value !== '');
  function closeFront() {
    setSearchParams({ front: null, account: null, run: null });
    invalidateProviders(qc);
  }

  let busyId = $state<string | null>(null);
  function onNext(id: string, action: NextAction) {
    if (action === 'address') {
      const a = accounts.find((x) => x.id === id);
      useFor = { id, name: a?.name ?? 'this account' };
      useOpen = true;
      return;
    }
    busyId = id;
    const done = { onSettled: () => (busyId = null) };
    if (action === 'credentials') acct.test.mutate(id, done);
    else acct.setEnabled.mutate({ id, enabled: true }, done);
  }
</script>

<PageHeader title="Provider accounts">
  {#snippet meta()}
    {#if accounts.length > 0}<span>{headerLine(accounts)}</span>{/if}
  {/snippet}
  {#snippet primary()}
    <Link
      href={edgesPaths.templates()}
      class="text-primary inline-flex min-h-11 items-center px-2 text-sm font-medium hover:underline"
    >
      Templates
    </Link>
    {#if providers.isPending || providers.isError || accounts.length}
      <Button onclick={() => (add.value = '1')}><Plus aria-hidden="true" />Add account</Button>
    {/if}
  {/snippet}
</PageHeader>

{#if providers.isPending}
  <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3" role="status">
    <span class="sr-only">Loading provider accounts</span>
    <Skeleton class="h-32 w-full rounded-xl" />
    <Skeleton class="h-32 w-full rounded-xl" />
    <Skeleton class="h-32 w-full rounded-xl" />
  </div>
{:else if providers.isError}
  <AdminListState error={providers.error} onRetry={() => void providers.refetch()} />
{:else if accounts.length === 0}
  <EmptyState
    icon={Building}
    title="Connect your first provider"
    body="Forward connections by IP, serve them through a CDN or manage DNS records. Verifying credentials creates no addresses. You’ll review costs before creating one."
    action={{ label: 'Add an account', onclick: () => (add.value = '1') }}
  />
{:else}
  {#if usage.isError}
    <p role="status" class="mb-3 text-sm">
      Address counts are unavailable. <button
        class="text-primary min-h-11 underline"
        onclick={() => void usage.refetch()}
      >
        Retry counts
      </button>
    </p>
  {/if}
  <InventoryFilter
    rows={accounts}
    noun="accounts"
    placeholder="Name, provider or location"
    fields={(a) => [
      a.name,
      providerLabel(a.provider),
      a.provider,
      ...a.locations.map((l) => l.label),
    ]}
    filters={{
      'Needs attention': (a) => a.enabled && accountReadiness(a).next !== null,
      Ready: (a) => accountReadiness(a).next === null,
      Off: (a) => !a.enabled,
      'Incomplete pricing': (a) => holdsAddresses(a) && (!a.cost || a.cost.spend.unpriced > 0),
    }}
  >
    {#snippet children(visible, filterKey)}
      {#key filterKey}
        <PagedRows
          rows={visible}
          label="accounts"
          initialIndex={visible.findIndex((a) => a.id === accountParam.value)}
        >
          {#snippet children(page)}
            <div
              class="bg-card rounded-xl border [--account-cols:minmax(0,1.4fr)_minmax(0,1fr)_minmax(0,.7fr)_minmax(0,1.15fr)_11rem]"
            >
              <div
                class="text-muted-foreground hidden grid-cols-[var(--account-cols)] gap-3 border-b px-4 py-2 text-[11px] font-semibold uppercase md:grid"
                aria-hidden="true"
              >
                <span>Account</span><span>Readiness</span><span>In use</span><span>
                  Monthly cost
                </span>
              </div>
              <ul class="m-0 grid list-none divide-y p-0" aria-label="Provider accounts">
                {#each page as a (a.id)}
                  <li>
                    <AccountCard
                      account={a}
                      counts={countsOf(a.id)}
                      busy={busyId === a.id}
                      interrupted={acct.test.isError && acct.test.variables === a.id}
                      onNext={(action) => onNext(a.id, action)}
                    />
                  </li>
                {/each}
              </ul>
            </div>
          {/snippet}
        </PagedRows>
      {/key}
    {/snippet}
  </InventoryFilter>
{/if}

<ProviderAccountDialog bind:open={addOpen} provider={preset ?? null} {onCreated} />

{#if frontOpen}
  {#if useFor}
    {@const target = useFor}
    <UseOnNodeDialog
      bind:open={useOpen}
      account={target}
      onFrontNew={() => setSearchParams({ front: '1', account: target.id, run: null })}
    />
  {/if}
  <FrontNodeDialog
    open={frontOpen}
    runId={runParam.value || null}
    account={accountParam.value || null}
    onRunCreated={(id) => setSearchParams({ run: id, front: null })}
    onClose={closeFront}
  />
{/if}
