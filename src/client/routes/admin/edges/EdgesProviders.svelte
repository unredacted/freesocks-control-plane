<script lang="ts">
  /**
   * Provider accounts (`/admin/servers/providers`). Header (PageHeader): the
   * title, one line ("3 accounts · about 64 EUR this month"), "+ Account" and
   * More (All templates). Then one card per account (providers/AccountCard:
   * its pill, what it makes and where, In use with its spares and this month
   * against its limit; while it is not ready, one line and one button). A card
   * opens the account page. Words: providers/providerWords.ts.
   *
   * A card's button: "Test it" on an account that is not trusted opens Front a
   * node (`?front=1&account=<id>`) with that account's place picked, so the
   * run makes its first test address; on an account whose credentials were
   * never tested or failed it runs the credential test; on one that is off it
   * turns it on.
   *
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
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { router } from '../../../stores/router.svelte';
  import { searchParam, setSearchParams } from '../../../lib/urlState.svelte';
  import { invalidateProviders, providersQuery, providersUsageQuery } from '../../../lib/edgesApi';
  import { EDGE_PROVIDER_IDS, type EdgeProviderId } from '@shared/contracts/edges';
  import AdminListState from '../AdminListState.svelte';
  import EmptyState from '../servers/ui/EmptyState.svelte';
  import PageHeader from '../servers/ui/PageHeader.svelte';
  import ProviderAccountDialog from './forms/ProviderAccountDialog.svelte';
  import { edgesPaths } from './lib/routes';
  import AccountCard from './providers/AccountCard.svelte';
  import { sortAccounts } from './providers/accountList';
  import { headerLine, type NextAction } from './providers/providerWords';
  import { useAccountActions } from './providers/useAccountActions.svelte';
  import FrontNodeDialog from './simple/FrontNodeDialog.svelte';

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

  // Front a node, opened by "Test it" for one account.
  const frontOpen = $derived(frontParam.value === '1' || runParam.value !== '');
  function closeFront() {
    setSearchParams({ front: null, account: null, run: null });
    invalidateProviders(qc);
  }

  let busyId = $state<string | null>(null);
  function onNext(id: string, action: NextAction) {
    if (action === 'address') {
      setSearchParams({ front: '1', account: id, run: null });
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
    <Button onclick={() => (add.value = '1')}>
      <Plus aria-hidden="true" />
      Account
    </Button>
  {/snippet}
  {#snippet menu()}
    <DropdownMenu.Item onSelect={() => router.navigate(edgesPaths.templates())}>
      All templates
    </DropdownMenu.Item>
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
    title="No provider account yet"
    body="Add one and FCP can make addresses that hide your nodes."
    action={{ label: 'Add an account', onclick: () => (add.value = '1') }}
  />
{:else}
  <ul class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3" aria-label="Provider accounts">
    {#each accounts as a (a.id)}
      <li>
        <AccountCard
          account={a}
          counts={countsOf(a.id)}
          busy={busyId === a.id}
          onNext={(action) => onNext(a.id, action)}
        />
      </li>
    {/each}
  </ul>
{/if}

<ProviderAccountDialog bind:open={addOpen} provider={preset ?? null} {onCreated} />

{#if frontOpen}
  <FrontNodeDialog
    open={frontOpen}
    runId={runParam.value || null}
    account={accountParam.value || null}
    onRunCreated={(id) => setSearchParams({ run: id, front: null })}
    onClose={closeFront}
  />
{/if}
