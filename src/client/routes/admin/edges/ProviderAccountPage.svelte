<script lang="ts">
  /**
   * One provider account (`/admin/servers/providers/:id`), in the node page's
   * pattern: a header (back to Providers, the name, ONE state pill, the
   * provider and the dev chip, one line of facts, a one-sentence verdict, one
   * primary button and More) and three tabs (`?tab=`, providers/accountList.ts):
   *
   *   Overview    Action needed, This month, addresses in use, locations in
   *               short, recent activity (providers/AccountOverview.svelte)
   *   Locations   one compact row per location with its actions and details
   *               (providers/AccountLocations.svelte; `?location=` opens one)
   *   Settings    credentials, cost and its limit, on or off, then Advanced:
   *               limits, DNS, certificates, reach, templates, inventory,
   *               record (providers/AccountSettings.svelte; `?part=` opens a
   *               part, `?template=` the template editor)
   *
   * The old six tabs redirect (servers/lib/legacyRoutes.ts, `accountSearch`).
   * Words: providers/providerWords.ts.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Link from '@client/components/Link.svelte';
  import { Button, buttonVariants } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '../../../lib/api';
  import { router } from '../../../stores/router.svelte';
  import { searchParam, setSearchParams } from '../../../lib/urlState.svelte';
  import {
    deleteProvider,
    invalidateProviders,
    providerQuery,
    providersQuery,
    providersUsageQuery,
  } from '../../../lib/edgesApi';
  import AdminListState from '../AdminListState.svelte';
  import Chip from '../servers/ui/Chip.svelte';
  import PageHeader from '../servers/ui/PageHeader.svelte';
  import TabBar from '../servers/ui/TabBar.svelte';
  import FakeBadge from './components/FakeBadge.svelte';
  import { OPTIONAL_CREDENTIALS } from './forms/providerFields';
  import { providerLabel } from './lib/format';
  import {
    alertFor,
    observeAlerts,
    partitionAlerts,
    useAcknowledgments,
  } from '../servers/lib/acknowledgments.svelte';
  import { edgesPaths } from './lib/routes';
  import AccountLocations from './providers/AccountLocations.svelte';
  import AccountOverview from './providers/AccountOverview.svelte';
  import AccountSettings from './providers/AccountSettings.svelte';
  import DeleteDialog from './providers/DeleteDialog.svelte';
  import QualifyDialog from './providers/QualifyDialog.svelte';
  import RenameDialog from './providers/RenameDialog.svelte';
  import RotateCredentialsDialog from './providers/RotateCredentialsDialog.svelte';
  import {
    ACCOUNT_TAB_LABELS,
    ACCOUNT_TABS,
    accountPart,
    accountTab,
    type AccountTab,
  } from './providers/accountList';
  import { isTested } from './providers/accountWords';
  import {
    accountReadiness,
    taskHref,
    accountProblems,
    kindLine,
    type AccountProblem,
  } from './providers/providerWords';
  import { useAccountActions } from './providers/useAccountActions.svelte';
  import FrontNodeDialog from './simple/FrontNodeDialog.svelte';
  import UseOnNodeDialog from './providers/UseOnNodeDialog.svelte';

  interface Props {
    /** The provider account id from the route (`/admin/servers/providers/:id`). */
    id: string;
  }
  let { id }: Props = $props();

  const qc = useQueryClient();
  const account = providerQuery(() => id);
  const providers = providersQuery();
  const usage = providersUsageQuery();
  const acct = useAccountActions();
  const tabParam = searchParam('tab', 'overview');
  const partParam = searchParam('part');
  const locationParam = searchParam('location');
  const frontParam = searchParam('front');
  const runParam = searchParam('run');
  const tab = $derived(accountTab(tabParam.value));

  const a = $derived(account.data ?? null);
  const u = $derived(usage.data?.accounts.find((x) => x.id === id) ?? null);
  const others = $derived((providers.data?.accounts ?? []).filter((x) => x.id !== id));
  const notFound = $derived(account.error instanceof ApiCallError && account.error.status === 404);
  const accountNames = $derived(
    Object.fromEntries((providers.data?.accounts ?? []).map((x) => [x.id, x.name])),
  );
  const credentialFields = $derived(
    a
      ? [
          ...(providers.data?.credentialFields[a.provider] ?? Object.keys(a.credentialsSet)),
          ...(OPTIONAL_CREDENTIALS[a.provider] ?? []),
        ]
      : [],
  );

  const readiness = $derived(a ? accountReadiness(a) : null);
  const next = $derived(readiness?.next);
  const destination = $derived(next ? taskHref(id, next) : null);
  const atDestination = $derived(
    next?.action === 'locations'
      ? tab === 'locations' && (!next.locationId || locationParam.value === next.locationId)
      : next?.action === 'settings' && tab === 'settings' && partParam.value === next.part,
  );
  // Keep additional issues visible without repeating the main action.
  const prefs = useAcknowledgments();
  const source = $derived('account:' + id);
  const identify = (p: AccountProblem) => {
    const cost = a?.cost;
    if (p.key === 'limit' && cost)
      return alertFor(
        'provider',
        [`provider:${id}:cap`, 'warning', [cost.currency, cost.monthlyCap, cost.spend.monthly]],
        p.title,
        p.fact,
      );
    const location = a?.locations.find((l) => l.id === p.locationId);
    return alertFor(
      source,
      [
        p,
        location ? [location.checkError, location.observedAt] : [a?.lastTestError, a?.lastTestOkAt],
      ],
      p.title,
      p.fact,
    );
  };
  observeAlerts(
    () => source,
    () => (a && !account.isError ? accountProblems(a).map(identify) : null),
  );
  const secondary = $derived(
    a
      ? accountProblems(a).filter((p) => {
          if (next?.action === 'locations' && next.locationId)
            return p.locationId !== next.locationId;
          if (next?.action === 'settings' && next.part === 'cost') return p.action !== 'limit';
          return next?.action !== 'credentials' || p.action !== 'credentials';
        })
      : [],
  );
  const queue = $derived(partitionAlerts(secondary, identify, prefs()));
  const problems = $derived(queue.pending);
  const tabs = $derived(
    ACCOUNT_TABS.map((t) => ({
      id: t,
      label: ACCOUNT_TAB_LABELS[t],
      count:
        t === 'overview' && problems.length > 0
          ? problems.length
          : t === 'locations' && a
            ? a.locations.length
            : null,
      countTone: t === 'overview' ? ('warn' as const) : ('muted' as const),
    })),
  );
  const hrefOf = (t: AccountTab) => edgesPaths.provider(id, t === 'overview' ? {} : { tab: t });
  const pick = (t: AccountTab) =>
    setSearchParams({
      tab: t === 'overview' ? null : t,
      part: null,
      location: null,
      template: null,
    });

  // --- actions ---------------------------------------------------------------------------------------
  let qualifyOpen = $state(false);
  let rotateOpen = $state(false);
  let renameOpen = $state(false);
  let deleteOpen = $state(false);
  /** "Use on a node": the nodes this account's place can be added to. */
  let useOpen = $state(false);
  /** ...for one of its locations (a row's menu); null: the account. */
  let useLocation = $state<{ id: string; label: string } | null>(null);

  function test() {
    if (a) acct.test.mutate(a.id);
  }
  function toggle() {
    if (a) acct.setEnabled.mutate({ id: a.id, enabled: !a.enabled });
  }
  function runNext() {
    if (!a || !next) return;
    if (next.action === 'address') {
      useLocation = null;
      useOpen = true;
    } else if (next.action === 'credentials') test();
    else if (next.action === 'enable') toggle();
  }
  function onProblem(p: AccountProblem) {
    if (p.action === 'credentials') test();
    else if (p.action === 'limit') setSearchParams({ tab: 'settings', part: 'cost' });
    else if (p.action === 'location')
      setSearchParams({ tab: 'locations', location: p.locationId ?? null });
    else {
      useLocation = null;
      useOpen = true;
    }
  }
  const frontOpen = $derived(frontParam.value === '1' || runParam.value !== '');
  function closeFront() {
    setSearchParams({ front: null, run: null });
    invalidateProviders(qc);
  }
</script>

{#if account.isPending}
  <PageHeader
    title="Provider account"
    back={{ href: edgesPaths.providers(), label: 'Providers' }}
  />
  <div class="space-y-3" role="status">
    <span class="sr-only">Loading the account</span>
    <Skeleton class="h-24 w-full" />
    <Skeleton class="h-40 w-full" />
  </div>
{:else if notFound}
  <PageHeader
    title="Provider account"
    back={{ href: edgesPaths.providers(), label: 'Providers' }}
  />
  <AdminListState
    emptyText="This account no longer exists. Go back to Providers to pick or add one."
  />
{:else if account.isError || !a}
  <PageHeader
    title="Provider account"
    back={{ href: edgesPaths.providers(), label: 'Providers' }}
  />
  <AdminListState error={account.error} onRetry={() => void account.refetch()} />
{:else}
  <PageHeader
    title={a.name}
    status={readiness?.pill}
    verdict={readiness?.next ? readiness.line : null}
    class="[overflow-wrap:anywhere]"
    back={{ href: edgesPaths.providers(), label: 'Provider accounts' }}
  >
    {#snippet chips()}
      <Chip label={providerLabel(a.provider)} />
      <FakeBadge fake={a.fake} />
    {/snippet}
    {#snippet meta()}
      <span>{kindLine(a)}</span>
    {/snippet}
    {#snippet primary()}
      {#if destination && next}
        {#if !atDestination}
          <Link href={destination} class={buttonVariants()}>{next.button}</Link>
        {/if}
      {:else if next}
        <Button disabled={acct.test.isPending || acct.setEnabled.isPending} onclick={runNext}>
          {acct.test.isPending ? 'Testing' : next.button}
        </Button>
      {/if}
    {/snippet}
    {#snippet menu()}
      {#if next?.action !== 'credentials'}
        <DropdownMenu.Item disabled={acct.test.isPending} onSelect={test}>
          Test credentials
        </DropdownMenu.Item>
      {/if}
      <DropdownMenu.Item onSelect={() => (renameOpen = true)}>Rename</DropdownMenu.Item>
      <DropdownMenu.Item onSelect={() => (rotateOpen = true)}>
        Replace credentials
      </DropdownMenu.Item>
      {#if a.locations.length <= 1}
        <DropdownMenu.Item onSelect={() => (qualifyOpen = true)}>
          {a.qualified ? 'Remove trust' : 'Trust this account'}
        </DropdownMenu.Item>
      {/if}
      <DropdownMenu.Item onSelect={toggle}>{a.enabled ? 'Turn off' : 'Turn on'}</DropdownMenu.Item>
      <DropdownMenu.Separator />
      <DropdownMenu.Item class="text-destructive" onSelect={() => (deleteOpen = true)}>
        Delete account
      </DropdownMenu.Item>
    {/snippet}
  </PageHeader>

  <TabBar {tabs} current={tab} {hrefOf} onPick={pick} label="Account" testid="account-tabs" />

  {#if acct.test.isError && acct.test.variables === id}
    <p role="alert" class="bg-warning-soft mb-4 rounded-xl border border-warning/40 p-3 text-sm">
      Credential check interrupted. The saved result is from an earlier check. Retry in Settings.
    </p>
  {/if}

  {#if usage.isError && tab !== 'settings'}
    <p class="mb-3 text-sm" role="status">
      Address counts are unavailable. <button
        class="text-primary min-h-11 underline"
        onclick={() => void usage.refetch()}
      >
        Retry counts
      </button>
    </p>
  {/if}
  <div data-testid="account-tab-body">
    {#if tab === 'overview'}
      <AccountOverview
        account={a}
        counts={u}
        {problems}
        {identify}
        acknowledged={queue.acknowledged}
        {onProblem}
      />
    {:else if tab === 'locations'}
      <AccountLocations
        account={a}
        counts={u?.locations ?? []}
        {accountNames}
        openId={locationParam.value || null}
        onUse={(l) => {
          useLocation = l;
          useOpen = true;
        }}
      />
    {:else}
      <AccountSettings
        account={a}
        part={accountPart(partParam.value)}
        onTest={test}
        onReplace={() => (rotateOpen = true)}
        onToggle={toggle}
        onDelete={() => (deleteOpen = true)}
        testing={acct.test.isPending}
      />
    {/if}
  </div>

  <QualifyDialog
    bind:open={qualifyOpen}
    account={a}
    tested={isTested(a)}
    onQualify={acct.qualify}
  />
  <RenameDialog bind:open={renameOpen} account={a} taken={others.map((x) => x.name)} />
  <RotateCredentialsDialog
    bind:open={rotateOpen}
    account={a}
    {credentialFields}
    accounts={providers.data?.accounts ?? []}
  />
  <DeleteDialog
    bind:open={deleteOpen}
    kind="account"
    name={a.name}
    body="The stored credentials and settings are removed. FCP refuses while addresses still live in the account or another account writes DNS through it. Nothing at the provider is touched."
    run={() => deleteProvider(a.id)}
    ondeleted={() => {
      invalidateProviders(qc);
      toast.success('Account deleted');
      router.navigate(edgesPaths.providers(), { replace: true });
    }}
  />
  {#if frontOpen}
    <UseOnNodeDialog
      bind:open={useOpen}
      account={{ id: a.id, name: a.name }}
      location={useLocation}
      onFrontNew={() => setSearchParams({ front: '1', run: null })}
    />
    <FrontNodeDialog
      open={frontOpen}
      runId={runParam.value || null}
      account={a.id}
      onRunCreated={(rid) => setSearchParams({ run: rid, front: null })}
      onClose={closeFront}
    />
  {/if}
{/if}
