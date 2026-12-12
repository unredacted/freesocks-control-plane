<script lang="ts">
  /**
   * Admin -> Servers -> Countries -> one country
   * (`/admin/servers/countries/<CC>[?tab=]`): "Can members here connect?"
   * A header (back link, large flag, name, pill, one meta line, one sentence;
   * Check now probes its ways in; Mark an address), then one tab at a time
   * (CountryTabs, ./sections.ts):
   *
   *   Overview        affected addresses, 24-hour bars and delivery settings
   *   Addresses       every address from here, one pill each, opening into why
   *   SNIs            what a sample member here gets, then the SNIs of each transport
   *   Reachability    the outside checks of its addresses from here, with each one's
   *                   24-hour bars, and a picked one's runs (`?target=`)
   *   More: Country lists | Checks from here | Exit
   *
   * The old `?section=` addresses are mapped by servers/lib/legacyRoutes.ts.
   *
   * Props: code: string (ISO 3166-1 alpha-2, upper case)
   * Words: ./countryWords.ts, ./countriesWords.ts, ./words.ts (pure, unit-tested).
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { countryName } from '@client/lib/countries';
  import {
    countryViewQuery,
    invalidateCountries,
    probeHistoryQuery,
    requestProbes,
  } from '@client/lib/edgesApi';
  import { searchParam } from '@client/lib/urlState.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { edgesPaths } from '../lib/routes';
  import ReachMatrix from '../probes/ReachMatrix.svelte';
  import RunHistory from '../probes/RunHistory.svelte';
  import { probeRequestSummary } from '../probes/matrix';
  import MemberSample from '../names/MemberSample.svelte';
  import { SAMPLE_UNLISTED } from '../names/lib/sampleWords';
  import CountryAddressesTab from './CountryAddressesTab.svelte';
  import CountryChecks from './CountryChecks.svelte';
  import CountryExit from './CountryExit.svelte';
  import CountryListsCard from './CountryListsCard.svelte';
  import CountryMarkAddress from './CountryMarkAddress.svelte';
  import CountryOverview from './CountryOverview.svelte';
  import CountrySnis from './CountrySnis.svelte';
  import CountryTabs from './CountryTabs.svelte';
  import { countryHeader } from './countryWords';
  import { countryTabOf } from './sections';

  interface Props {
    code: string;
  }
  let { code }: Props = $props();

  const qc = useQueryClient();
  const view = countryViewQuery(() => code);
  const history = probeHistoryQuery();
  let now = $derived(view.data?.generatedAt ?? Date.now());
  const tabParam = searchParam('tab');
  const tab = $derived(countryTabOf(tabParam.value));
  const target = searchParam('target');
  const name = $derived(countryName(code, 'en') || code);
  const header = $derived(view.data ? countryHeader(view.data, now) : null);
  const bars = $derived(history.data?.countries.find((c) => c.country === code)?.bars ?? null);
  /** This country's ways in, as probe targets. */
  const wayKeys = $derived(
    (view.data?.origins ?? []).flatMap((o) =>
      o.listeners.flatMap((l) =>
        l.addresses
          .filter((a) => a.kind === 'edge' && a.publication === 'published' && a.edgeId)
          .map((a) => `edge:${a.edgeId}`),
      ),
    ),
  );

  const checkNow = createMutation(() => ({
    mutationFn: () => requestProbes(wayKeys),
    onSuccess: () => invalidateCountries(qc),
  }));
</script>

<PageHeader
  title={name}
  flag={code}
  back={{ href: edgesPaths.countries(), label: 'Countries' }}
  status={header?.pill ?? null}
  verdict={header?.verdict ?? null}
  updatedAt={view.dataUpdatedAt}
  onRefresh={() => Promise.all([view.refetch(), history.refetch()])}
>
  {#snippet meta()}
    {#each header?.meta ?? [] as m (m)}<span>{m}</span>{/each}
  {/snippet}
  {#snippet primary()}
    {#if view.data}
      <CountryMarkAddress {code} origins={view.data.origins} listed={!!view.data.listed} />
      <Button
        class="min-h-11 sm:min-h-9"
        disabled={wayKeys.length === 0 || checkNow.isPending}
        title={wayKeys.length === 0 ? 'No way in is in use to check.' : undefined}
        onclick={() => checkNow.mutate()}
      >
        {checkNow.isPending ? 'Requesting…' : 'Check now'}
      </Button>
    {/if}
  {/snippet}
</PageHeader>
{#if checkNow.data || checkNow.isError}
  <p role="status" class="mb-3 text-sm" class:text-destructive={checkNow.isError}>
    {checkNow.isError
      ? edgeErrorMessage(checkNow.error)
      : checkNow.data && probeRequestSummary(checkNow.data)}
    <Link
      href={edgesPaths.country(code, { tab: 'reachability' })}
      class="text-primary font-medium hover:underline"
    >
      View checks
    </Link>
  </p>
{/if}

<CountryTabs
  {code}
  current={tab}
  counts={view.data
    ? {
        addresses: {
          n: view.data.totals.addresses.blocked,
          tone: view.data.totals.originsAtRisk > 0 ? 'bad' : 'warn',
        },
      }
    : {}}
/>

{#if view.isPending}
  <Skeleton class="h-40 w-full rounded-xl" />
{:else if view.isError}
  <p class="text-destructive text-sm">
    This country could not be read. <button
      class="min-h-11 underline"
      onclick={() => view.refetch()}
    >
      Try again
    </button>
  </p>
{:else if view.data}
  {@const v = view.data}
  {#if tab === 'overview'}
    <CountryOverview {code} view={v} {bars} {now} />
  {:else if tab === 'addresses'}
    <CountryAddressesTab {code} view={v} {now} />
  {:else if tab === 'snis'}
    <div class="mb-4">
      {#if v.listed}
        <MemberSample country={code} />
      {:else}
        <p class="text-muted-foreground text-sm">{SAMPLE_UNLISTED}</p>
      {/if}
    </div>
    <CountrySnis view={v} />
  {:else if tab === 'reachability'}
    <div class="mb-3 flex flex-wrap items-center justify-between gap-x-3 text-[13px]">
      <span>
        Outside checks measure individual connections. A failed check alone does not confirm a
        block.
      </span>
      <Link
        href={edgesPaths.reachability({ target: target.value || undefined })}
        class="text-primary inline-flex min-h-11 items-center font-medium hover:underline"
      >
        Check sources
      </Link>
    </div>
    <div
      class={target.value
        ? 'grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,24rem)]'
        : ''}
    >
      <ReachMatrix
        country={code}
        openTarget={target.value || null}
        onOpenTarget={(k) => (target.value = k ?? '')}
      />
      <RunHistory
        targetKey={target.value || null}
        country={code}
        onClose={() => (target.value = '')}
      />
    </div>
  {:else if tab === 'lists'}
    <CountryListsCard {code} />
  {:else if tab === 'checks'}
    <CountryChecks {code} view={v} />
  {:else if tab === 'exit'}
    <CountryExit {code} view={v} />
  {/if}
{/if}
