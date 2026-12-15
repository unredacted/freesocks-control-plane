<script lang="ts">
  /**
   * Admin -> Servers -> Countries -> one country
   * (`/admin/servers/countries/<CC>[?tab=]`): "Can members here connect?"
   * A header (back link, large flag, name;
   * Check now probes its ways in; Mark an address), then one tab at a time
   * (CountryTabs, ./sections.ts):
   *
   *   Members get     (Overview, no `?tab=`) what one member here gets (MemberSample,
   *                   "Try another member"), then affected addresses, 24-hour bars
   *                   and delivery settings
   *   Addresses       every address from here, one pill each, opening into why
   *   SNIs            the SNIs here, searchable across nodes (the member sample is on
   *                   Members get)
   *   Reachability    the outside checks of its addresses from here, with each one's
   *                   24-hour bars, and a picked one's runs (`?target=`)
   *   Preferences     exit locations and edge locations for this country
   *                   (CountryPreferences, also embeddable elsewhere)
   *   More: Country lists | Checks from here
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
    edgeKeys,
    countryViewQuery,
    invalidateCountries,
    probeHistoryQuery,
    requestProbes,
  } from '@client/lib/edgesApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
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
  import CountryListsCard from './CountryListsCard.svelte';
  import CountryMarkAddress from './CountryMarkAddress.svelte';
  import CountryOverview from './CountryOverview.svelte';
  import CountryPreferences from './CountryPreferences.svelte';
  import CountrySnis from './CountrySnis.svelte';
  import CountryTabs from './CountryTabs.svelte';
  import DeliveryNotice from './DeliveryNotice.svelte';
  import { countrySection } from './countryLinks';
  import { coverageLines } from './words';
  import { checkCoverage } from './coverage';
  import { wayCount } from './countriesWords';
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
  const address = searchParam('address');
  const source = searchParam('source');
  const all = searchParam('all');
  function closeHistory() {
    if (address.value) setSearchParams({ tab: 'addresses', target: null, source: null });
    else target.value = '';
  }
  const reachHref = $derived(
    edgesPaths.reachability({
      target: target.value || undefined,
      source: source.value || undefined,
    }) +
      (target.value || source.value ? '&' : '?') +
      'country=' +
      code,
  );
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
  back={{
    href: edgesPaths.countries() + '?country=' + code + (all.value === '1' ? '&all=1' : ''),
    label: 'Countries',
  }}
  updatedAt={view.dataUpdatedAt}
  onRefresh={() =>
    Promise.all([
      view.refetch(),
      history.refetch(),
      qc.invalidateQueries({ queryKey: edgeKeys.config }),
    ])}
>
  {#snippet primary()}
    {#if view.data}
      <CountryMarkAddress {code} origins={view.data.origins} listed={!!view.data.listed} />
      <Button
        class="min-h-11 sm:min-h-9"
        disabled={wayKeys.length === 0 || checkNow.isPending}
        title={wayKeys.length === 0 ? 'No published addresses to check.' : undefined}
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
      href={countrySection(code, 'reachability', all.value === '1')}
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
  {#if tab === 'overview' || tab === 'addresses'}
    <DeliveryNotice
      listed={!!v.listed}
      switches={v.switches}
      published={wayKeys.length > 0 || wayCount(v.totals) > 0}
      country={code}
    />
  {/if}
  {#if tab === 'overview'}
    <!-- The question this page answers first: what a member here gets. -->
    <section aria-label="What a member here gets" class="mb-5">
      {#if v.listed}
        <MemberSample country={code} origins={v.origins} />
      {:else}
        <p class="text-muted-foreground text-sm">{SAMPLE_UNLISTED}</p>
      {/if}
    </section>
  {/if}
  {#if tab === 'overview' || tab === 'addresses' || tab === 'reachability'}
    {@const coverage = checkCoverage(v.probes, v.sources, v.switches.probes, now)}
    <section aria-label="Address evidence" class="mb-3 space-y-1 text-sm">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 class="font-display text-lg font-bold">Address evidence</h2>
        <Link
          href={!v.switches.probes
            ? edgesPaths.settings({ field: 'probe.enabled' })
            : !v.probes.asked
              ? countrySection(code, 'checks', all.value === '1')
              : reachHref}
          class="text-primary inline-flex min-h-9 items-center text-[13px] font-medium hover:underline"
        >
          {coverage.label} →
        </Link>
      </div>
      <p class="text-muted-foreground text-[13px]">
        {[wayCount(v.totals) ? header?.pill.label : null, ...(header?.meta ?? []), coverage.age]
          .filter(Boolean)
          .join(' · ')}
      </p>
      {#if tab === 'reachability' && v.probes.asked && v.probes.sources.length}
        {#each coverageLines(v.probes, v.sources, v.switches.probes, now) as line (line)}
          <p class="text-muted-foreground text-[13px]">{line}</p>
        {/each}
      {/if}
      {#if header?.verdict}<p>{header.verdict}</p>{/if}
    </section>
  {/if}
  {#if tab === 'overview'}
    <CountryOverview {code} view={v} {bars} {now} />
  {:else if tab === 'addresses'}
    <CountryAddressesTab {code} view={v} {now} />
  {:else if tab === 'snis'}
    {#if v.listed}
      <p class="text-muted-foreground mb-3 text-[13px]">
        Which SNI one member gets, and why:
        <Link
          href={countrySection(code, 'overview', all.value === '1')}
          class="text-primary font-medium hover:underline"
        >
          Members get
        </Link>
      </p>
    {/if}
    <CountrySnis view={v} />
  {:else if tab === 'reachability'}
    <div class="space-y-4">
      <RunHistory targetKey={target.value || null} country={code} onClose={closeHistory} />
      <ReachMatrix
        country={code}
        openTarget={target.value || null}
        onOpenTarget={(key) => setSearchParams({ target: key, address: null })}
      />
    </div>
  {:else if tab === 'lists'}
    <CountryListsCard {code} />
  {:else if tab === 'checks'}
    <CountryChecks {code} view={v} />
  {:else if tab === 'preferences'}
    <CountryPreferences {code} />
  {/if}
{/if}
