<script lang="ts">
  /**
   * Admin -> Servers -> Countries (`/admin/servers/countries`): one card per
   * censored country (its pill, "N of M ways in reachable · K networks
   * checked", its 24-hour bars and the ways in that fail there), then "Ways in
   * by country": every address in use against every country, worst first
   * (`?all=1` shows every row). Each card opens the country (CountryPage).
   *
   * The numbers are ONE count (countriesWords.ts): the cards read the summary's
   * totals and the matrix reads each country's view, which the server builds
   * from the same addresses, so a card and its column always agree.
   *
   * The censored-country list and Delivery are under Settings -> Advanced ->
   * Countries; one line at the foot (below the table) leads there.
   */
  import Settings2 from '@lucide/svelte/icons/settings-2';
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { useQueryClient } from '@tanstack/svelte-query';
  import {
    edgeKeys,
    countryViewSummaryQuery,
    countryViewsQuery,
    probeHistoryQuery,
  } from '@client/lib/edgesApi';
  import { countryName } from '@client/lib/countries';
  import { router } from '@client/stores/router.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import StatTiles from '../../servers/ui/StatTiles.svelte';
  import MoreText from '../components/MoreText.svelte';
  import EmptyState from '../../servers/ui/EmptyState.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import { edgesPaths } from '../lib/routes';
  import CountriesNav from './CountriesNav.svelte';
  import CountryCard from './CountryCard.svelte';
  import WaysMatrix from './WaysMatrix.svelte';
  import {
    COUNTRY_MANAGE_LINE,
    COUNTRY_MANAGE_LINK,
    countryPriority,
    blockedIn,
    countriesMeta,
    countryPill,
    failingLine,
    networksChecked,
    waysLine,
    waysMatrix,
  } from './countriesWords';
  import { keysCard } from './keyWords';
  import { coverageNote, switchNotes } from './words';

  const qc = useQueryClient();
  const summary = countryViewSummaryQuery();
  const history = probeHistoryQuery();
  const ordered = $derived(
    [...(summary.data?.countries ?? [])].sort(
      (a, b) => countryPriority(a.totals) - countryPriority(b.totals),
    ),
  );
  const first = $derived(ordered[0]);
  const codes = $derived(ordered.map((c) => c.country));
  const refresh = () =>
    Promise.all([qc.invalidateQueries({ queryKey: edgeKeys.countries }), history.refetch()]);
  const views = countryViewsQuery(() => codes);
  const matrix = $derived(waysMatrix(views.views));
  const viewOf = (code: string) => views.views.find((v) => v.country === code);
  const barsOf = (code: string) =>
    history.data?.countries.find((c) => c.country === code)?.bars ?? null;
  const manageHref = edgesPaths.settings({ group: 'countries' });
  let now = $derived(summary.data?.generatedAt ?? Date.now());
</script>

<CountriesNav current="countries" />

<PageHeader title="Countries" updatedAt={summary.dataUpdatedAt} onRefresh={refresh}>
  {#snippet meta()}
    <span>
      {summary.data
        ? countriesMeta(ordered.map((c) => c.totals))
        : summary.isError
          ? 'Unavailable'
          : 'Loading'}
    </span>
  {/snippet}
  {#snippet primary()}
    {#if first && countryPriority(first.totals) <= 2}
      <Link
        href={edgesPaths.country(first.country)}
        class="text-primary inline-flex min-h-11 items-center text-sm font-semibold hover:underline"
      >
        Review {countryName(first.country, 'en') || first.country} →
      </Link>
    {/if}
  {/snippet}
</PageHeader>

{#if summary.isPending}
  <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
    {#each [0, 1, 2, 3] as i (i)}<Skeleton class="h-36 w-full rounded-xl" />{/each}
  </div>
{:else if summary.isError}
  <p class="text-destructive text-sm">
    The countries could not be read. <button class="min-h-11 underline" onclick={refresh}>
      Try again
    </button>
  </p>
{:else if summary.data}
  {@const s = summary.data}
  {@const notes = switchNotes(s.switches, null)}
  {#if s.countries.length === 0}
    <EmptyState
      title="No censored country yet"
      body="Add a country to choose where to check addresses and how to deliver keys."
      action={{ label: 'Add a country', onclick: () => router.navigate(manageHref) }}
    />
  {:else}
    {#if !s.switches.render || !s.switches.steering || !s.switches.countryChecks}
      <p class="mb-3 text-sm">
        {!s.switches.render
          ? 'Members receive no fronted addresses.'
          : 'Delivery does not steer members away from blocked addresses.'}
        <Link href={manageHref} class="text-primary font-medium hover:underline">
          Review delivery
        </Link>
      </p>
    {/if}
    <ul class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Censored countries">
      {#each ordered as c (c.country)}
        {@const view = viewOf(c.country)}
        <li class="min-w-0">
          <CountryCard
            code={c.country}
            pill={countryPill(c.totals)}
            ways={waysLine(c.totals, networksChecked(view))}
            bars={barsOf(c.country)}
            failing={failingLine(c.totals, view ? blockedIn(matrix, c.country) : [])}
            blocked={c.totals.addresses.blocked > 0}
            note={c.totals.originsAtRisk
              ? 'All ways in are blocked on at least one node.'
              : !c.totals.addresses.proven &&
                  c.totals.addresses.unknown &&
                  c.probes.asked &&
                  !c.probes.sources.some((source) => source.fresh)
                ? 'No recent outside results.'
                : coverageNote(c.probes, s.sources, s.switches.probes, now)}
          />
        </li>
      {/each}
    </ul>

    <div class="mt-4">
      {#if views.error}
        <p role="alert" class="text-destructive mb-2 text-sm">
          Some country details are unavailable. The table may be incomplete.
          <button class="min-h-11 underline" onclick={refresh}>Try again</button>
        </p>
      {/if}
      {#if !views.error || matrix.rows.length}
        <WaysMatrix {matrix} loading={views.pending} />
      {/if}
    </div>
  {/if}

  {#if notes.length && s.countries.length}
    <details class="group mt-3 text-[13px]">
      <summary class="flex min-h-11 cursor-pointer items-center gap-2 font-medium hover:underline">
        {s.switches.probes ? 'Check and delivery settings' : 'Scheduled checks are off'} · {notes.length}
        {notes.length === 1 ? 'notice' : 'notices'}
        <span aria-hidden="true" class="group-open:rotate-180">▾</span>
      </summary>
      <div class="text-muted-foreground space-y-1 pb-2">
        {#each notes as note (note)}<p>{note}</p>{/each}
        <Link
          href={edgesPaths.settings({ section: 'probes' })}
          class="text-primary font-medium hover:underline"
        >
          Reachability settings
        </Link>
      </div>
    </details>
  {/if}
  <div class="mt-4">
    <Card label="Keys by country" icon={Settings2}>
      {@const keys = keysCard(s.keys, now)}
      <StatTiles stats={keys.stats} />
      <p
        class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-[13px] sm:px-[18px]"
      >
        <MoreText text={keys.text} />
      </p>
    </Card>
  </div>
{/if}

<p class="text-muted-foreground mt-5 text-[13px]">
  {COUNTRY_MANAGE_LINE}
  <Link href={manageHref} class="text-primary font-medium underline-offset-2 hover:underline">
    {COUNTRY_MANAGE_LINK}
  </Link>
</p>
