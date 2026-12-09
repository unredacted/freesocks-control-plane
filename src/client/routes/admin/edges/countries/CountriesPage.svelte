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
   * Countries; one line at the foot (and More) leads there.
   */
  import Settings2 from '@lucide/svelte/icons/settings-2';
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import {
    countryViewSummaryQuery,
    countryViewsQuery,
    probeHistoryQuery,
  } from '@client/lib/edgesApi';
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
    COUNTRY_MANAGE_MENU,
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

  const summary = countryViewSummaryQuery();
  const history = probeHistoryQuery();
  const codes = $derived(summary.data?.countries.map((c) => c.country) ?? []);
  const views = countryViewsQuery(() => codes);
  const matrix = $derived(waysMatrix(views.views));
  const viewOf = (code: string) => views.views.find((v) => v.country === code);
  const barsOf = (code: string) =>
    history.data?.countries.find((c) => c.country === code)?.bars ?? null;
  const manageHref = edgesPaths.settings({ group: 'countries' });
  let now = $derived(summary.data?.generatedAt ?? Date.now());
</script>

<CountriesNav current="countries" />

<PageHeader title="Countries" updatedAt={summary.dataUpdatedAt} onRefresh={() => summary.refetch()}>
  {#snippet meta()}
    <span>
      {summary.data ? countriesMeta(summary.data.countries.map((c) => c.totals)) : 'Loading'}
    </span>
  {/snippet}
  {#snippet menu()}
    <DropdownMenu.Item onSelect={() => router.navigate(manageHref)}>
      {COUNTRY_MANAGE_MENU}
    </DropdownMenu.Item>
  {/snippet}
</PageHeader>

{#if summary.isPending}
  <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
    {#each [0, 1, 2, 3] as i (i)}<Skeleton class="h-36 w-full rounded-xl" />{/each}
  </div>
{:else if summary.isError}
  <p class="text-destructive text-sm">The countries could not be read. Try again shortly.</p>
{:else if summary.data}
  {@const s = summary.data}
  {@const notes = switchNotes(s.switches, null)}
  {#if notes.length > 0}
    <div class="bg-muted/50 mb-4 rounded-xl border px-4 py-2.5 text-[13px]">
      {#each notes as n (n)}<p class="m-0">{n}</p>{/each}
      <Link href={edgesPaths.settings()} class="font-medium underline underline-offset-2">
        Settings
      </Link>
    </div>
  {/if}

  {#if s.countries.length === 0}
    <EmptyState
      title="No censored country yet"
      body="Add one and FCP checks your ways in from there, and hands members there the ones that work."
      action={{ label: 'Add a country', onclick: () => router.navigate(manageHref) }}
    />
  {:else}
    <ul class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Censored countries">
      {#each s.countries as c (c.country)}
        {@const view = viewOf(c.country)}
        <li class="min-w-0">
          <CountryCard
            code={c.country}
            pill={countryPill(c.totals)}
            ways={waysLine(c.totals, networksChecked(view))}
            bars={barsOf(c.country)}
            failing={failingLine(c.totals, view ? blockedIn(matrix, c.country) : [])}
            blocked={c.totals.addresses.blocked > 0}
            note={coverageNote(c.probes, s.sources, s.switches.probes, now)}
          />
        </li>
      {/each}
    </ul>

    <div class="mt-4">
      <WaysMatrix {matrix} loading={views.pending} />
    </div>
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
