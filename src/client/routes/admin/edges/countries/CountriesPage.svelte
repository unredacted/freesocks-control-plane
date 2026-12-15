<script lang="ts">
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { useQueryClient } from '@tanstack/svelte-query';
  import {
    edgeKeys,
    countryPreferencesSummaryQuery,
    countryViewSummaryQuery,
    countryViewsQuery,
    probeHistoryQuery,
  } from '@client/lib/edgesApi';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { countryColumns } from './countryColumns';
  import { router } from '@client/stores/router.svelte';
  import UpdatedAgo from '../../UpdatedAgo.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import StatTiles from '../../servers/ui/StatTiles.svelte';
  import MoreText from '../components/MoreText.svelte';
  import EmptyState from '../../servers/ui/EmptyState.svelte';
  import { edgesPaths } from '../lib/routes';
  import DeliveryNotice from './DeliveryNotice.svelte';
  import { edgeSummary, exitSummary } from './preferencesWords';
  import WaysMatrix from './WaysMatrix.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { countryName } from '@client/lib/countries';
  import {
    COUNTRY_MANAGE_LINE,
    COUNTRY_MANAGE_LINK,
    countryCard,
    countryPriority,
    waysMatrix,
    wayCount,
  } from './countriesWords';
  import { keysCard } from './keyWords';

  const qc = useQueryClient();
  const summary = countryViewSummaryQuery();
  const prefs = countryPreferencesSummaryQuery();
  const history = probeHistoryQuery();
  const ordered = $derived(
    [...(summary.data?.countries ?? [])].sort(
      (a, b) => countryPriority(a.totals) - countryPriority(b.totals),
    ),
  );
  const codes = $derived(ordered.map((c) => c.country));
  const picked = searchParam('country');
  const selected = $derived(codes.includes(picked.value) ? picked.value : (codes[0] ?? ''));
  // Measure the panel before subscribing, including when the summary is cached.
  // A phone should never request four views just to discard three on mount.
  let compact = $state<boolean | undefined>();
  function measure(header: HTMLElement) {
    if (typeof ResizeObserver === 'undefined') {
      compact = false;
      return;
    }
    const update = () => (compact = header.getBoundingClientRect().width < 768);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(header);
    return { destroy: () => observer.disconnect() };
  }
  const visible = $derived(
    compact === undefined || !selected
      ? []
      : compact
        ? [selected]
        : countryColumns(codes, selected).visible,
  );
  const refresh = () =>
    Promise.all([
      // Only refresh the mounted comparison. Other pages keep their cached views.
      qc.refetchQueries({ queryKey: edgeKeys.countries, type: 'active' }, { cancelRefetch: false }),
      qc.invalidateQueries({ queryKey: edgeKeys.config }),
      history.refetch(),
      prefs.refetch(),
    ]);
  const views = countryViewsQuery(() => visible);
  const matrix = $derived(waysMatrix(views.views));
  const manageHref = edgesPaths.settings({ group: 'countries' });
</script>

<header use:measure class="mb-3 flex flex-wrap items-center justify-between gap-2">
  <h1 class="font-display text-xl font-bold">Countries</h1>
  {#if summary.dataUpdatedAt}<UpdatedAgo at={summary.dataUpdatedAt} onRefresh={refresh} />{/if}
</header>

{#if summary.isPending}
  <Skeleton class="h-36 w-full rounded-xl" />
{:else if summary.isError}
  <p role="alert" class="text-destructive text-sm">
    The countries could not be read. <button class="min-h-11 underline" onclick={refresh}>
      Try again
    </button>
  </p>
{:else if summary.data}
  {@const s = summary.data}
  {#if !ordered.length}
    <EmptyState
      title="No censored country yet"
      body="Add a country to choose where to check addresses and how to deliver keys."
      action={{ label: 'Add a country', onclick: () => router.navigate(manageHref) }}
    />
  {:else}
    <DeliveryNotice
      switches={s.switches}
      published={matrix.rows.length > 0 || ordered.some((c) => wayCount(c.totals) > 0)}
    />
    <!-- Every censored country first, worst first: how it is doing, then where its
         members go (exit and address locations, its Preferences tab). -->
    <ul class="bg-card mb-5 divide-y rounded-xl border text-sm" aria-label="Censored countries">
      {#if prefs.isError}
        <!-- A failed read never looks like a country with no preferences. -->
        <li role="alert" class="text-destructive px-4 py-2 text-[13px]">
          Where members go could not be read.
          <button class="min-h-11 underline" onclick={() => prefs.refetch()}>Try again</button>
        </li>
      {:else if prefs.data && !prefs.data.steering}
        <li class="text-warning px-4 py-2 text-[13px]">
          Delivery by country is off, so the preferences below do nothing yet.
        </li>
      {/if}
      {#each ordered as c (c.country)}
        {@const card = countryCard(c.totals)}
        {@const pref = prefs.data?.countries.find((p) => p.country === c.country)}
        <li class="px-4 py-2">
          <Link
            href={edgesPaths.country(c.country)}
            class="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1 hover:underline"
          >
            <Flag code={c.country} decorative />
            <span class="min-w-0 flex-1 basis-32 font-semibold">
              {countryName(c.country, 'en')}
            </span>
            <StatusPill kind={card.pill.kind} label={card.pill.label} />
            {#if card.ways}<span class="text-muted-foreground text-[13px]">{card.ways}</span>{/if}
            <span aria-hidden="true">›</span>
          </Link>
          {#if pref}
            <Link
              href={edgesPaths.country(c.country, { tab: 'preferences' })}
              class="text-muted-foreground inline-flex min-h-9 items-center text-[13px] hover:underline"
            >
              Exit: {exitSummary(pref)} · Address locations: {edgeSummary(pref)}
            </Link>
          {/if}
        </li>
      {/each}
      <!-- A preference for a country no longer on the list still shows, to be changed. -->
      {#each (prefs.data?.countries ?? []).filter((p) => !codes.includes(p.country)) as pref (pref.country)}
        <li class="px-4 py-2">
          <Link
            href={edgesPaths.country(pref.country, { tab: 'preferences' })}
            class="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1 hover:underline"
          >
            <Flag code={pref.country} decorative />
            <span class="min-w-0 flex-1 basis-32 font-semibold">
              {countryName(pref.country, 'en')}
              <span class="text-muted-foreground font-normal">(not on the list)</span>
            </span>
            <span class="text-muted-foreground text-[13px]">
              Exit: {exitSummary(pref)} · Address locations: {edgeSummary(pref)}
            </span>
          </Link>
        </li>
      {/each}
    </ul>
    {#if views.error}
      <p role="alert" class="text-destructive mb-2 text-sm">
        Some country details are unavailable. Results may be incomplete.
        <button class="min-h-11 underline" onclick={refresh}>Try again</button>
      </p>
    {/if}
    <WaysMatrix
      {matrix}
      summary={s}
      {ordered}
      {selected}
      {visible}
      failed={!!views.error}
      views={views.views}
      history={history.data}
      loading={compact === undefined || views.pending}
    />
  {/if}

  <nav
    class="bg-card mt-5 divide-y rounded-xl border text-sm font-semibold"
    aria-label="Country tools"
  >
    {#each [{ label: 'Reachability', href: edgesPaths.reachability() }, { label: 'Country lists', href: edgesPaths.lists() }] as item (item.label)}
      <Link
        href={item.href}
        class="flex min-h-11 items-center justify-between px-4 hover:underline"
      >
        {item.label}<span aria-hidden="true">›</span>
      </Link>
    {/each}
    <details class="group">
      <summary
        class="flex min-h-11 cursor-pointer items-center justify-between px-4 hover:underline"
      >
        Keys by country<span aria-hidden="true" class="group-open:rotate-90">›</span>
      </summary>
      <Card label="Keys by country" class="rounded-none border-x-0 border-b-0 font-normal">
        {@const keys = keysCard(s.keys, s.generatedAt)}
        <StatTiles stats={keys.stats} />
        <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-[13px]">
          <MoreText text={keys.text} />
        </p>
      </Card>
    </details>
  </nav>
{/if}

<p class="text-muted-foreground mt-5 text-[13px]">
  {COUNTRY_MANAGE_LINE}
  <Link href={manageHref} class="text-primary font-medium hover:underline">
    {COUNTRY_MANAGE_LINK}
  </Link>
</p>
