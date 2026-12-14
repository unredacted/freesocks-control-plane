<script lang="ts">
  /**
   * Admin -> Servers -> Countries -> Country lists (`/admin/servers/countries/lists`):
   * every community list FCP follows, what it holds, whether a version waits
   * for a person, and whether its source still confirms it. Each row opens
   * the list (ListPage). A lookup box at the bottom.
   *
   * All wording lives in ./listWords.ts (pure, unit-tested).
   */
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { filteredLists, listCountry } from './countryLinks';
  import { router } from '@client/stores/router.svelte';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Card, CardContent } from '@client/components/ui/card';
  import Link from '@client/components/Link.svelte';
  import { countryListsQuery } from '@client/lib/countryListsApi';
  import SectionHeader from '../components/SectionHeader.svelte';
  import { edgesPaths } from '../lib/routes';
  import CountriesNav from './CountriesNav.svelte';
  import ListDialog from './ListDialog.svelte';
  import ListLookup from './ListLookup.svelte';
  import { countryLabel } from './words';
  import {
    countsLine,
    diffLine,
    freshnessLine,
    listBadge,
    PREFER_BADGE,
    REGIME_WORDS,
    sourceLine,
  } from './listWords';

  const lists = countryListsQuery();
  const filter = searchParam('country');
  const country = $derived(listCountry(filter.value));
  const codes = $derived(
    [
      ...new Set([country, ...(lists.data?.lists ?? []).map((l) => l.country)].filter(Boolean)),
    ].sort(),
  );
  const visible = $derived(
    (lists.data?.lists ?? [])
      .filter((l) => !country || l.country === country)
      .sort((a, b) => Number(!!b.held) - Number(!!a.held)),
  );
  const held = $derived(visible.filter((l) => l.held).length);
  let adding = $state(false);
  let now = $state(Date.now());
</script>

<CountriesNav current="lists" />

<SectionHeader
  title="Country lists"
  description="Review community reports about addresses and names. SNI preferences are configured separately."
>
  {#snippet actions()}
    <Button
      class="max-sm:min-h-11"
      size="sm"
      disabled={!lists.data}
      onclick={() => (adding = true)}
    >
      Add a list
    </Button>
  {/snippet}
</SectionHeader>

{#if lists.isPending}
  <p class="text-muted-foreground text-sm">Loading…</p>
{:else if lists.isError}
  <p class="text-destructive text-sm">The lists could not be loaded.</p>
  <Button variant="outline" onclick={() => lists.refetch()}>Try again</Button>
{:else if lists.data}
  {#if !lists.data.enabled}
    <Card class="mb-4">
      <CardContent class="text-muted-foreground py-4 text-sm">
        Country lists are off. Nothing is fetched or read automatically, but you can still add lists
        and read them by hand.
        <Link
          href={edgesPaths.settings({ field: 'lists.enabled' })}
          class="underline underline-offset-2"
        >
          Turn them on in Settings.
        </Link>
      </CardContent>
    </Card>
  {/if}
  {#if codes.length}
    <div class="mb-3 flex flex-wrap items-center justify-between gap-2 text-sm">
      <span aria-live="polite" class="font-medium">
        {visible.length}
        {visible.length === 1 ? 'list' : 'lists'}{held ? ` · ${held} awaiting review` : ''}
      </span>
      <select
        aria-label="Filter by country"
        class="border-input bg-background min-h-11 max-w-full rounded-md border px-3 sm:min-h-9"
        value={country}
        onchange={(e) => (filter.value = e.currentTarget.value)}
      >
        <option value="">All countries</option>
        {#each codes as code (code)}<option value={code}>{countryLabel(code)}</option>{/each}
      </select>
    </div>
  {/if}
  {#if !visible.length && country}
    <p class="text-muted-foreground py-3 text-sm">
      No lists for {countryLabel(country)}.
      <button
        class="text-primary min-h-11 font-medium hover:underline"
        onclick={() => (filter.value = '')}
      >
        Show all countries
      </button>
    </p>
  {:else if lists.data.lists.length === 0}
    <Card>
      <CardContent class="text-muted-foreground py-8 text-center text-sm">
        No list yet. Add one by its address, or paste a copy.
      </CardContent>
    </Card>
  {:else}
    <ul class="bg-card divide-y overflow-hidden rounded-xl border" aria-label="Country lists">
      {#each visible as l (l.id)}
        {@const badge = listBadge(l)}
        <li>
          <Link
            href={filteredLists(country, l.id)}
            class="hover:bg-accent/40 focus-visible:ring-ring/50 flex min-h-14 items-center gap-3 px-4 py-3 outline-none focus-visible:ring-3 focus-visible:ring-inset [overflow-wrap:anywhere]"
          >
            <span class="min-w-0 flex-1">
              <span class="flex flex-wrap items-center gap-2">
                <span class="font-medium">{l.label}</span>
                <Badge variant={badge.tone}>{badge.label}</Badge>
                {#if l.preferNames}<Badge variant="secondary">{PREFER_BADGE}</Badge>{/if}
              </span>
              {#if l.held}
                <span class="mt-1 block text-sm font-medium">
                  {l.active ? 'Pending update' : 'First version'} · {countsLine(l.held.counts)}
                  {diffLine(l.held.diff) ?? ''}
                </span>
                <span class="text-muted-foreground block text-[13px]">
                  {l.active
                    ? 'Approval replaces the active version.'
                    : 'Approval activates the list’s first version.'}
                  {l.preferNames ? 'Review member preferences.' : ''}
                </span>
              {/if}
              <span class="text-muted-foreground mt-1 block text-sm">
                {countryLabel(l.country)}, {REGIME_WORDS[l.regime].label.toLowerCase()}.
                {sourceLine(l)}
              </span>
              <span class="text-muted-foreground block text-sm">
                {l.active ? 'Active · ' + countsLine(l.active.counts) : ''}
                {freshnessLine(l, lists.data.staleDays, now)}
              </span>
            </span>
            <ChevronRight
              class="text-muted-foreground size-4 shrink-0 rtl:rotate-180"
              aria-hidden="true"
            />
          </Link>
        </li>
      {/each}
    </ul>
  {/if}
  <ListLookup />
  <ListDialog
    bind:open={adding}
    defaultFetchHours={lists.data.defaultFetchHours}
    defaultCountry={country}
    onSaved={(id) => router.navigate(filteredLists(country, id))}
  />
{/if}
