<script lang="ts">
  /**
   * Admin -> Servers -> SNIs (`/admin/servers/snis`; docs/edges.md "The
   * page"): every SNI of every list, seen from one country. A country bar
   * (Everywhere, then the censored countries) picks the view (`?country=`);
   * on top, "What a member gets" there (MemberSample). Then three groups:
   *
   *   Preferred    that country's order: numbered, drag or Up / Down to change it
   *                (saved at once, `PUT sni/preferences`)
   *   Usable       names a port can hand out there; "Prefer" puts one last in the order
   *   Not usable   folded away, one short reason each
   *
   * One line per name (NameLine); a click opens its sheet (NameSheet,
   * `?sni=`) with the detail and every action.
   *
   * Wording and grouping: ./lib/sniPageWords.ts (pure, unit-tested).
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import * as Collapsible from '@client/components/ui/collapsible';
  import { Input } from '@client/components/ui/input';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import { familiesQuery, sniConfigQuery } from '@client/lib/sniApi';
  import { familyDetailsQueries } from '@client/lib/sniPageApi';
  import {
    invalidateSniPreferences,
    putSniPreferences,
    sniPreferenceKeys,
    sniPreferencesQuery,
  } from '@client/lib/sniPreferencesApi';
  import {
    MAX_SNI_PREFERENCES,
    SNI_PREFERENCE_EVERYWHERE as EVERYWHERE,
    type SniPreferenceView,
  } from '../../../../../shared/contracts/sniPreferences';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { cn } from '@client/lib/utils';
  import NameLine from './NameLine.svelte';
  import NameSheet from './NameSheet.svelte';
  import PreferredList from './PreferredList.svelte';
  import MemberSample from './MemberSample.svelte';
  import MoveNameDialog from './MoveNameDialog.svelte';
  import SnisHeader from './SnisHeader.svelte';
  import {
    NOT_USABLE_WORD,
    countryChips,
    countryTab,
    countryTabs,
    groupNames,
    notUsableSummary,
    offNetworkChip,
    pageNames,
    preferenceSavedWords,
    whereWords,
    withPreferred,
  } from './lib/sniPageWords';
  import { sniErrorWords } from './lib/words';

  const qc = useQueryClient();
  const uid = $props.id();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);

  const config = sniConfigQuery();
  let curated = $derived(config.data?.config.curatedCountries ?? []);
  let tabs = $derived(countryTabs(curated));
  const countryParam = searchParam('country', EVERYWHERE);
  let country = $derived(tabs.includes(countryParam.value) ? countryParam.value : EVERYWHERE);
  const sniParam = searchParam('sni');

  const families = familiesQuery();
  const details = familyDetailsQueries(() => families.data?.families ?? []);
  let names = $derived(pageNames(details.details));

  // --- the country's order: saved at once, shown at once ---------------------------------------
  const prefs = sniPreferencesQuery(() => country);
  // Orders waiting to be saved, by country (a country not here shows the server's).
  let queued = $state<Record<string, string[]>>({});
  let shownPrefs = $derived.by((): SniPreferenceView | null => {
    const server = prefs.data ?? null;
    const mine = queued[country];
    if (!mine) return server;
    const known = new Map((server?.names ?? []).map((n) => [n.name, n.state]));
    return {
      country,
      spread: server?.spread ?? 3,
      names: mine.map((name, i) => ({
        name,
        rank: i + 1,
        state: known.get(name) ?? 'active',
      })),
    };
  });
  let order = $derived(
    (shownPrefs?.names ?? [])
      .slice()
      .sort((a, b) => a.rank - b.rank)
      .map((n) => n.name),
  );
  // Saves run one at a time, every country's in turn; a move made while one
  // runs (here or on another country's tab) is saved right after it, so the
  // controls never wait (and never lose focus by being disabled). `before`
  // is each country's order when its first unsaved move was made.
  let saving = $state(false);
  const before: Record<string, string[]> = {};
  async function saveOrder(next: string[]) {
    const cc = country;
    if (!queued[cc]) before[cc] = order;
    queued = { ...queued, [cc]: next };
    if (saving) return;
    saving = true;
    try {
      for (let entry = Object.entries(queued)[0]; entry; entry = Object.entries(queued)[0]) {
        const [at, names] = entry;
        try {
          qc.setQueryData(sniPreferenceKeys.country(at), await putSniPreferences(at, names));
        } catch (e) {
          toast.error(sniErrorWords(codeOf(e)));
          queued = Object.fromEntries(Object.entries(queued).filter(([c]) => c !== at));
          delete before[at];
          continue;
        }
        // A move made while this one was on its way: save that next.
        if (queued[at] !== names) continue;
        const was = before[at] ?? [];
        queued = Object.fromEntries(Object.entries(queued).filter(([c]) => c !== at));
        delete before[at];
        if (was.length !== names.length) toast.success(preferenceSavedWords(at, was, names));
      }
    } finally {
      saving = false;
      // Every country: a name's state elsewhere can move with this order.
      invalidateSniPreferences(qc);
    }
  }

  // --- the groups ------------------------------------------------------------------------------
  let filter = $state('');
  let groups = $derived(groupNames(names, shownPrefs, country));
  const match = (name: string) => !filter.trim() || name.includes(filter.trim().toLowerCase());
  let usable = $derived(groups.usable.filter((u) => match(u.name)));
  let notUsable = $derived(groups.notUsable.filter((u) => match(u.name)));
  const PAGE = 50;
  let showAll = $state(false);
  let usableShown = $derived(showAll ? usable : usable.slice(0, PAGE));

  // --- the sheet -------------------------------------------------------------------------------
  let open = $derived(sniParam.value || null);
  let openPage = $derived(names.find((n) => n.row.name === open) ?? null);
  let openPref = $derived(groups.preferred.find((p) => p.name === open) ?? null);
  let openDetail = $derived(
    details.details.find((d) => d.family.slug === openPage?.list.slug) ?? null,
  );
  let openPorts = $derived(openDetail?.bindings ?? []);
  let openChecksFrom = $derived(openDetail?.vantage.enabled ? openDetail.vantage.countries : []);
  // "Find a list for it" from the sample: a name its list's cover site refuses.
  let fixing = $state<(typeof names)[number] | null>(null);
  let fixOpen = $state(false);

  // The country bar and chips come from the config: nothing country-shaped is
  // drawn without it, so a failed read is never shown as "no countries".
  let loading = $derived(
    config.isPending || families.isPending || (details.pending && names.length === 0),
  );
</script>

<SnisHeader current="snis" />

{#if config.isError}
  <p class="text-destructive text-sm">
    The SNI settings could not be read, so the countries are not known: {sniErrorWords(
      codeOf(config.error),
    )}
  </p>
{:else}
  <div role="tablist" aria-label="Country" class="mb-4 flex flex-wrap gap-1 border-b">
    {#each tabs as cc (cc)}
      <button
        type="button"
        role="tab"
        aria-selected={country === cc}
        class={cn(
          'focus-visible:ring-ring/50 -mb-px min-h-9 border-b-2 px-3 text-sm outline-none focus-visible:ring-3',
          country === cc
            ? 'border-primary text-foreground font-medium'
            : 'text-muted-foreground hover:text-foreground border-transparent',
        )}
        onclick={() => (countryParam.value = cc)}
      >
        {countryTab(cc)}
      </button>
    {/each}
  </div>

  <div class="mb-6">
    <MemberSample
      country={country === EVERYWHERE ? null : country}
      onFix={(n) => {
        fixing = names.find((p) => p.row.name === n) ?? null;
        fixOpen = fixing !== null;
      }}
    />
  </div>

  {#if loading}
    <div class="space-y-3"><Skeleton class="h-6 w-48" /><Skeleton class="h-32 w-full" /></div>
  {:else if families.isError}
    <p class="text-destructive text-sm">{sniErrorWords(codeOf(families.error))}</p>
  {:else if (families.data?.families.length ?? 0) === 0}
    <p class="text-muted-foreground text-sm">
      No SNI list yet. Add one under Ports, or open a node under Nodes and choose "Add an SNI list"
      on its REALITY transport.
    </p>
  {:else}
    {#if details.error}
      <p class="text-destructive mb-3 text-sm">
        Some lists could not be read: {sniErrorWords(codeOf(details.error))}
      </p>
    {/if}

    <section class="mb-6 space-y-2" aria-labelledby={`${uid}-preferred`}>
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id={`${uid}-preferred`} class="text-base font-semibold">
          Preferred <span class="text-muted-foreground font-normal">{whereWords(country)}</span>
        </h2>
        {#if shownPrefs && order.length > 0}
          <span class="text-muted-foreground text-xs">
            Members get them in this order, shuffled in groups of {shownPrefs.spread}.
          </span>
        {/if}
      </div>
      {#if prefs.isPending}
        <Skeleton class="h-16 w-full" />
      {:else if prefs.isError}
        <p class="text-destructive text-sm">{sniErrorWords(codeOf(prefs.error))}</p>
      {:else if groups.preferred.length === 0}
        <p class="text-muted-foreground rounded-md border border-dashed px-3 py-4 text-sm">
          Nothing preferred {whereWords(country)} yet. Choose Prefer on a usable SNI below.
        </p>
      {:else}
        <PreferredList
          items={groups.preferred}
          {curated}
          onReorder={(next) => void saveOrder(next)}
          onOpen={(n) => (sniParam.value = n)}
        />
      {/if}
    </section>

    <section class="mb-6 space-y-2" aria-labelledby={`${uid}-usable`}>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 id={`${uid}-usable`} class="text-base font-semibold">
          Usable <span class="text-muted-foreground font-normal">{groups.usable.length}</span>
        </h2>
        <Input
          type="search"
          placeholder="Filter"
          aria-label="Filter SNIs"
          class="h-8 w-48"
          bind:value={filter}
        />
      </div>
      {#if usable.length === 0}
        <p class="text-muted-foreground text-sm">
          {filter ? 'No usable SNI matches.' : `No other SNI is usable ${whereWords(country)}.`}
        </p>
      {:else}
        <ul class="divide-y rounded-md border" aria-label="Usable">
          {#each usableShown as u (u.name)}
            <li class="flex items-center gap-2 px-3 py-1.5">
              <NameLine
                name={u.name}
                status={u.status}
                chips={countryChips(u.page.row, curated)}
                offNetwork={offNetworkChip(u.page.row)}
                list={u.page.list.label}
                onOpen={() => (sniParam.value = u.name)}
              />
              {#if prefs.data}
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={saving || order.length >= MAX_SNI_PREFERENCES}
                  aria-label={`Prefer ${u.name} ${whereWords(country)}`}
                  onclick={() => void saveOrder(withPreferred(order, u.name))}
                >
                  Prefer
                </Button>
              {/if}
            </li>
          {/each}
        </ul>
        {#if usable.length > usableShown.length}
          <Button variant="ghost" size="sm" onclick={() => (showAll = true)}>
            Show all {usable.length}
          </Button>
        {/if}
      {/if}
    </section>

    {#if groups.notUsable.length > 0}
      <Collapsible.Root>
        <section aria-labelledby={`${uid}-not-usable`} class="space-y-2">
          <h2 id={`${uid}-not-usable`} class="text-base font-semibold">
            <Collapsible.Trigger
              class="group flex min-h-9 w-full flex-wrap items-baseline gap-x-2 text-start"
            >
              <ChevronRight
                class="size-4 self-center transition-transform group-data-[state=open]:rotate-90"
                aria-hidden="true"
              />
              Not usable
              <span class="text-muted-foreground font-normal">{groups.notUsable.length}</span>
              <span class="text-muted-foreground text-xs font-normal">
                {notUsableSummary(groups.notUsable)}
              </span>
            </Collapsible.Trigger>
          </h2>
          <Collapsible.Content>
            {#if notUsable.length === 0}
              <p class="text-muted-foreground text-sm">No SNI matches.</p>
            {:else}
              <ul class="divide-y rounded-md border" aria-label="Not usable">
                {#each notUsable as n (n.name)}
                  <li class="flex items-center gap-2 px-3 py-1.5">
                    <NameLine
                      name={n.name}
                      reason={NOT_USABLE_WORD[n.reason]}
                      chips={countryChips(n.page.row, curated)}
                      offNetwork={n.reason === 'off_network' ? null : offNetworkChip(n.page.row)}
                      list={n.page.list.label}
                      onOpen={() => (sniParam.value = n.name)}
                    />
                  </li>
                {/each}
              </ul>
            {/if}
          </Collapsible.Content>
        </section>
      </Collapsible.Root>
    {/if}
  {/if}
{/if}

<NameSheet
  name={open}
  page={openPage}
  {country}
  {curated}
  rank={openPref?.rank ?? null}
  preferState={openPref?.state ?? null}
  ports={openPorts}
  checksFrom={openChecksFrom}
  onClose={() => (sniParam.value = null)}
/>
{#if fixing}
  <MoveNameDialog bind:open={fixOpen} slug={fixing.list.slug} names={[fixing.row.name]} />
{/if}
