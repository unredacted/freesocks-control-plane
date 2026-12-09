<script lang="ts">
  /**
   * Admin -> Servers -> SNIs (`/admin/servers/snis`; docs/edges.md "The
   * page"): every SNI of every list, seen from one country. First what needs
   * an operator (SniProblems: each row opens into its fix), then a row of
   * flags picks the country (Everywhere, then the censored countries;
   * `?country=`), then the SNIs in groups, each a card of rows with ONE pill
   * and a cell per censored country (SniTable):
   *
   *   Preferred    that country's order: numbered, drag or Up / Down to change
   *                it (saved at once, `PUT sni/preferences`)
   *   Usable       a transport can hand it out there; its menu's Prefer puts one last
   *                in the order
   *   Blocked      it will not work: marked blocked, blocked there, refused,
   *                off-network
   *   Not in use   folded: being checked, list off, no transport, retired
   *
   * A click on an SNI opens its sheet (NameSheet, `?sni=`) with the detail and
   * every action. "What a member gets" there is folded at the foot.
   *
   * Grouping and words: ./lib/snisModel.ts (pure, unit-tested); the reads
   * and the problems: ./lib/snisReader.svelte.ts (shared with the header).
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Ban from '@lucide/svelte/icons/ban';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import Hourglass from '@lucide/svelte/icons/hourglass';
  import ListOrdered from '@lucide/svelte/icons/list-ordered';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Input } from '@client/components/ui/input';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import { edgeConfigQuery } from '@client/lib/edgesApi';
  import { actOnNames, applyVantage, invalidateSni } from '@client/lib/sniApi';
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
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { edgesPaths } from '../lib/routes';
  import { drainLength } from '../simple/drainWords';
  import AdvancedFold from '../../servers/ui/AdvancedFold.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import EmptyState from '../../servers/ui/EmptyState.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import MemberSample from './MemberSample.svelte';
  import MoveNameDialog from './MoveNameDialog.svelte';
  import NameSheet from './NameSheet.svelte';
  import SniProblems from './SniProblems.svelte';
  import SniTable from './SniTable.svelte';
  import SnisHeader from './SnisHeader.svelte';
  import {
    inPlace,
    placeName,
    snisLine,
    snisView,
    type SniFix,
    type SniProblem,
    type SniRow,
  } from './lib/snisModel';
  import { snisReader } from './lib/snisReader.svelte';
  import {
    countryTab,
    preferenceSavedWords,
    retireBody,
    withPreferred,
    withoutPreferred,
  } from './lib/sniPageWords';
  import { sniErrorWords, vantageAppliedWords } from './lib/words';

  const qc = useQueryClient();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);

  const read = snisReader();
  let curated = $derived(read.curated);
  let tabs = $derived(read.tabs);
  const countryParam = searchParam('country', EVERYWHERE);
  let country = $derived(tabs.includes(countryParam.value) ? countryParam.value : EVERYWHERE);
  const sniParam = searchParam('sni');
  let names = $derived(read.names);

  // --- each country's order: saved at once, shown at once --------------------------------------
  const prefs = sniPreferencesQuery(() => country);
  // Orders waiting to be saved, by country (a country not here shows the server's).
  let queued = $state<Record<string, string[]>>({});
  const serverOrder = (cc: string): SniPreferenceView | null =>
    cc === country ? (prefs.data ?? null) : (read.orders.find((o) => o.country === cc) ?? null);
  const shownOrder = (cc: string): SniPreferenceView | null => {
    const server = serverOrder(cc);
    const mine = queued[cc];
    if (!mine) return server;
    const known = new Map((server?.names ?? []).map((n) => [n.name, n.state]));
    return {
      country: cc,
      spread: server?.spread ?? 3,
      names: mine.map((name, i) => ({ name, rank: i + 1, state: known.get(name) ?? 'active' })),
    };
  };
  const orderOf = (cc: string) =>
    (shownOrder(cc)?.names ?? [])
      .slice()
      .sort((a, b) => a.rank - b.rank)
      .map((n) => n.name);
  let shownPrefs = $derived(shownOrder(country));
  let order = $derived(orderOf(country));
  // Saves run one at a time, every country's in turn; a move made while one
  // runs is saved right after it, so the controls never wait (and never lose
  // focus by being disabled). `before` is each country's order when its
  // first unsaved move was made.
  let saving = $state(false);
  const before: Record<string, string[]> = {};
  async function saveOrder(cc: string, next: string[]) {
    if (!queued[cc]) before[cc] = orderOf(cc);
    queued = { ...queued, [cc]: next };
    if (saving) return;
    saving = true;
    try {
      for (let entry = Object.entries(queued)[0]; entry; entry = Object.entries(queued)[0]) {
        const [at, list] = entry;
        try {
          qc.setQueryData(sniPreferenceKeys.country(at), await putSniPreferences(at, list));
        } catch (e) {
          toast.error(sniErrorWords(codeOf(e)));
          queued = Object.fromEntries(Object.entries(queued).filter(([c]) => c !== at));
          delete before[at];
          continue;
        }
        if (queued[at] !== list) continue;
        const was = before[at] ?? [];
        queued = Object.fromEntries(Object.entries(queued).filter(([c]) => c !== at));
        delete before[at];
        if (was.length !== list.length) toast.success(preferenceSavedWords(at, was, list));
      }
    } finally {
      saving = false;
      // Every country: a name's state elsewhere can move with this order.
      invalidateSniPreferences(qc);
    }
  }

  // --- the groups ------------------------------------------------------------------------------
  let view = $derived(snisView(names, shownPrefs, country, curated, read.ranks));
  let filter = $state('');
  const match = (r: SniRow) => !filter.trim() || r.name.includes(filter.trim().toLowerCase());
  const PAGE = 50;
  let showAll = $state(false);
  let usable = $derived(view.rows.usable.filter(match));
  let usableShown = $derived(showAll ? usable : usable.slice(0, PAGE));
  let blocked = $derived(view.rows.blocked.filter(match));
  let idle = $derived(view.rows.idle.filter(match));
  let lists = $derived(read.families.data?.families.length ?? 0);

  // --- the sheet -------------------------------------------------------------------------------
  let open = $derived(sniParam.value || null);
  let openPage = $derived(names.find((n) => n.row.name === open) ?? null);
  let openPref = $derived(view.rows.preferred.find((p) => p.name === open) ?? null);
  let openDetail = $derived(
    read.details.details.find((d) => d.family.slug === openPage?.list.slug) ?? null,
  );
  let openPorts = $derived(openDetail?.bindings ?? []);
  let openChecksFrom = $derived(openDetail?.vantage.enabled ? openDetail.vantage.countries : []);
  let openState = $derived(shownPrefs?.names.find((n) => n.name === open)?.state ?? null);

  // --- fixes -----------------------------------------------------------------------------------
  let busy = $state(false);
  let fixing = $state<{ slug: string; name: string } | null>(null);
  let moveOpen = $state(false);
  let retireOpen = $state(false);
  const edgeConfig = edgeConfigQuery();
  let drain = $derived(
    edgeConfig.data ? drainLength(edgeConfig.data.config.sniDrainMinutes) : 'the SNI drain time',
  );
  async function run<T>(work: () => Promise<T>): Promise<T | null> {
    busy = true;
    try {
      return await work();
    } catch (e) {
      toast.error(sniErrorWords(codeOf(e)));
      return null;
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }
  function onFix(p: SniProblem, fix: SniFix) {
    const slug = p.listSlug;
    const name = p.subject;
    if (!name) return;
    switch (fix) {
      case 'unprefer':
        if (p.country) void saveOrder(p.country, withoutPreferred(orderOf(p.country), name));
        return;
      case 'recheck':
        if (slug)
          void run(() => actOnNames(slug, 'recheck', [name])).then(
            (r) => r && toast.success(`${name} is checked again now.`),
          );
        return;
      case 'retire':
        if (slug) {
          fixing = { slug, name: name };
          retireOpen = true;
        }
        return;
      case 'move':
        if (slug) {
          fixing = { slug, name: name };
          moveOpen = true;
        }
        return;
      case 'apply_checks':
        if (slug && p.country) {
          const cc = p.country;
          void run(() => applyVantage(slug, [name], cc)).then(
            (r) => r && toast.success(vantageAppliedWords(r)),
          );
        }
        return;
      case 'add_suggestions':
      case 'turn_on':
      case 'details':
        sniParam.value = name;
        return;
    }
  }
</script>

{#snippet preferredAction(r: SniRow)}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button {...props} variant="ghost" size="icon-sm" aria-label={`More for ${r.name}`}>
          <Ellipsis class="size-4" />
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end">
      <DropdownMenu.Item onSelect={() => (sniParam.value = r.name)}>Open</DropdownMenu.Item>
      <DropdownMenu.Item onSelect={() => void saveOrder(country, withoutPreferred(order, r.name))}>
        Stop preferring {inPlace(country)}
      </DropdownMenu.Item>
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/snippet}

{#snippet usableAction(r: SniRow)}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button {...props} variant="ghost" size="icon-sm" aria-label={`More for ${r.name}`}>
          <Ellipsis class="size-4" />
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end">
      <DropdownMenu.Item onSelect={() => (sniParam.value = r.name)}>Open</DropdownMenu.Item>
      {#if prefs.data}
        <DropdownMenu.Item
          disabled={order.length >= MAX_SNI_PREFERENCES}
          onSelect={() => void saveOrder(country, withPreferred(order, r.name))}
        >
          Prefer {inPlace(country)}
        </DropdownMenu.Item>
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/snippet}

<SnisHeader current="snis" line={snisLine(view.total, lists, read.problems.length)} />

{#if read.config.isError}
  <p class="text-destructive text-sm">
    The SNI settings could not be read, so the countries are not known: {sniErrorWords(
      codeOf(read.config.error),
    )}
  </p>
{:else if read.loading}
  <div class="space-y-3"><Skeleton class="h-10 w-72" /><Skeleton class="h-48 w-full" /></div>
{:else if read.families.isError}
  <p class="text-destructive text-sm">{sniErrorWords(codeOf(read.families.error))}</p>
{:else if lists === 0}
  <EmptyState
    title="No SNI list yet"
    body="A REALITY transport borrows the names on an SNI list. Make one with its cover site, or open a node's REALITY transport and choose Add an SNI list."
    action={{ label: 'Open SNI lists', href: edgesPaths.sniLists() }}
  />
{:else}
  {#if read.details.error}
    <p class="text-destructive mb-3 text-sm">
      Some lists could not be read: {sniErrorWords(codeOf(read.details.error))}
    </p>
  {/if}

  <div class="mb-6">
    <SniProblems problems={read.problems} {busy} {onFix} />
  </div>

  <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
    <div role="tablist" aria-label="Seen from" class="flex flex-wrap items-center gap-1.5">
      <span class="text-muted-foreground me-1 text-xs">Seen from</span>
      {#each tabs as cc (cc)}
        <button
          type="button"
          role="tab"
          aria-selected={country === cc}
          title={cc === EVERYWHERE ? undefined : placeName(cc)}
          class={cn(
            'focus-visible:ring-ring/50 inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-xs font-semibold outline-none focus-visible:ring-3',
            country === cc
              ? 'border-primary bg-primary/15 text-primary'
              : 'text-muted-foreground hover:text-foreground border-border',
          )}
          onclick={() => (countryParam.value = cc)}
        >
          {#if cc !== EVERYWHERE}<Flag code={cc} size="sm" decorative />{/if}
          {cc === EVERYWHERE ? countryTab(cc) : cc}
        </button>
      {/each}
    </div>
    <Input
      type="search"
      placeholder="Filter SNIs"
      aria-label="Filter SNIs"
      class="h-8 w-full sm:w-56"
      bind:value={filter}
    />
  </div>

  <div class="space-y-6">
    <Card
      label={country === EVERYWHERE ? 'Preferred everywhere' : `Preferred in ${placeName(country)}`}
      icon={ListOrdered}
      count={view.counts.preferred}
    >
      {#snippet right()}
        {#if shownPrefs && order.length > 0}
          <span class="text-muted-foreground hidden text-xs sm:inline">
            In this order, in groups of {shownPrefs.spread}
          </span>
        {/if}
      {/snippet}
      {#if prefs.isPending}
        <div class="p-4"><Skeleton class="h-16 w-full" /></div>
      {:else if prefs.isError}
        <p class="text-destructive p-4 text-sm">{sniErrorWords(codeOf(prefs.error))}</p>
      {:else if view.rows.preferred.length === 0}
        <p class="text-muted-foreground border-t px-4 py-4 text-sm">
          Nothing preferred {inPlace(country)} yet. Choose Prefer on a usable SNI below.
        </p>
      {:else}
        <div class="border-t">
          <SniTable
            rows={view.rows.preferred}
            {curated}
            label={`Preferred ${inPlace(country)}, in order`}
            onOpen={(n) => (sniParam.value = n)}
            onReorder={(next) => void saveOrder(country, next)}
            action={preferredAction}
          />
        </div>
      {/if}
    </Card>

    <Card label="Usable" icon={CircleCheck} count={view.counts.usable}>
      {#if usable.length === 0}
        <p class="text-muted-foreground border-t px-4 py-4 text-sm">
          {filter ? 'No usable SNI matches.' : `No other SNI is usable ${inPlace(country)}.`}
        </p>
      {:else}
        <div class="border-t">
          <SniTable
            rows={usableShown}
            {curated}
            label="Usable"
            onOpen={(n) => (sniParam.value = n)}
            action={usableAction}
          />
        </div>
        {#if usable.length > usableShown.length}
          <div class="border-t px-4 py-2">
            <Button variant="ghost" size="sm" onclick={() => (showAll = true)}>
              Show all {usable.length}
            </Button>
          </div>
        {/if}
      {/if}
    </Card>

    {#if view.counts.blocked > 0}
      <Card label="Blocked" icon={Ban} count={view.counts.blocked} countTone="warn">
        {#if blocked.length === 0}
          <p class="text-muted-foreground border-t px-4 py-4 text-sm">No blocked SNI matches.</p>
        {:else}
          <div class="border-t">
            <SniTable
              rows={blocked}
              {curated}
              label="Blocked"
              onOpen={(n) => (sniParam.value = n)}
            />
          </div>
        {/if}
      </Card>
    {/if}

    {#if view.counts.idle > 0}
      <AdvancedFold
        label={`Not in use (${view.counts.idle})`}
        hint="being checked, retired, or on a list no transport uses"
      >
        <Card icon={Hourglass}>
          <SniTable rows={idle} {curated} label="Not in use" onOpen={(n) => (sniParam.value = n)} />
        </Card>
      </AdvancedFold>
    {/if}

    <AdvancedFold label="What a member gets" hint={`one sample member ${inPlace(country)}`}>
      <MemberSample
        country={country === EVERYWHERE ? null : country}
        onFix={(n) => {
          const p = names.find((x) => x.row.name === n);
          if (!p) return;
          fixing = { slug: p.list.slug, name: n };
          moveOpen = true;
        }}
      />
    </AdvancedFold>
  </div>
{/if}

<NameSheet
  name={open}
  page={openPage}
  {country}
  {curated}
  rank={openPref?.rank ?? null}
  preferState={openPref ? openState : null}
  ports={openPorts}
  checksFrom={openChecksFrom}
  onClose={() => (sniParam.value = null)}
/>
{#if fixing}
  <MoveNameDialog bind:open={moveOpen} slug={fixing.slug} names={[fixing.name]} />
{/if}
<ConfirmDialog
  bind:open={retireOpen}
  title={`Retire ${fixing?.name ?? 'this SNI'}?`}
  body={retireBody(drain)}
  confirmLabel="Retire"
  danger
  onConfirm={() => {
    retireOpen = false;
    const f = fixing;
    if (f)
      void run(() => actOnNames(f.slug, 'retire', [f.name])).then(
        (r) => r && toast.success(`${f.name} is retired.`),
      );
  }}
/>
