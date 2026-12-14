<script lang="ts">
  /**
   * Admin -> Servers -> SNIs (`/admin/servers/snis`; docs/edges.md "The
   * page"): every SNI of every list, seen from one country. First what
   * an operator can prioritize, then alternatives and exceptions.
   *
   *   Preferred    that country's order: numbered, drag or Up / Down to change
   *                it (saved at once, `PUT sni/preferences`); places that share
   *                one priority are drawn as one group that rotates (lib/ties.ts)
   *   Usable       a transport can hand it out there; its menu's Prefer puts one last
   *                in the order
   *   Blocked      it will not work: marked blocked, blocked there, refused,
   *                off-network
   *   Not in use   being checked, list off, no transport, retired
   *
   * A click on an SNI opens its sheet (NameSheet, `?sni=`) with the detail and
   * every action. "What a member gets" there is folded at the foot.
   *
   * Grouping and words: ./lib/snisModel.ts (pure, unit-tested); the reads
   * and the problems: ./lib/snisReader.svelte.ts.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ListChecks from '@lucide/svelte/icons/list-checks';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import Chip from '../../servers/ui/Chip.svelte';
  import PagedRows from '../../servers/ui/PagedRows.svelte';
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
  import { drainLength } from '../simple/drainWords';
  import AdvancedFold from '../../servers/ui/AdvancedFold.svelte';
  import Card from '../../servers/ui/Card.svelte';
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
    snisView,
    type SniFix,
    type SniProblem,
    type SniRow,
  } from './lib/snisModel';
  import { orderRule, orderSaved, scopeName } from './lib/nameOutcome';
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
  let savedFor = $state<string | null>(null);
  const before: Record<string, string[]> = {};
  async function saveOrder(cc: string, next: string[]) {
    savedFor = null;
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
          toast.error(`Could not save the order for ${scopeName(at)}. ${sniErrorWords(codeOf(e))}`);
          queued = Object.fromEntries(Object.entries(queued).filter(([c]) => c !== at));
          delete before[at];
          continue;
        }
        if (queued[at] !== list) continue;
        const was = before[at] ?? [];
        queued = Object.fromEntries(Object.entries(queued).filter(([c]) => c !== at));
        delete before[at];
        savedFor = at;
        if (was.length !== list.length) toast.success(preferenceSavedWords(at, was, list));
        else if (country !== at) toast.success(orderSaved(at));
      }
    } finally {
      saving = false;
      // Every country: a name's state elsewhere can move with this order.
      invalidateSniPreferences(qc);
    }
  }

  // --- the groups ------------------------------------------------------------------------------
  let view = $derived(snisView(names, shownPrefs, country, curated, read.ranks));
  // Keep skipped ranks in the editable order. Omitting one on save would drop it.
  const offered = $derived(
    view.rows.preferred.filter(
      (r) =>
        r.page?.row.delivery.inUseOn &&
        shownPrefs?.names.find((n) => n.name === r.name)?.state === 'active',
    ),
  );
  const filter = searchParam('filter');
  const query = $derived(filter.value.trim().toLowerCase());
  const match = (r: SniRow) => r.name.includes(query);
  const preferred = $derived(view.rows.preferred.filter(match));
  let usable = $derived(view.rows.usable.filter((r) => match(r) && r.page?.row.delivery.inUseOn));
  const waiting = $derived(
    view.rows.usable.filter((r) => match(r) && !r.page?.row.delivery.inUseOn),
  );
  let blocked = $derived(view.rows.blocked.filter(match));
  let idle = $derived(view.rows.idle.filter(match));
  // Reordering needs the complete preferred list. Keep other states reachable
  // even when hundreds of names are usable.
  const groups = $derived(
    [
      { label: 'Usable', rows: usable, actions: true },
      { label: 'Awaiting delivery', rows: waiting, actions: true },
      { label: 'Blocked', rows: blocked, actions: false },
      { label: 'Not in use', rows: idle, actions: false },
    ].filter((g) => g.rows.length),
  );
  let selected = $state('');
  const group = $derived(groups.find((g) => g.label === selected) ?? groups[0]);
  let lists = $derived(read.families.data?.families.length ?? 0);

  const emptyLists = $derived(
    !view.total &&
      read.orders.length === tabs.length &&
      !read.orders.some((o) => o.names.length) &&
      !read.details.pending &&
      !read.details.error,
  );
  const matched = $derived(
    preferred.length + usable.length + waiting.length + blocked.length + idle.length,
  );

  // --- the sheet -------------------------------------------------------------------------------
  let open = $derived(sniParam.value || null);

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
        if (p.country && tabs.includes(p.country)) countryParam.value = p.country;
        sniParam.value = name;
        return;
    }
  }
</script>

{#snippet preferredAction(r: SniRow)}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button
          {...props}
          variant="ghost"
          size="icon-sm"
          class="max-sm:size-11"
          aria-label={`More for ${r.name}`}
        >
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
        <Button
          {...props}
          variant="ghost"
          size="icon-sm"
          class="max-sm:size-11"
          aria-label={`More for ${r.name}`}
        >
          <Ellipsis class="size-4" />
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end">
      {#if !r.page?.row.delivery.inUseOn}
        <DropdownMenu.Item onSelect={() => (sniParam.value = r.name)}>
          Review before preferring
        </DropdownMenu.Item>
      {:else}
        <DropdownMenu.Item onSelect={() => (sniParam.value = r.name)}>Open</DropdownMenu.Item>
        {#if prefs.data}
          <DropdownMenu.Item
            disabled={order.length >= MAX_SNI_PREFERENCES}
            onSelect={() => void saveOrder(country, withPreferred(order, r.name))}
          >
            Prefer {inPlace(country)}
          </DropdownMenu.Item>
        {/if}
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/snippet}

<SnisHeader current="snis" firstNames={emptyLists && lists > 0} />

{#if read.config.isError}
  <p class="text-destructive text-sm">
    The SNI settings could not be read, so the countries are not known: {sniErrorWords(
      codeOf(read.config.error),
    )}
  </p>
  <Button variant="outline" onclick={() => read.config.refetch()}>Retry</Button>
{:else if read.loading}
  <div class="space-y-3">
    <Skeleton class="h-10 w-full max-w-72" /><Skeleton class="h-48 w-full" />
  </div>
{:else if read.families.isError}
  <p class="text-destructive text-sm">{sniErrorWords(codeOf(read.families.error))}</p>
  <Button variant="outline" onclick={() => read.families.refetch()}>Retry</Button>
{:else if lists > 0 || read.orders.some((o) => o.names.length)}
  {#if read.details.error}
    <div
      role="alert"
      class="bg-warning-soft mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg p-3 text-sm"
    >
      Some lists could not be read. Their names may be missing.
      <Button variant="outline" onclick={read.retryDetails}>Retry</Button>
    </div>
  {/if}
  {#if !emptyLists}
    <div class="mb-4 flex flex-wrap items-center justify-between gap-3">
      <div
        role="group"
        aria-label="Country"
        class="flex flex-wrap items-center gap-1.5 max-[370px]:gap-1"
      >
        {#each tabs as cc (cc)}
          <button
            type="button"
            aria-pressed={country === cc}
            title={cc === EVERYWHERE ? undefined : placeName(cc)}
            class={cn(
              'focus-visible:ring-ring/50 inline-flex min-h-9 max-sm:min-h-11 items-center gap-1.5 rounded-full border px-2.5 max-[370px]:gap-1 max-[370px]:px-1 text-xs font-semibold outline-none focus-visible:ring-3',
              country === cc
                ? 'border-primary bg-primary/15 text-primary'
                : 'text-muted-foreground hover:text-foreground border-border',
            )}
            onclick={() => {
              selected = '';
              countryParam.value = cc;
            }}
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
        class="min-h-9 max-sm:min-h-11 w-full sm:w-56"
        bind:value={filter.value}
        oninput={() => (selected = '')}
      />
    </div>

    <div class="space-y-4">
      {#if query}
        <div class="flex items-center justify-between gap-2 text-sm">
          <span role="status">
            {matched
              ? `${matched} ${matched === 1 ? 'match' : 'matches'} ${inPlace(country)}`
              : 'No matching SNIs'}
          </span>
          <Button
            variant="outline"
            size="sm"
            class="max-sm:min-h-11"
            onclick={() => {
              selected = '';
              filter.value = '';
            }}
          >
            Clear filter
          </Button>
        </div>
      {/if}
      {#if !query || preferred.length || prefs.isError || prefs.isPending}
        <Card
          label={country === EVERYWHERE
            ? 'Everywhere fallback'
            : `First choices in ${placeName(country)}`}
          icon={ListOrdered}
          count={preferred.length}
        >
          {#snippet right()}
            <span role="status" class="text-primary text-xs font-medium">
              {queued[country] ? 'Saving…' : savedFor === country ? orderSaved(country) : ''}
            </span>
          {/snippet}
          {#if prefs.isPending}
            <div class="p-4"><Skeleton class="h-16 w-full" /></div>
          {:else if prefs.isError}
            <div role="alert" class="flex flex-wrap items-center gap-3 p-4 text-sm">
              The preferred order {inPlace(country)} could not be read.
              <Button variant="outline" onclick={() => prefs.refetch()}>Retry</Button>
            </div>
          {:else if view.rows.preferred.length === 0}
            <p class="text-muted-foreground border-t px-4 py-4 text-sm">
              {country === EVERYWHERE
                ? 'No fallback set. Choose Prefer from an SNI’s menu.'
                : 'No preferences yet. Members use Everywhere, then other usable names.'}
            </p>
          {:else}
            <div class="border-t">
              <div class="space-y-1 px-4 py-2 text-sm">
                {#if query}
                  <p>Clear the filter to change the order.</p>
                {:else}
                  {#if offered.length !== preferred.length}
                    <p class="font-medium [overflow-wrap:anywhere]">
                      {offered.length
                        ? `In use · ${offered
                            .slice(0, 3)
                            .map((r) => r.name)
                            .join(
                              ', ',
                            )}${offered.length > 3 ? ' and ' + (offered.length - 3) + ' more' : ''}`
                        : 'No preferred name is available here.'}
                    </p>
                  {/if}
                  <p>
                    {country === EVERYWHERE
                      ? 'Fallback for unknown countries or unavailable choices. Country blocks still apply.'
                      : 'Unavailable names keep their rank and are skipped.'}
                  </p>
                  <p class="text-muted-foreground text-xs">
                    Moves save immediately. {shownPrefs ? orderRule(shownPrefs.spread) : ''}
                  </p>
                {/if}
              </div>
              <SniTable
                rows={preferred}
                {curated}
                label={`Preferred ${inPlace(country)}, in order`}
                onOpen={(n) => (sniParam.value = n)}
                onReorder={query ? undefined : (next) => void saveOrder(country, next)}
                spread={shownPrefs?.spread}
                action={preferredAction}
              />
            </div>
          {/if}
        </Card>
      {/if}
      {#if group}
        <Card label="Other SNIs" icon={ListChecks}>
          <div
            class="flex flex-wrap items-center gap-1.5 px-4 pb-3 max-sm:[&_button]:min-h-11"
            role="group"
            aria-label="SNI status"
          >
            {#each groups as g (g.label)}
              <Chip
                label={g.label}
                count={g.rows.length}
                tone={g.rows === blocked ? 'warn' : 'muted'}
                pressed={group === g}
                onclick={() => (selected = g.label)}
              />
            {/each}
          </div>
          {#if group.rows === waiting}
            <p class="text-muted-foreground px-4 pb-3 text-sm">No node offers these names yet.</p>
          {/if}
          <div class="border-t">
            {#key JSON.stringify([country, query, group.label])}
              <PagedRows rows={group.rows} label="SNIs">
                {#snippet children(page)}
                  <SniTable
                    rows={page}
                    {curated}
                    label={group.label}
                    onOpen={(n) => (sniParam.value = n)}
                    action={group.actions ? usableAction : undefined}
                  />
                {/snippet}
              </PagedRows>
            {/key}
          </div>
        </Card>
      {/if}

      {#if !query && read.problems.length}
        <SniProblems problems={read.problems} {busy} {onFix} />
      {/if}
      <AdvancedFold
        label="What a member gets"
        hint={country === EVERYWHERE ? 'sample' : placeName(country)}
      >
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
{/if}

<NameSheet name={open} {read} {country} {saving} onClose={() => (sniParam.value = null)} />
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
