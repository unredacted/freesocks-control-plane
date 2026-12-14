<script lang="ts">
  /**
   * One SNI list (`/admin/servers/snis/lists/:slug`; docs/edges.md "The
   * page"). The header: back to SNI lists, the list's name with ONE pill (the
   * same as its card), its cover site, and "Add SNIs" (More: Find more SNIs,
   * Rename, Remove). Then:
   *
   *   Action needed   the list itself (off; SNIs found for it), then the
   *                   problems of its own SNIs (lib/snisModel.ts listProblems)
   *   Transports      backend, transport, nodes and status. Expand for checks
   *                   and actions, or attach a transport here.
   *   SNIs            its SNIs as Preferred (in any country) / Usable /
   *                   Blocked / Not in use, one pill each and a cell per
   *                   censored country; chips filter by group; a click opens
   *                   the name in place so list filters and scroll position survive
   *   What a member gets, Settings   folded
   *
   * "Rename" changes the list's name (components/NameDialog) and its slug with
   * it: the page moves to the new address (replacing this history entry). An
   * address the list had before still opens it and lands on the one it has now.
   *
   * Wording: ./lib/snisModel.ts, ./lib/listWords.ts, ./lib/transportWords.ts.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import ListChecks from '@lucide/svelte/icons/list-checks';
  import Waypoints from '@lucide/svelte/icons/waypoints';
  import { DIALOG_FIT, STICKY_FOOTER } from '../lib/dialogLayout';
  import * as Dialog from '@client/components/ui/dialog';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Input } from '@client/components/ui/input';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Switch } from '@client/components/ui/switch';
  import { ApiCallError } from '@client/lib/api';
  import { edgeConfigQuery } from '@client/lib/edgesApi';
  import {
    actOnNames,
    applyVantage,
    bindFamily,
    familiesQuery,
    familyQuery,
    invalidateSni,
    networksQuery,
    removeFamily,
    updateFamily,
  } from '@client/lib/sniApi';
  import { putSniPreferences, sniPreferenceKeys } from '@client/lib/sniPreferencesApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { transportName } from '@client/lib/transportName';
  import { router } from '@client/stores/router.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import NameDialog from '../components/NameDialog.svelte';
  import { edgesPaths } from '../lib/routes';
  import { drainLength } from '../simple/drainWords';
  import AdvancedFold from '../../servers/ui/AdvancedFold.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import Chip from '../../servers/ui/Chip.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import PagedRows from '../../servers/ui/PagedRows.svelte';
  import AddSnisDialog from './AddSnisDialog.svelte';
  import AddSuggestionsDialog from './AddSuggestionsDialog.svelte';
  import AttachTransport from './AttachTransport.svelte';
  import FamilyPort from './FamilyPort.svelte';
  import { SNI_PREFERENCE_EVERYWHERE as EVERYWHERE } from '../../../../../shared/contracts/sniPreferences';
  import NameSheet from './NameSheet.svelte';
  import FirstNames from './FirstNames.svelte';
  import FindMoreDialog from './FindMoreDialog.svelte';
  import MemberSample from './MemberSample.svelte';
  import MoveNameDialog from './MoveNameDialog.svelte';
  import SniProblems from './SniProblems.svelte';
  import SniTable from './SniTable.svelte';
  import {
    GROUP_LABEL,
    SNI_GROUPS,
    listPill,
    listProblems,
    listView,
    sniProblems,
    type SniFix,
    type SniGroup,
    type SniProblem,
    type SniRow,
  } from './lib/snisModel';
  import { snisReader } from './lib/snisReader.svelte';
  import { listSwitchLine } from './lib/listWords';
  import {
    pageNames,
    preferenceSavedWords,
    retireBody,
    withoutPreferred,
  } from './lib/sniPageWords';
  import { addedWords } from './lib/transportWords';
  import { sniErrorWords, vantageAppliedWords } from './lib/words';

  let { slug }: { slug: string } = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  const family = familyQuery(() => slug);
  // The list answers to slugs it held before a rename: land on the one it has now.
  const here = (to: string) => {
    const params = new URLSearchParams(router.search);
    if (params.get('list') === slug) params.set('list', to);
    const search = params.toString();
    router.navigate(`${edgesPaths.family(to)}${search ? '?' + search : ''}`, { replace: true });
  };
  $effect(() => {
    const current = family.data?.family.slug;
    if (current && current !== slug) here(current);
  });
  const read = snisReader();
  const families = familiesQuery();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);
  const SELECT =
    'border-border bg-background max-w-full min-h-9 max-sm:min-h-11 rounded-md border px-2 py-1.5 text-sm';

  let busy = $state(false);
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

  // --- its SNIs, in the SNIs view's groups --------------------------------------------------
  let view = $derived(family.data ? listView(family.data, read.curated, read.ranks) : null);
  // Its own SNIs' problems (the same rules as the SNIs view, which counts every list's).
  let problems = $derived(
    family.data
      ? listProblems(family.data, sniProblems(pageNames([family.data]), read.orders))
      : [],
  );
  let group = $state<SniGroup | null>(null);
  const activeGroup = $derived(group && view?.counts[group] ? group : null);
  let rows = $derived(
    view ? (activeGroup ? view.rows[activeGroup] : SNI_GROUPS.flatMap((g) => view!.rows[g])) : [],
  );
  const filter = searchParam('q');
  const query = $derived(filter.value.trim().toLowerCase());
  const matches = $derived(query ? rows.filter((r) => r.name.includes(query)) : rows);

  const sni = searchParam('sni');
  const countryParam = searchParam('country', EVERYWHERE);
  const country = $derived(
    read.tabs.includes(countryParam.value) ? countryParam.value : EVERYWHERE,
  );
  const openSni = (name: string) => (sni.value = name);

  // --- what opens over the page -------------------------------------------------------------
  const find = searchParam('find');
  let addOpen = $state(false);
  let suggestOpen = $state(false);
  let renameOpen = $state(false);
  let removeOpen = $state(false);
  let reviewTransports = false;
  let transportsSection = $state<HTMLElement>();
  let removeError = $state('');
  let moveOpen = $state(false);
  let moving = $state<string[]>([]);
  let retireOpen = $state(false);
  let retiring = $state<string | null>(null);
  const edgeConfig = edgeConfigQuery();
  let drain = $derived(
    edgeConfig.data ? drainLength(edgeConfig.data.config.sniDrainMinutes) : 'the SNI drain time',
  );
  let lists = $derived(
    (families.data?.families ?? []).map((f) => ({
      slug: f.slug,
      label: f.label,
      cover: `${f.target.address}:${f.target.port}`,
    })),
  );

  function onFix(p: SniProblem, fix: SniFix) {
    const name = p.subject;
    switch (fix) {
      case 'turn_on':
        void run(() => updateFamily(slug, { enabled: true }));
        return;
      case 'add_suggestions':
        suggestOpen = true;
        return;
      case 'recheck':
        if (name) void run(() => actOnNames(slug, 'recheck', [name]));
        return;
      case 'retire':
        if (name) {
          retiring = name;
          retireOpen = true;
        }
        return;
      case 'move':
        if (name) {
          moving = [name];
          moveOpen = true;
        }
        return;
      case 'apply_checks':
        if (name && p.country) {
          const cc = p.country;
          void run(() => applyVantage(slug, [name], cc)).then(
            (r) => r && toast.success(vantageAppliedWords(r)),
          );
        }
        return;
      case 'unprefer':
        if (name && p.country) void unprefer(p.country, name);
        return;
      case 'details':
        if (p.country && read.tabs.includes(p.country)) countryParam.value = p.country;
        if (name) openSni(name);
        return;
    }
  }

  /** Take a name out of one country's order (the server's order as read), as the SNIs view does. */
  async function unprefer(cc: string, name: string) {
    const was = (read.orders.find((o) => o.country === cc)?.names ?? [])
      .slice()
      .sort((a, b) => a.rank - b.rank)
      .map((n) => n.name);
    const next = withoutPreferred(was, name);
    const saved = await run(() => putSniPreferences(cc, next));
    if (!saved) return;
    qc.setQueryData(sniPreferenceKeys.country(cc), saved);
    toast.success(preferenceSavedWords(cc, was, next));
  }

  // --- the list itself -------------------------------------------------------------------------
  const setEnabled = (enabled: boolean) => run(() => updateFamily(slug, { enabled }));
  const setRequireH2 = (requireH2: boolean) => run(() => updateFamily(slug, { requireH2 }));
  const networks = networksQuery();
  const setNetwork = (network: string | null) => run(() => updateFamily(slug, { network }));
  async function remove() {
    if (busy || !family.data || family.data.bindings.length) return;
    busy = true;
    removeError = '';
    try {
      await removeFamily(slug);
      removeOpen = false;
      router.navigate(edgesPaths.sniLists());
    } catch (e) {
      removeError = sniErrorWords(codeOf(e));
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }

  // --- attachments -------------------------------------------------------------------------
  const PORT_PAGE = 5;
  let bindOpen = $state(false);
  let selectedBackend = $state('');
  let allPorts = $state(false);
  const bindings = $derived(
    [...(family.data?.bindings ?? [])].sort(
      (a, b) =>
        a.backendSlug.localeCompare(b.backendSlug) || a.inboundTag.localeCompare(b.inboundTag),
    ),
  );
  const backendSlugs = $derived([...new Set(bindings.map((b) => b.backendSlug).filter(Boolean))]);
  const backendFilter = $derived(
    backendSlugs.length > 1 && backendSlugs.includes(selectedBackend) ? selectedBackend : '',
  );
  const filtered = $derived(
    backendFilter ? bindings.filter((b) => b.backendSlug === backendFilter) : bindings,
  );
  const ports = $derived(allPorts ? filtered : filtered.slice(0, PORT_PAGE));
  async function attach(
    backendSlug: string,
    tag: string,
    transportUuid: string,
    takeNames: boolean,
  ) {
    const done = await run(() => bindFamily(slug, backendSlug, tag, { transportUuid, takeNames }));
    if (!done) return;
    bindOpen = false;
    selectedBackend = backendSlug;
    allPorts = true;
    toast.success(`Attached ${transportName(tag)} on ${backendSlug}.`);
    if (done.imported) toast.message(addedWords(done.imported));
  }
  let changed = $derived(
    family.data
      ? [
          !family.data.family.enabled,
          !!family.data.family.network,
          family.data.family.requireH2,
        ].filter(Boolean).length
      : 0,
  );
</script>

<!-- A name belongs to the whole list. A transport still waiting for tests
     may already deliver it on one node. A missing breakdown means unknown. -->
{#snippet backendUse(r: SniRow)}
  {@const deliveries = r.page?.row.delivery.ports}
  {@const active = [
    ...new Set(deliveries?.filter((p) => p.inUseOn > 0).map((p) => p.backendSlug)),
  ].sort()}
  {#if !deliveries?.length || active.includes('')}
    Unknown
  {:else if !active.length}
    None
  {:else}
    <button
      type="button"
      class="text-start hover:underline focus-visible:ring-ring/50 rounded-sm outline-none focus-visible:ring-2 max-sm:min-h-11"
      aria-label={`Delivery of ${r.name} on ${active.join(', ')}`}
      title={active.join(', ')}
      onclick={() => openSni(r.name)}
    >
      {active.length <= 2
        ? active.join(', ')
        : active.length === backendSlugs.length
          ? `All ${active.length}`
          : `${active[0]} +${active.length - 1}`}
    </button>
  {/if}
{/snippet}

{#snippet rowAction(r: SniRow)}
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
      <DropdownMenu.Item onSelect={() => openSni(r.name)}>Open</DropdownMenu.Item>
      {#if r.page && r.page.row.status !== 'burned' && r.page.row.status !== 'retired'}
        <DropdownMenu.Item onSelect={() => void run(() => actOnNames(slug, 'recheck', [r.name]))}>
          Check it again
        </DropdownMenu.Item>
        <DropdownMenu.Item
          onSelect={() => {
            moving = [r.name];
            moveOpen = true;
          }}
        >
          Move to another list
        </DropdownMenu.Item>
      {:else if r.page?.row.status === 'retired'}
        <DropdownMenu.Item
          onSelect={() => void run(() => actOnNames(slug, 'reactivate', [r.name]))}
        >
          Bring it back
        </DropdownMenu.Item>
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/snippet}

{#if family.isPending}
  <div class="space-y-3">
    <Skeleton class="h-6 w-full max-w-72" /><Skeleton class="h-32 w-full" />
  </div>
{:else if family.isError}
  <div class="space-y-3">
    <p role="alert" class="text-sm">
      Could not load this SNI list. {sniErrorWords(codeOf(family.error))}
    </p>
    <Button variant="outline" onclick={() => family.refetch()}>Retry</Button>
    <Button variant="link" href={edgesPaths.sniLists()}>SNI lists</Button>
  </div>
{:else if family.data && view}
  {@const f = family.data.family}
  {@const d = family.data}
  <PageHeader
    title={f.label}
    back={{ href: edgesPaths.sniLists(), label: 'SNI lists' }}
    status={listPill(f.enabled, d.bindings.length, view)}
    class="mb-4 max-sm:[&_button]:min-h-11"
  >
    {#snippet meta()}
      <span class="break-all">
        {f.target.kind === 'sni-router' ? 'Default site' : 'Cover site'} ·
        <span class="font-mono">{f.target.address}:{f.target.port}</span>
      </span>
      {#if f.requireH2}<span>HTTP/2 only</span>{/if}
      {#if f.network}<span>{f.network.label}</span>{/if}
      {#if backendSlugs.length}
        <span>
          {backendSlugs.length === 1
            ? `Backend · ${backendSlugs[0]}`
            : `${backendSlugs.length} backends`}
        </span>
      {/if}
    {/snippet}
    {#snippet primary()}
      {#if view.total}<Button
          size="sm"
          class="max-sm:min-h-11"
          disabled={busy}
          onclick={() => (addOpen = true)}
        >
          Add SNIs
        </Button>{/if}
    {/snippet}
    {#snippet menu()}
      <DropdownMenu.Item onSelect={() => setSearchParams({ find: '1', list: f.slug })}>
        Find more SNIs
      </DropdownMenu.Item>
      <DropdownMenu.Item onSelect={() => (renameOpen = true)}>Rename</DropdownMenu.Item>
      <DropdownMenu.Item
        onSelect={() => {
          removeError = '';
          removeOpen = true;
        }}
      >
        Remove this list
      </DropdownMenu.Item>
    {/snippet}
  </PageHeader>

  <div class="space-y-4">
    {#if !view.total}
      <FirstNames
        lists={[{ slug: f.slug, label: f.label, cover: `${f.target.address}:${f.target.port}` }]}
        onPaste={() => (addOpen = true)}
      />
    {/if}
    <SniProblems {problems} {busy} {onFix} first={2} />

    <div
      bind:this={transportsSection}
      tabindex="-1"
      class="focus-visible:ring-ring scroll-mt-4 rounded-xl focus-visible:ring-2"
    >
      <Card label="Connected transports" icon={Waypoints} count={filtered.length}>
        {#snippet right()}
          {#if backendSlugs.length > 1}
            <select
              class={SELECT}
              aria-label="Filter transports by backend"
              value={backendFilter}
              onchange={(e) => {
                selectedBackend = e.currentTarget.value;
                allPorts = false;
              }}
            >
              <option value="">All backends</option>
              {#each backendSlugs as backend (backend)}
                <option value={backend}>{backend}</option>
              {/each}
            </select>
          {/if}
          {#if !bindOpen}
            <Button
              variant="outline"
              size="sm"
              class="text-foreground min-h-9 max-sm:min-h-11"
              disabled={busy}
              onclick={() => (bindOpen = true)}
            >
              Attach transport
            </Button>
          {/if}
        {/snippet}
        {#if bindOpen}
          <AttachTransport {busy} onAttach={attach} onCancel={() => (bindOpen = false)} />
        {/if}
        {#if ports.length}
          <div
            class="@container border-t"
            style:--port-columns="1rem minmax(0,1.1fr) minmax(0,1fr) minmax(0,1fr) minmax(0,9rem)"
          >
            <div
              class="text-muted-foreground hidden items-center gap-x-3 border-b px-4 py-2 text-[11px] font-semibold uppercase tracking-wide @min-[44rem]:grid @min-[44rem]:[grid-template-columns:var(--port-columns)]"
              aria-hidden="true"
            >
              <span class="col-start-2">Backend</span>
              <span>Transport · port</span>
              <span>Nodes</span>
              <span class="text-end">Status</span>
            </div>
            <ul class="divide-y" aria-label="Connected transports">
              {#each ports as b (b.id)}
                <FamilyPort binding={b} router={f.target.kind === 'sni-router'} />
              {/each}
            </ul>
          </div>
          {#if filtered.length > PORT_PAGE}
            <div class="border-t px-4 py-2">
              <Button
                variant="ghost"
                size="sm"
                class="max-sm:min-h-11"
                onclick={() => (allPorts = !allPorts)}
              >
                {allPorts ? 'Show fewer transports' : `Show all ${filtered.length} transports`}
              </Button>
            </div>
          {/if}
        {:else if !bindOpen}
          <p class="text-muted-foreground border-t p-4 text-sm">
            Attach a REALITY transport with the same cover site to use this list.
          </p>
        {/if}
      </Card>
    </div>
    {#if view.total}
      <Card label="SNIs" icon={ListChecks}>
        {#snippet right()}
          <Input
            type="search"
            class="w-full min-h-9 sm:w-52 max-sm:min-h-11"
            aria-label="Filter SNIs"
            placeholder="Filter SNIs"
            bind:value={filter.value}
          />
        {/snippet}
        <div
          class="flex flex-wrap items-center gap-1.5 px-4 pb-3 max-sm:[&_button]:min-h-11"
          role="group"
          aria-label="Show"
        >
          <Chip
            label="All"
            count={view.total}
            tone="muted"
            pressed={!activeGroup}
            onclick={() => (group = null)}
          />
          {#each SNI_GROUPS as g (g)}
            {#if view.counts[g] > 0}
              <Chip
                label={GROUP_LABEL[g]}
                count={view.counts[g]}
                tone={g === 'blocked' ? 'warn' : g === 'preferred' ? 'accent' : 'muted'}
                pressed={activeGroup === g}
                onclick={() => (group = group === g ? null : g)}
              />
            {/if}
          {/each}
        </div>
        {#if backendSlugs.length > 1 || read.curated.length}
          <p class="text-muted-foreground px-4 pb-3 text-xs">
            {#if backendSlugs.length > 1}Edits apply to all attached transports.{/if}
            {#if read.curated.length}Numbers under flags are country ranks.{/if}
          </p>
        {/if}
        {#if matches.length}
          <div class="border-t">
            {#key JSON.stringify([activeGroup, query])}
              <PagedRows
                rows={matches}
                label="SNIs"
                initialIndex={sni.value ? matches.findIndex((r) => r.name === sni.value) : 0}
              >
                {#snippet children(page)}
                  <SniTable
                    rows={page}
                    curated={read.curated}
                    label={activeGroup ? GROUP_LABEL[activeGroup] : 'SNIs'}
                    showList={false}
                    backends={backendSlugs.length > 1 ? backendUse : undefined}
                    onOpen={openSni}
                    action={rowAction}
                  />
                {/snippet}
              </PagedRows>
            {/key}
          </div>
        {:else}
          <div class="flex items-center justify-between gap-3 border-t px-4 py-3 text-sm">
            <span role="status">No matching SNIs</span>
            <Button
              variant="outline"
              size="sm"
              class="max-sm:min-h-11"
              onclick={() => (filter.value = null)}
            >
              Clear filter
            </Button>
          </div>
        {/if}
      </Card>
    {/if}

    <AdvancedFold label="What a member gets" hint="sample on this list">
      <MemberSample
        list={f.slug}
        onFix={(name) => {
          moving = [name];
          moveOpen = true;
        }}
      />
    </AdvancedFold>

    <AdvancedFold
      label="Settings"
      {changed}
      hint={f.target.kind === 'sni-router' ? 'checks' : 'network and checks'}
    >
      <div class="bg-card space-y-5 rounded-xl border p-4 text-sm sm:p-[18px]">
        <p class="text-muted-foreground">
          Changes save immediately for {f.label} and apply to all transports using it.
        </p>
        <div class="flex items-start gap-3">
          <Switch
            id={`${uid}-enabled`}
            class="mt-0.5"
            disabled={busy}
            aria-describedby={`${uid}-enabled-help`}
            bind:checked={() => f.enabled, (v) => void setEnabled(v)}
          />
          <div>
            <label for={`${uid}-enabled`} class="font-medium">Use this list</label>
            <p id={`${uid}-enabled-help`} class="text-muted-foreground">
              {listSwitchLine(f.enabled)}
            </p>
          </div>
        </div>

        {#if f.target.kind !== 'sni-router'}
          <div class="space-y-1">
            <label class="flex flex-wrap items-center gap-2">
              <span class="font-medium">Network</span>
              <select
                class={SELECT}
                value={f.network?.slug ?? ''}
                disabled={busy || f.bindings > 0}
                aria-describedby={`${uid}-network-help`}
                onchange={(e) => void setNetwork(e.currentTarget.value || null)}
              >
                <option value="">Anywhere</option>
                {#each networks.data?.networks ?? [] as n (n.slug)}
                  <option value={n.slug}>{n.label}</option>
                {/each}
              </select>
            </label>
            <p id={`${uid}-network-help`} class="text-muted-foreground">
              {f.bindings > 0
                ? 'A transport uses this list. Stop managing its SNIs there to change the network.'
                : 'On a network, the cover site and every SNI must resolve inside it, and a transport using the list gets addresses only from it. Changing it checks every SNI again.'}
            </p>
          </div>
        {/if}

        <label class="flex items-start gap-2">
          <Checkbox
            class="mt-0.5"
            checked={f.requireH2}
            disabled={busy}
            onCheckedChange={(v) => void setRequireH2(v === true)}
          />
          <span>
            Only use SNIs whose sites support HTTP/2
            <span class="text-muted-foreground block">Changing it checks every SNI again.</span>
          </span>
        </label>
      </div>
    </AdvancedFold>
  </div>

  <NameSheet
    name={sni.value || null}
    {read}
    {country}
    listDetail={d}
    onClose={() => (sni.value = null)}
  />
  <AddSnisDialog bind:open={addOpen} {lists} listsHref={edgesPaths.sniLists()} preset={f.slug} />
  <AddSuggestionsDialog
    bind:open={suggestOpen}
    family={slug}
    label={f.label}
    onPort={d.bindings.length > 0}
  />
  <NameDialog
    bind:open={renameOpen}
    name={f.label}
    title={`Rename ${f.label}`}
    description="Only admins see this name. This page's address follows it, and the old address keeps working. Nothing is sent to a node."
    empty="Give the list a name."
    saved="List renamed"
    save={(label) =>
      updateFamily(slug, { label }).then((r) => {
        invalidateSni(qc);
        if (r.slug !== slug) here(r.slug);
      })}
    errorWords={(e) => sniErrorWords(codeOf(e))}
  />
{/if}

<FindMoreDialog
  open={find.value === '1'}
  onClose={() => setSearchParams({ find: null, list: null, network: null })}
/>
<MoveNameDialog bind:open={moveOpen} {slug} names={moving} />
<ConfirmDialog
  bind:open={retireOpen}
  title={`Retire ${retiring ?? 'this SNI'}?`}
  body={retireBody(drain)}
  confirmLabel="Retire"
  danger
  onConfirm={() => {
    retireOpen = false;
    const name = retiring;
    if (name) void run(() => actOnNames(slug, 'retire', [name]));
  }}
/>
{#if family.data}
  {@const detail = family.data}
  {#if detail.bindings.length}
    <Dialog.Root bind:open={removeOpen}>
      <Dialog.Content
        class={`${DIALOG_FIT} flex flex-col sm:max-w-md max-sm:[&_button]:min-h-11`}
        onCloseAutoFocus={(event) => {
          if (reviewTransports) {
            reviewTransports = false;
            event.preventDefault();
            transportsSection?.focus();
            transportsSection?.scrollIntoView({ block: 'start' });
          }
        }}
      >
        <Dialog.Header>
          <Dialog.Title class="break-all">{detail.family.label} is in use</Dialog.Title>
          <Dialog.Description>
            {detail.bindings.length}
            {detail.bindings.length === 1 ? 'transport uses' : 'transports use'} this list. Expand each
            transport and choose
            <strong>Stop managing</strong> before removing the list. Look under More if needed. Existing
            names stay on the transports.
          </Dialog.Description>
        </Dialog.Header>
        <!-- svelte-ignore a11y_no_noninteractive_tabindex (Keyboard users must be able to scroll all affected transports.) -->
        <ul
          aria-label="Affected transports"
          tabindex="0"
          class="min-h-20 divide-y overflow-y-auto rounded-lg border text-sm focus-visible:ring-2 focus-visible:ring-ring"
        >
          {#each bindings as b (b.id)}
            <li class="break-all p-3">
              {b.backendSlug || 'Missing backend'} · {transportName(b.inboundTag)}
            </li>
          {/each}
        </ul>
        <Dialog.Footer class={STICKY_FOOTER}>
          <Button variant="outline" onclick={() => (removeOpen = false)}>Cancel</Button>
          <Button
            onclick={() => {
              selectedBackend = '';
              allPorts = true;
              reviewTransports = true;
              removeOpen = false;
            }}
          >
            Review transports
          </Button>
        </Dialog.Footer>
      </Dialog.Content>
    </Dialog.Root>
  {:else}
    <ConfirmDialog
      bind:open={removeOpen}
      title={`Remove ${detail.family.label}?`}
      body={detail.family.counts.burned
        ? 'Permanently blocked names stay blocked. The list stays disabled and loses all other names and discovery results.'
        : 'No transport uses this list. Removing it deletes its names and discovery results. You cannot undo this.'}
      confirmLabel="Remove"
      danger
      {busy}
      onConfirm={() => void remove()}
    >
      {#if removeError}<p role="alert" class="text-destructive text-sm">{removeError}</p>{/if}
    </ConfirmDialog>
  {/if}
{/if}
