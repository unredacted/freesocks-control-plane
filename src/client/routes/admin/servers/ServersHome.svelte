<script lang="ts">
  /**
   * Servers -> Nodes (`/admin/servers/nodes`): every node of every backend in
   * ONE table, with how members reach it (lib/nodesTable.ts builds the rows,
   * components/NodesTable.svelte draws them). It replaced both the old
   * per-backend Nodes list and the Edges home's fronted rows, and with
   * "Technical columns" on it is also the old All origins page.
   *
   * Header (PageHeader): "Nodes", how many are online and how many people are
   * on them, "+ Backend" (Add a backend, components/AddBackendDialog.svelte),
   * "+ Node" (Add a node, a step dialog, components/AddNodeDialog.svelte, whose
   * "Other ways" hold Add by hand and Adopt; with no backend it can be added
   * to, a menu that sets one up) and More (Front a node, Add an origin by hand,
   * Read the backends now). While changes from here are off, one line under it
   * links to Settings.
   *
   * Then the backends as a strip of cards (components/BackendCard.svelte: dot,
   * name, type and node count, when it was read, Details opens its sheet,
   * components/BackendSheet.svelte, with today's Action needed and Details;
   * Set up while it is not set up). Then the filter chips with counts (All,
   * Action needed, Fronted, Direct, Retiring, Added by hand; with Technical
   * details also the All origins filters and layers), a search box and the
   * Columns menu (hide a column; Technical details), and the table, worst
   * first (components/NodesTable.svelte). Adopting a node that already serves
   * members is on its row.
   *
   * URL state (lib/nodesTable.ts and lib/routes.ts `NodesParams`): `?backend=`,
   * `?show=`, `?layer=`, `?sort=`, `?columns=technical`, `?add=backend` (Add a
   * backend), `?add=origin` (Add an origin by hand),
   * `?add=node[&step=&server=&mode=&name=]` (Add a node, at its step), `?front=1[&backend=&node=]`
   * (the fronting sheet, preset to a node), `?run=<id>` (a fronting run's
   * progress in that sheet). Hidden columns are kept in this browser only.
   *
   * Everything shown is non-secret by construction (docs/servers.md). Wording:
   * ./lib/words.ts and ./lib/nodesTable.ts (pure, unit-tested).
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Check from '@lucide/svelte/icons/check';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Info from '@lucide/svelte/icons/info';
  import Plus from '@lucide/svelte/icons/plus';
  import Search from '@lucide/svelte/icons/search';
  import Server from '@lucide/svelte/icons/server';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { EDGE_PROVIDER_META } from '@client/lib/edgeProviderMeta';
  import {
    attentionQuery,
    edgeSummaryQuery,
    invalidateOverview,
    providersQuery,
  } from '@client/lib/edgesApi';
  import {
    intentsListsQuery,
    invalidateServers,
    opsListsQuery,
    refreshServer,
    serverKeys,
    serverSummaryQuery,
    serverTreesQuery,
    setupsQuery,
  } from '@client/lib/serversApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { router } from '@client/stores/router.svelte';
  import AdminListState from '../AdminListState.svelte';
  import ConfirmDialog from '../edges/components/ConfirmDialog.svelte';
  import NewRelayDialog from '../edges/forms/NewRelayDialog.svelte';
  import { edgesPaths } from '../edges/lib/routes';
  import OriginsTechnical from '../edges/overview/OriginsTechnical.svelte';
  import { statusIndex } from '../edges/overview/derive';
  import { originRowActions } from '../edges/overview/originRowActions.svelte';
  import FrontNodeDialog from '../edges/simple/FrontNodeDialog.svelte';
  import AddBackendDialog from './components/AddBackendDialog.svelte';
  import AddNodeByHandDialog from './components/AddNodeByHandDialog.svelte';
  import AddNodeDialog, { type AddNodeBackend } from './components/AddNodeDialog.svelte';
  import AdoptNodeDialog from './components/AdoptNodeDialog.svelte';
  import BackendCard from './components/BackendCard.svelte';
  import BackendSheet from './components/BackendSheet.svelte';
  import NodesTable from './components/NodesTable.svelte';
  import SetupSheet from './components/SetupSheet.svelte';
  import Chip from './ui/Chip.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import { toneOfDot, worstTone } from './ui/parts';
  import { codeOf } from './lib/run';
  import {
    COLUMN_LABELS,
    FILTER_LABELS,
    LAYERS,
    LAYER_LABELS,
    NODE_COLUMNS,
    NODE_FILTERS,
    TECH_FILTERS,
    buildNodeRows,
    filterCounts,
    filterNodeRows,
    fleetLine,
    parseHiddenColumns,
    parseLayer,
    parseShow,
    parseSort,
    setupsStopped,
    sortNodeRows,
    tableState,
    type BackendInput,
    type NodeColumn,
    type NodeFilter,
    type NodeRow,
    type NodeSort,
  } from './lib/nodesTable';
  import { CHANGES_OFF, EMPTY_WORDS, READING_OFF, backendCardWords } from './lib/nodesPageWords';
  import { backendOf } from './lib/routes';
  import { intentRestarting, needsYou, nodesBeingChanged, serverErrorWords } from './lib/words';

  const qc = useQueryClient();
  const summary = serverSummaryQuery();
  const edgeSummary = edgeSummaryQuery();
  const attention = attentionQuery();
  const providers = providersQuery();

  // --- URL state
  const showParam = searchParam('show', 'all');
  const layerParam = searchParam('layer', 'all');
  const columnsParam = searchParam('columns');
  const sortParam = searchParam('sort');
  const addParam = searchParam('add');
  const frontParam = searchParam('front');
  const runParam = searchParam('run');
  const nodeParam = searchParam('node');
  const backendParam = searchParam('backend');
  const technical = $derived(columnsParam.value === 'technical');
  const show = $derived(parseShow(showParam.value, technical));
  const layer = $derived(parseLayer(layerParam.value, technical));
  const sort = $derived(parseSort(sortParam.value));
  let query = $state('');

  // Hidden columns: a per-viewer convenience, kept in this browser only.
  const COLUMNS_KEY = 'fcp.nodes.hiddenColumns';
  let hidden = $state<NodeColumn[]>(
    (() => {
      try {
        return parseHiddenColumns(localStorage.getItem(COLUMNS_KEY));
      } catch {
        return [];
      }
    })(),
  );
  function toggleColumn(c: NodeColumn) {
    hidden = hidden.includes(c) ? hidden.filter((x) => x !== c) : [...hidden, c];
    try {
      localStorage.setItem(COLUMNS_KEY, JSON.stringify(hidden));
    } catch {
      // A private window: the choice lasts for this page only.
    }
  }

  // --- the backends
  const instances = $derived(summary.data?.instances ?? []);
  const multi = $derived(instances.length > 1);
  const backend = $derived(backendOf(router.search, instances));
  const observable = $derived(instances.filter((i) => i.observable));
  // The backends the page shows (the Backend chip keeps one): only they are read.
  const shownBackends = $derived(
    backend ? observable.filter((i) => i.slug === backend) : observable,
  );
  const slugs = $derived(shownBackends.map((i) => i.slug));
  const hiddenBackendIds = $derived(
    new Set(backend ? instances.filter((i) => i.slug !== backend).map((i) => i.id) : []),
  );
  const trees = serverTreesQuery(() => slugs);
  const intentLists = intentsListsQuery(() => slugs);
  const setups = setupsQuery(() => slugs);
  const opsLists = opsListsQuery(() => slugs);
  const observeOn = $derived(summary.data?.config['manage.observe'] ?? false);
  const manageOn = $derived(summary.data?.config['manage.enabled'] ?? false);
  const anyWritable = $derived(observable.some((i) => i.writable));
  const at = (slug: string) => slugs.indexOf(slug);
  const treeOf = (slug: string) => trees[at(slug)]?.data ?? null;
  const setupOf = (slug: string) => setups[at(slug)]?.data ?? null;
  const instanceOf = (slug: string) => instances.find((i) => i.slug === slug) ?? null;
  const canWriteOn = (slug: string) => {
    const i = instanceOf(slug);
    return manageOn && !!i?.writable && !!i?.setUp;
  };

  // --- the rows
  const backendInputs = $derived<BackendInput[]>(
    shownBackends.flatMap((instance, idx) => {
      const tree = trees[idx]?.data;
      if (!tree) return [];
      const intents = intentLists[idx]?.data?.intents ?? [];
      const applying = nodesBeingChanged(opsLists[idx]?.data?.ops ?? []);
      const now = Date.now();
      return [
        {
          instance: { id: instance.id, slug: instance.slug, name: instance.name },
          nodes: tree.nodes,
          intents,
          attentionNodes: new Set(needsYou(tree).flatMap((r) => (r.nodeUuid ? [r.nodeUuid] : []))),
          restarting: (node, intent) =>
            applying.has(node.nodeUuid) || (!!intent && intentRestarting(intent, now)),
        },
      ];
    }),
  );
  const statuses = $derived(statusIndex(attention.data?.origins));
  const allRows = $derived(
    buildNodeRows({
      backends: backendInputs,
      origins: edgeSummary.data?.relays ?? [],
      statuses,
      hiddenBackendIds,
    }),
  );
  const backendRows = $derived(filterNodeRows(allRows, { show: 'all', backend }));
  const counts = $derived(filterCounts(backendRows));
  const rows = $derived(
    sortNodeRows(filterNodeRows(allRows, { show, layer, query, backend }), sort),
  );
  const headerLine = $derived(fleetLine(backendRows));
  // The origin statuses are part of every fronted row: a failed read is an
  // error with Retry, never an empty status. A shown backend's tree that fails
  // says so in its own status above (BackendStatus).
  const table = $derived(
    tableState([
      ['summary', summary],
      ['edges', edgeSummary],
      ['attention', attention],
      ...trees.map((t) => ['tree', { isPending: t.isPending, isError: false }] as const),
    ]),
  );
  const chips = $derived<NodeFilter[]>(
    technical ? [...NODE_FILTERS, ...TECH_FILTERS] : [...NODE_FILTERS],
  );

  // --- dialogs and sheets
  let addFor = $state<string | null>(null);
  let addOpen = $state(false);
  let adopt = $state<{ slug: string; node: { nodeUuid: string; name: string } } | null>(null);
  let adoptOpen = $state(false);
  let setupFor = $state<string | null>(null);
  let setupOpen = $state(false);
  let originOpen = $state(false);
  let backendOpen = $state(false);
  $effect(() => {
    if (addParam.value === 'origin') originOpen = true;
    if (addParam.value === 'backend') backendOpen = true;
  });
  $effect(() => {
    if (!originOpen && !backendOpen && addParam.value && addParam.value !== 'node')
      addParam.value = null;
  });
  // Add a node: its step dialog keeps every step in the URL (`?add=node&step=...`).
  const addNodeOpen = $derived(addParam.value === 'node');
  const ADD_NODE_PARAMS = { add: null, step: null, server: null, mode: null, name: null };
  function openAddNode() {
    setSearchParams({ ...ADD_NODE_PARAMS, add: 'node' });
  }
  function closeAddNode() {
    setSearchParams(ADD_NODE_PARAMS);
  }
  // A backend's sheet (from its card).
  let sheetFor = $state<string | null>(null);
  let backendSheetOpen = $state(false);
  function openDetails(slug: string) {
    sheetFor = slug;
    backendSheetOpen = true;
  }
  const sheetOpen = $derived(frontParam.value === '1' || runParam.value !== '');
  function openFront() {
    setSearchParams({ front: '1', run: null, node: null });
  }
  function openRun(id: string) {
    setSearchParams({ run: id, front: null, node: null });
  }
  function closeSheet() {
    setSearchParams({ front: null, run: null, node: null });
    invalidateOverview(qc);
  }
  function openSetup(slug: string) {
    setupFor = slug;
    setupOpen = true;
  }
  function openAdd(slug: string) {
    addFor = slug;
    addOpen = true;
  }
  const canAdopt = (row: NodeRow) =>
    !!row.backend && canWriteOn(row.backend.slug) && setupOf(row.backend.slug)?.state === 'ready';
  function startAdopt(row: NodeRow) {
    if (!row.backend || !row.nodeUuid) return;
    adopt = { slug: row.backend.slug, node: { nodeUuid: row.nodeUuid, name: row.name } };
    adoptOpen = true;
  }
  // The backends a node can be added to (changes on, set up, the tree read).
  const addTargets = $derived(shownBackends.filter((i) => canWriteOn(i.slug) && !!treeOf(i.slug)));
  // A backend that can be written to but is not set up yet: its card offers
  // Set up, whatever the changes switch says (the form turns it on).
  const needsSetup = (i: (typeof instances)[number]) =>
    i.isActive && i.writable && i.observable && setupOf(i.slug)?.exists === false;
  const setupTargets = $derived(shownBackends.filter(needsSetup));
  // The backends Add a node offers: set up, with their modes and the names already taken.
  const addNodeBackends = $derived<AddNodeBackend[]>(
    addTargets.flatMap((i) => {
      const setup = setupOf(i.slug);
      if (setup?.state !== 'ready') return [];
      const idx = at(i.slug);
      return [
        {
          id: i.id,
          slug: i.slug,
          name: i.name,
          modes: setup.modes,
          takenNames: [
            ...(treeOf(i.slug)?.nodes.map((n) => n.name) ?? []),
            ...(intentLists[idx]?.data?.intents.map((n) => n.name) ?? []),
          ],
        },
      ];
    }),
  );

  // --- the backend cards
  const now = $derived(summary.dataUpdatedAt || Date.now());
  const cardOf = (i: (typeof instances)[number]) => {
    const mine = allRows.filter((r) => r.backend?.slug === i.slug);
    // Its tree, once read, is fresher than the summary.
    const t = treeOf(i.slug);
    const read = t
      ? {
          ...i,
          ok: t.state.ok,
          observedAt: t.state.observedAt,
          counts: { nodes: t.nodes.length },
        }
      : i;
    return {
      words: backendCardWords(read, {
        observeOn,
        manageOn,
        worst: mine.length > 0 ? worstTone(mine.map((r) => toneOfDot(r.dot))) : null,
        now,
      }),
      attention: mine.filter((r) => r.attention).length,
    };
  };
  const sheetInstance = $derived(sheetFor ? instanceOf(sheetFor) : null);

  // A setup run finishes in the background, and only the setup query polls
  // while it runs: when one stops, everything else (the summary's "set up"
  // flag, the trees' groups and transports) is re-read at once.
  // Per backend: one finishing while another still runs counts too.
  let setupsRunning = new Map<string, boolean>();
  $effect(() => {
    const now = new Map(slugs.map((slug, i) => [slug, setups[i]?.data?.running ?? false]));
    if (setupsStopped(setupsRunning, now).length > 0) invalidateServers(qc);
    setupsRunning = now;
  });
  // Closing the sheet re-reads too, whatever the run did meanwhile.
  let sheetWasOpen = false;
  $effect(() => {
    if (sheetWasOpen && !setupOpen) invalidateServers(qc);
    sheetWasOpen = setupOpen;
  });

  // Every DNS account can hold origin names in one of its zones (the setup
  // sheet lists them); switched-on accounts first.
  const originAccounts = $derived(
    (providers.data?.accounts ?? [])
      .filter((a) => EDGE_PROVIDER_META[a.provider].providesDns)
      .sort((a, b) => Number(b.enabled) - Number(a.enabled))
      .map((a) => ({ id: a.id, name: a.name, enabled: a.enabled, locations: a.locations })),
  );

  const originActions = originRowActions(qc);

  // --- read the backends now
  let refreshing = $state(false);
  async function refresh() {
    if (refreshing || shownBackends.length === 0) return;
    refreshing = true;
    try {
      await Promise.all(
        shownBackends.map(async (i) =>
          qc.setQueryData(serverKeys.tree(i.slug), await refreshServer(i.slug)),
        ),
      );
      void qc.invalidateQueries({ queryKey: serverKeys.summary });
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      refreshing = false;
    }
  }
  const setSort = (s: NodeSort) => (sortParam.value = s === 'worst' ? null : s);
</script>

<PageHeader title="Nodes">
  {#snippet meta()}
    {#if headerLine}<span>{headerLine}</span>{/if}
  {/snippet}
  {#snippet primary()}
    <Button variant="outline" onclick={() => (backendOpen = true)}>
      <Plus aria-hidden="true" />
      Backend
    </Button>
    {#if addNodeBackends.length > 0}
      <Button onclick={openAddNode}>
        <Plus aria-hidden="true" />
        Node
      </Button>
    {:else}
      <DropdownMenu.Root>
        <DropdownMenu.Trigger>
          {#snippet child({ props })}
            <Button {...props}>
              <Plus aria-hidden="true" />
              Node
              <ChevronDown aria-hidden="true" />
            </Button>
          {/snippet}
        </DropdownMenu.Trigger>
        <DropdownMenu.Content align="end" class="max-w-72">
          <p class="text-muted-foreground px-2 py-1.5 text-xs">
            A node needs a backend that is set up first.
          </p>
          {#each setupTargets as i (i.slug)}
            <DropdownMenu.Item onSelect={() => openSetup(i.slug)}>
              Set up {i.name}
            </DropdownMenu.Item>
          {:else}
            <DropdownMenu.Item onSelect={() => (backendOpen = true)}>
              Add a backend
            </DropdownMenu.Item>
          {/each}
        </DropdownMenu.Content>
      </DropdownMenu.Root>
    {/if}
  {/snippet}
  {#snippet menu()}
    <DropdownMenu.Item onSelect={openFront}>Front a node</DropdownMenu.Item>
    <DropdownMenu.Item onSelect={() => (originOpen = true)}>
      Add an origin by hand
    </DropdownMenu.Item>
    <DropdownMenu.Separator />
    <DropdownMenu.Item onSelect={refresh} disabled={refreshing || shownBackends.length === 0}>
      Read the backends now
    </DropdownMenu.Item>
  {/snippet}
</PageHeader>

<div class="space-y-5">
  {#if summary.data && observable.length > 0}
    {@const notes = [
      ...(!observeOn ? [{ ...READING_OFF, field: 'manage.observe' }] : []),
      ...(!manageOn && anyWritable ? [{ ...CHANGES_OFF, field: 'manage.enabled' }] : []),
    ]}
    {#each notes as n (n.field)}
      <p class="text-muted-foreground -mt-2 flex items-start gap-2 text-[13px]" role="status">
        <Info class="mt-[3px] size-3.5 shrink-0" aria-hidden="true" />
        <span>
          {n.line}
          <Link
            href={edgesPaths.settings({ field: n.field })}
            class="text-primary whitespace-nowrap underline underline-offset-4"
          >
            {n.link}
          </Link>
        </span>
      </p>
    {/each}
  {/if}

  {#if summary.isError}
    <AdminListState error={summary.error} onRetry={() => void summary.refetch()} />
  {:else if summary.data && instances.length === 0}
    <EmptyState
      icon={Server}
      title={EMPTY_WORDS.noBackend.title}
      body={EMPTY_WORDS.noBackend.body}
      action={{ label: EMPTY_WORDS.noBackend.action, onclick: () => (backendOpen = true) }}
    />
  {/if}

  {#if instances.length > 0}
    <section
      aria-label="Backends"
      class="-mx-4 flex snap-x gap-3 overflow-x-auto px-4 pb-1 [contain:inline-size] sm:mx-0 sm:[contain:none] sm:grid sm:grid-cols-2 sm:overflow-visible sm:px-0 sm:pb-0 xl:grid-cols-3"
      data-slot="backend-strip"
    >
      {#each instances as i (i.slug)}
        {@const card = cardOf(i)}
        <BackendCard
          name={i.name}
          words={card.words}
          attention={card.attention}
          selected={backend === i.slug && multi}
          onDetails={() => openDetails(i.slug)}
          onAttention={() => setSearchParams({ backend: i.slug, show: 'attention' })}
          onSetUp={needsSetup(i) ? () => openSetup(i.slug) : null}
        />
      {/each}
    </section>
  {/if}

  {#if technical}
    <OriginsTechnical part="top" activeFilter={show} onFilter={(f) => (showParam.value = f)} />
  {/if}

  {#if instances.length > 0 || allRows.length > 0}
    <section aria-label="Nodes" class="space-y-3">
      <div class="flex flex-wrap items-center gap-x-1.5 gap-y-2">
        <div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter nodes">
          {#each chips as f (f)}
            <Chip
              label={FILTER_LABELS[f]}
              count={counts[f]}
              tone={f === 'attention' && counts[f] > 0 ? 'warn' : 'muted'}
              pressed={show === f}
              onclick={() => (showParam.value = f === 'all' ? null : f)}
            />
          {/each}
          {#if backend && multi}
            <Chip
              label={`Only ${instanceOf(backend)?.name ?? backend} ×`}
              pressed
              onclick={() => (backendParam.value = null)}
            />
          {/if}
          {#if technical}
            <span class="bg-border mx-1 h-4 w-px" aria-hidden="true"></span>
            {#each LAYERS as l (l)}
              <Chip
                label={LAYER_LABELS[l]}
                pressed={layer === l}
                onclick={() => (layerParam.value = l === 'all' ? null : l)}
              />
            {/each}
          {/if}
        </div>
        <div class="ms-auto flex items-center gap-1.5">
          <div class="relative w-44 sm:w-56">
            <Label for="node-filter" class="sr-only">Find a node</Label>
            <Search
              class="text-muted-foreground pointer-events-none absolute start-2.5 top-1/2 size-3.5 -translate-y-1/2"
              aria-hidden="true"
            />
            <Input
              id="node-filter"
              type="search"
              placeholder="Find a node"
              class="h-8 ps-8 text-sm"
              bind:value={query}
            />
          </div>
          <DropdownMenu.Root>
            <DropdownMenu.Trigger>
              {#snippet child({ props })}
                <Button {...props} variant="ghost" size="sm">
                  Columns
                  <ChevronDown aria-hidden="true" />
                </Button>
              {/snippet}
            </DropdownMenu.Trigger>
            <DropdownMenu.Content align="end">
              {#each NODE_COLUMNS as c (c)}
                {@const on = !hidden.includes(c)}
                <DropdownMenu.Item
                  role="menuitemcheckbox"
                  aria-checked={on}
                  closeOnSelect={false}
                  onSelect={() => toggleColumn(c)}
                >
                  <Check class={on ? 'size-4' : 'size-4 opacity-0'} aria-hidden="true" />
                  {COLUMN_LABELS[c]}
                </DropdownMenu.Item>
              {/each}
              <DropdownMenu.Separator />
              <DropdownMenu.Item
                role="menuitemcheckbox"
                aria-checked={technical}
                onSelect={() => (columnsParam.value = technical ? null : 'technical')}
              >
                <Check class={technical ? 'size-4' : 'size-4 opacity-0'} aria-hidden="true" />
                Technical details
              </DropdownMenu.Item>
            </DropdownMenu.Content>
          </DropdownMenu.Root>
        </div>
      </div>

      {#if table.kind === 'error' && table.failed === 'summary'}
        <AdminListState error={summary.error} onRetry={() => void summary.refetch()} />
      {:else if table.kind === 'error' && table.failed === 'edges'}
        <AdminListState error={edgeSummary.error} onRetry={() => void edgeSummary.refetch()} />
      {:else if table.kind === 'error'}
        <AdminListState error={attention.error} onRetry={() => void attention.refetch()} />
      {:else if table.kind === 'loading'}
        <Skeleton class="h-32" />
      {:else if allRows.length === 0}
        <EmptyState
          title={EMPTY_WORDS.noNodes.title}
          body={EMPTY_WORDS.noNodes.body}
          action={addNodeBackends.length > 0
            ? { label: EMPTY_WORDS.noNodes.action, onclick: openAddNode }
            : setupTargets.length > 0
              ? {
                  label: `Set up ${setupTargets[0]!.name}`,
                  onclick: () => openSetup(setupTargets[0]!.slug),
                }
              : null}
        />
      {:else if rows.length === 0}
        <EmptyState
          title={EMPTY_WORDS.noMatch.title}
          action={{
            label: EMPTY_WORDS.noMatch.action,
            onclick: () => {
              query = '';
              setSearchParams({ show: null, layer: null, backend: null });
            },
          }}
        />
      {:else}
        <div class="bg-card overflow-hidden rounded-xl border">
          <NodesTable
            {rows}
            {technical}
            {hidden}
            showBackend={multi}
            {sort}
            onSort={setSort}
            {canAdopt}
            onAdopt={startAdopt}
            onOpenRun={openRun}
            busySlug={originActions.busySlug}
            onProvision={(row) => originActions.askProvision(row)}
            onProbe={(row) => originActions.probe(row)}
          />
        </div>
      {/if}
    </section>
  {/if}

  {#if technical}
    <OriginsTechnical part="bottom" activeFilter={show} onFilter={(f) => (showParam.value = f)} />
  {/if}
</div>

{#if sheetInstance}
  <BackendSheet
    bind:open={backendSheetOpen}
    instance={sheetInstance}
    {manageOn}
    {observeOn}
    filtered={backend === sheetInstance.slug}
    onFilter={(on) => (backendParam.value = on ? sheetInstance.slug : null)}
    onSetUp={() => openSetup(sheetInstance.slug)}
  />
{/if}

<AddBackendDialog
  bind:open={backendOpen}
  accounts={originAccounts}
  onDone={() => invalidateServers(qc)}
/>

{#if addNodeOpen}
  <AddNodeDialog
    backends={addNodeBackends}
    onClose={closeAddNode}
    onFront={(slug, nodeUuid) =>
      setSearchParams({
        ...ADD_NODE_PARAMS,
        front: '1',
        run: null,
        backend: slug,
        node: nodeUuid,
      })}
    onByHand={(slug) => {
      closeAddNode();
      openAdd(slug);
    }}
    onAdopt={() => {
      setSearchParams({ ...ADD_NODE_PARAMS, show: 'by-hand' });
      toast.info('Pick the node to adopt: Adopt is in its row.');
    }}
  />
{/if}
{#if addFor && treeOf(addFor) && canWriteOn(addFor)}
  <AddNodeByHandDialog bind:open={addOpen} slug={addFor} tree={treeOf(addFor)!} />
{/if}
{#if adopt && treeOf(adopt.slug)}
  <AdoptNodeDialog
    bind:open={adoptOpen}
    slug={adopt.slug}
    node={adopt.node}
    modes={setupOf(adopt.slug)?.modes ?? []}
    tree={treeOf(adopt.slug)!}
  />
{/if}
{#if setupFor}
  <SetupSheet
    bind:open={setupOpen}
    slug={setupFor}
    setup={setupOf(setupFor)}
    accounts={originAccounts}
  />
{/if}

<NewRelayDialog
  bind:open={originOpen}
  kinds={['manual', 'backend-server']}
  onCreated={(slug) => router.navigate(edgesPaths.relay(slug))}
/>

<ConfirmDialog
  bind:open={originActions.provisionOpen}
  title="Provision a new edge?"
  body="Creates a billable resource at the provider and counts against today's account budget. The run opens in the origin's technical details."
  confirmLabel="Provision"
  onConfirm={() => originActions.confirmProvision()}
>
  {#if originActions.provisionRow}
    <p class="text-muted-foreground">Origin {originActions.provisionRow.relay.slug}</p>
  {/if}
</ConfirmDialog>

<!-- The node always comes first; the account step adds one when there is none. -->
{#if sheetOpen}
  <FrontNodeDialog
    open={sheetOpen}
    runId={runParam.value || null}
    server={frontParam.value === '1' ? backendParam.value || null : null}
    node={nodeParam.value || null}
    onRunCreated={(id) => openRun(id)}
    onClose={closeSheet}
  />
{/if}
