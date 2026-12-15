<script lang="ts">
  import { tick } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Plus from '@lucide/svelte/icons/plus';
  import Server from '@lucide/svelte/icons/server';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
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
  import { nodeFilter } from './lib/nodeFilter.svelte';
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
  import NodeStartDialog, { type PausedEnrollment } from './components/NodeStartDialog.svelte';
  import AdoptNodeDialog from './components/AdoptNodeDialog.svelte';
  import BackendCard from './components/BackendCard.svelte';
  import BackendSheet from './components/BackendSheet.svelte';
  import NodeFilters from './components/NodeFilters.svelte';
  import PagedRows from './ui/PagedRows.svelte';
  import NodesTable from './components/NodesTable.svelte';
  import SetupSheet from './components/SetupSheet.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import { toneOfDot, worstTone } from './ui/parts';
  import { codeOf } from './lib/run';
  import {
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
    type NodeRow,
    type NodeSort,
  } from './lib/nodesTable';
  import { EMPTY_WORDS, backendCardWords } from './lib/nodesPageWords';
  import { backendOf, serversPaths } from './lib/routes';
  import { setupReady, supportsSetup } from './setup/setupModel';
  import { originAccountsOf } from './lib/setupChange';
  import {
    needsYou,
    setupWords,
    nodeRestarting,
    nodesBeingChanged,
    serverErrorWords,
  } from './lib/words';

  import { acknowledgedOrigins, keyAlert } from './lib/alerts';
  import { useAcknowledgments } from './lib/acknowledgments.svelte';

  const qc = useQueryClient();
  const prefs = useAcknowledgments();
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
  const { filter: query, open: openNode, restore, selectedKey } = nodeFilter();

  function clearFilters() {
    query.value = '';
    setSearchParams({ show: null, layer: null, backend: null });
    document.getElementById('node-filter')?.focus();
  }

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
  // Fetch details for the selected backend, or all observable backends.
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
  const anyWritable = $derived(shownBackends.some((i) => i.writable));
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
      // Subscribe to data even while the tree is pending. Reading only isError
      // can miss a successful intent read and offer adoption for managed nodes.
      const intents = intentLists[idx]?.data?.intents ?? [];
      const applying = nodesBeingChanged(opsLists[idx]?.data?.ops ?? []);
      if (!tree) return [];
      const now = Date.now();
      return [
        {
          instance: { id: instance.id, slug: instance.slug, name: instance.name },
          nodes: tree.nodes,
          intents,
          attentionNodes: new Set(
            needsYou(tree).flatMap((r) =>
              r.nodeUuid && !prefs().has(keyAlert(instance.slug, r, r.text)) ? [r.nodeUuid] : [],
            ),
          ),
          restarting: (node, intent) => nodeRestarting(intent, applying.has(node.nodeUuid), now),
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
      acknowledged: acknowledgedOrigins(attention.data?.items ?? [], prefs()),
      hiddenBackendIds,
    }),
  );
  const backendRows = $derived(filterNodeRows(allRows, { show: 'all', backend }));
  const matches = $derived(filterNodeRows(backendRows, { show: 'all', layer, query: query.value }));
  const counts = $derived(filterCounts(matches));
  const rows = $derived(sortNodeRows(filterNodeRows(matches, { show }), sort));
  const manualReads = $derived(shownBackends.length > 0 && !observeOn);
  const changesOff = $derived(!manageOn && anyWritable);
  const headerLine = $derived(fleetLine(backendRows));
  // The origin statuses are part of every fronted row: a failed read is an
  // error with Retry, never an empty status. A shown backend's tree that fails
  // leaves the other backends available with a per-backend retry above them.
  const table = $derived(
    tableState([
      ['summary', summary],
      ['edges', edgeSummary],
      ['attention', attention],
      ...trees.map((t) => ['tree', { isPending: t.isPending, isError: false }] as const),
    ]),
  );
  let restored = $state(false);
  $effect(() => {
    if (restore && !restored && table.kind === 'ready') {
      restored = true;
      void tick().then(restore);
    }
  });
  const failures = $derived(
    shownBackends.flatMap((instance, idx) => {
      const failed = [trees[idx], setups[idx], intentLists[idx], opsLists[idx]].filter(
        (q) => q?.isError,
      );
      if (!failed.length) return [];
      return [{ instance, retry: () => failed.forEach((q) => void q?.refetch()) }];
    }),
  );
  const unread = $derived(
    shownBackends.filter(
      (i) => i.isActive && treeOf(i.slug)?.state.ok === false && !trees[at(i.slug)]?.isError,
    ),
  );
  const incomplete = $derived(failures.length > 0 || unread.length > 0);
  const showFilters = $derived(
    allRows.length > 0 ||
      !!backend ||
      show !== 'all' ||
      layer !== 'all' ||
      !!query.value ||
      technical,
  );

  // --- dialogs and sheets
  let paused = $state<PausedEnrollment | null>(null);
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
    if (addParam.value === 'backend' && summary.data) {
      if (instances.length) backendOpen = true;
      else router.navigate(serversPaths.setup(), { replace: true });
    }
  });
  $effect(() => {
    if (
      !originOpen &&
      !backendOpen &&
      (addParam.value === 'origin' ||
        (addParam.value === 'backend' && summary.data && instances.length))
    )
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
  let detailsTrigger: HTMLElement | null = null;
  function openDetails(slug: string) {
    detailsTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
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
    // Keep the full editor for changing an established setup. Resume new
    // backends in the same flow as Overview and Settings, including retries.
    const instance = instanceOf(slug);
    if (instance && supportsSetup(instance) && !setupReady(setupOf(slug))) {
      router.navigate(serversPaths.resumeSetup(slug));
      return;
    }
    setupFor = slug;
    setupOpen = true;
  }
  function openAdd(slug: string) {
    closeAddNode();
    addFor = slug;
    addOpen = true;
  }
  const canAdopt = (row: NodeRow) =>
    !!row.backend &&
    canWriteOn(row.backend.slug) &&
    setupOf(row.backend.slug)?.state === 'ready' &&
    intentLists[at(row.backend.slug)]?.isSuccess === true;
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
    supportsSetup(i) && setupOf(i.slug)?.exists === false;
  const setupTargets = $derived(shownBackends.filter(needsSetup));
  const pendingSetup = $derived(
    shownBackends.filter(
      (i) => supportsSetup(i) && setupOf(i.slug)?.exists && !setupReady(setupOf(i.slug)),
    ),
  );

  const showInventory = $derived(
    instances.length > 0 || allRows.length > 0 || !!backend || technical,
  );

  // Filtering from the backend list should bring the results back into view.
  async function showResults(patch: Record<string, string | null>) {
    setSearchParams(patch);
    await tick();
    document.getElementById('node-results')?.focus();
  }
  // The backends Add a node offers: set up, with their modes and the names already taken.
  const addNodeBackends = $derived<AddNodeBackend[]>(
    addTargets.flatMap((i) => {
      const setup = setupOf(i.slug);
      if (!setup || !setupReady(setup) || !supportsSetup(i)) return [];
      const idx = at(i.slug);
      return [
        {
          id: i.id,
          slug: i.slug,
          name: i.name,
          modes: setup.modes,
          adoptable: backendRows.some(
            (row) => row.backend?.slug === i.slug && row.adoptable && canAdopt(row),
          ),
          takenNames: [
            ...(treeOf(i.slug)?.nodes.map((n) => n.name) ?? []),
            ...(intentLists[idx]?.data?.intents.map((n) => n.name) ?? []),
          ],
        },
      ];
    }),
  );

  const requestedServer = searchParam('server');
  const chooseEntry = $derived.by(() => {
    const params = router.searchParams;
    if (!params.get('step') && !params.get('mode') && !params.get('name')) return true;
    // Allow a bookmarked activation to report progress even during a failed read.
    if (params.get('step') === 'online') return false;
    const target = addNodeBackends.find((b) => b.slug === requestedServer.value);
    if (requestedServer.value) return !target?.modes.some((m) => m.placement === 'bound');
    return !addNodeBackends.some((b) => b.modes.some((m) => m.placement === 'bound'));
  });
  let pager = $state<{ reveal(index: number): void }>();
  async function showAdoptable(slug: string) {
    // Added by hand lists standalone origins. Keep the current search and
    // filters unless they hide every node the operator could adopt.
    const eligible = (row: NodeRow) => row.backend?.slug === slug && row.adoptable && canAdopt(row);
    const target = { ...ADD_NODE_PARAMS, ...(multi ? { backend: slug } : {}) };
    if (!backendRows.some(eligible)) {
      closeAddNode();
      toast.info('There are no nodes to adopt on the selected backends.');
      return;
    }
    if (rows.some(eligible)) await showResults(target);
    else {
      query.value = '';
      await showResults({ ...target, show: null, layer: null });
    }
    pager?.reveal(rows.findIndex(eligible));
    toast.info('Choose Adopt on the row of an existing backend node.');
  }
  const readyToAdd = $derived(addNodeBackends.length > 0);
  const waitingForSetup = $derived(!readyToAdd && setupTargets.length > 0);

  // --- the backend cards
  let backendsOpen = $state(false);
  async function revealBackends() {
    backendsOpen = true;
    await tick();
    const trigger = document.querySelector<HTMLElement>('#backend-list summary');
    trigger?.focus();
    trigger?.scrollIntoView({ block: 'start' });
  }

  const now = $derived(summary.dataUpdatedAt || Date.now());
  const cardOf = (i: (typeof instances)[number]) => {
    const mine = allRows.filter((r) => r.backend?.slug === i.slug);
    // Its tree, once read, is fresher than the summary.
    const t = treeOf(i.slug);
    const read = trees[at(i.slug)]?.isError
      ? { ...i, ok: false }
      : t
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
  const originAccounts = $derived(originAccountsOf(providers.data?.accounts ?? []));

  const originActions = originRowActions(qc);

  // --- read the backends now
  let refreshing = $state(false);
  async function refresh(targets = shownBackends) {
    if (refreshing || shownBackends.length === 0) return;
    refreshing = true;
    try {
      await Promise.all(
        targets.map(async (i) =>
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

<PageHeader title="Nodes" compact class="mb-3">
  {#snippet meta()}
    {#if table.kind === 'ready' && backendRows.length}
      <span class="max-[360px]:sr-only">
        {backendRows.length} listed{incomplete ? ' · partial data' : ''}
      </span>
    {/if}
    {#if headerLine}<span class="max-sm:hidden">{headerLine}</span>{/if}
    {#if instances.length}
      <button
        type="button"
        class="text-primary hover:underline underline-offset-4 font-medium max-sm:-my-3"
        onclick={revealBackends}
        aria-controls="backend-list"
        aria-expanded={backendsOpen}
      >
        {instances.length}
        {multi ? 'backends' : 'backend'}
      </button>
    {/if}
  {/snippet}
  {#snippet primary()}
    {#if readyToAdd}
      <Button onclick={openAddNode}><Plus aria-hidden="true" /> Add a node</Button>
    {:else if waitingForSetup}
      {#if setupTargets.length === 1}
        <Button onclick={() => openSetup(setupTargets[0]!.slug)}>Continue setup</Button>
      {:else}
        <DropdownMenu.Root>
          <DropdownMenu.Trigger>
            {#snippet child({ props })}
              <Button {...props}>Continue setup <ChevronDown aria-hidden="true" /></Button>
            {/snippet}
          </DropdownMenu.Trigger>
          <DropdownMenu.Content align="end" class="max-w-60 max-h-[65dvh] overflow-y-auto">
            {#each setupTargets as i (i.slug)}
              <DropdownMenu.Item
                class="[overflow-wrap:anywhere] max-sm:min-h-11"
                onSelect={() => openSetup(i.slug)}
              >
                {i.name}
              </DropdownMenu.Item>
            {/each}
          </DropdownMenu.Content>
        </DropdownMenu.Root>
      {/if}
    {:else if instances.length && !anyWritable && !backend}
      <Button onclick={() => (backendOpen = true)}><Plus aria-hidden="true" />Add a backend</Button>
    {/if}
  {/snippet}
  {#snippet menu()}
    {#if instances.length && (anyWritable || backend)}
      <DropdownMenu.Item class="max-sm:min-h-11" onSelect={() => (backendOpen = true)}>
        Add a backend
      </DropdownMenu.Item>
    {/if}
    <DropdownMenu.Item class="max-sm:min-h-11" onSelect={openFront}>Front a node</DropdownMenu.Item>
    <DropdownMenu.Item class="max-sm:min-h-11" onSelect={() => (originOpen = true)}>
      Add an origin by hand
    </DropdownMenu.Item>
    <DropdownMenu.Separator />
    <DropdownMenu.Item
      class="max-sm:min-h-11"
      onSelect={() => void refresh()}
      disabled={refreshing || shownBackends.length === 0}
    >
      Read the backends now
    </DropdownMenu.Item>
  {/snippet}
</PageHeader>

<div class="space-y-3">
  {#if summary.isError}
    <AdminListState error={summary.error} onRetry={() => void summary.refetch()} />
  {:else if summary.isPending}
    <Skeleton class="h-32" />
  {:else if instances.length === 0}
    <EmptyState
      icon={Server}
      title={EMPTY_WORDS.noBackend.title}
      body={EMPTY_WORDS.noBackend.body}
      action={{ label: EMPTY_WORDS.noBackend.action, href: serversPaths.setup() }}
    />
  {/if}
  {#if summary.data && (manualReads || changesOff || (waitingForSetup && allRows.length))}
    <div
      class="flex flex-wrap items-center justify-between gap-x-4 rounded-xl border bg-muted/50 px-3 py-2 text-[13px] sm:px-4 sm:py-3"
      role="status"
    >
      <div class="min-w-0 space-y-1 [overflow-wrap:anywhere]">
        {#if manualReads || changesOff}
          <p class="font-semibold text-sm">
            {[manualReads && 'Manual reads', changesOff && 'Changes off']
              .filter(Boolean)
              .join(' · ')}
          </p>
        {/if}
        {#if waitingForSetup && allRows.length}
          <p class="text-muted-foreground">
            Set up {setupTargets.length === 1 ? setupTargets[0]!.name : 'a backend'} to add a node.
          </p>
        {:else if manualReads}
          <p class="text-muted-foreground">Status may be stale between reads.</p>
        {/if}
      </div>
      {#if manualReads || changesOff}
        <Link
          href={edgesPaths.settings({ field: manualReads ? 'manage.observe' : 'manage.enabled' })}
          class="text-primary inline-flex items-center font-semibold hover:underline underline-offset-4"
        >
          Review settings
        </Link>
      {/if}
    </div>
  {/if}

  {#each failures as f (f.instance.slug)}
    <div
      class="flex flex-wrap items-center gap-2 rounded-lg bg-warning-soft text-warning px-3 py-2 text-sm"
      role="status"
    >
      <span class="min-w-0 flex-1 basis-52 [overflow-wrap:anywhere]">
        Could not load all data for {f.instance.name}. The list may be incomplete.
      </span>
      <Button size="sm" variant="outline" onclick={f.retry}>Retry</Button>
    </div>
  {/each}
  {#each unread as i (i.slug)}
    <div
      class="flex flex-wrap items-center gap-2 rounded-lg bg-warning-soft text-warning px-3 py-2 text-sm"
      role="status"
    >
      <span class="min-w-0 flex-1 basis-52 [overflow-wrap:anywhere]">
        Could not read {i.name}. Node status may be out of date.
      </span>
      <Button size="sm" variant="outline" disabled={refreshing} onclick={() => void refresh([i])}>
        Read again
      </Button>
    </div>
  {/each}
  {#each pendingSetup as i (i.slug)}
    {@const setup = setupOf(i.slug)!}
    <div
      class="flex flex-wrap items-center gap-2 rounded-lg bg-muted px-3 py-2 text-sm"
      role="status"
    >
      <span class="min-w-0 flex-1 basis-52 [overflow-wrap:anywhere]">
        {i.name} · {setupWords(setup)}
      </span>
      <Button size="sm" variant="outline" onclick={() => openSetup(i.slug)}>
        {setup.running ? 'View progress' : 'Continue setup'}
      </Button>
    </div>
  {/each}
  {#if instances.length && !anyWritable}
    <p class="text-muted-foreground text-sm">
      {backend || !multi
        ? 'This backend cannot accept new nodes here.'
        : 'None of these backends can accept new nodes here.'}
      <Link
        href={serversPaths.backends({ backend: backend ?? undefined })}
        class="text-primary underline underline-offset-4"
      >
        Review backend settings
      </Link>
    </p>
  {/if}

  {#if technical}
    <OriginsTechnical />
  {/if}

  {#if table.kind === 'error' && table.failed !== 'summary'}
    {@const failed = table.failed === 'edges' ? edgeSummary : attention}
    <p class="text-sm">
      Could not load {table.failed === 'edges' ? 'node addresses' : 'address status'}. Retry to see
      which nodes need action.
    </p>
    <AdminListState error={failed.error} onRetry={() => void failed.refetch()} />
  {:else if showInventory && !summary.isError}
    <section
      aria-label="Nodes"
      class="@container/nodes space-y-3 scroll-mt-4 outline-none"
      id="node-results"
      tabindex="-1"
    >
      {#if showFilters}
        <NodeFilters
          bind:query={query.value}
          {instances}
          {backend}
          {show}
          {layer}
          {counts}
          {technical}
          {hidden}
          {toggleColumn}
          {sort}
          onSort={setSort}
        />
        <span class="sr-only" role="status">{rows.length} results</span>
      {/if}
      {#if table.kind === 'loading'}
        <Skeleton class="h-32" />
      {:else if rows.length === 0 && (query.value || show !== 'all' || layer !== 'all' || (backend && multi && !incomplete))}
        <EmptyState
          title={incomplete ? 'No matches in the available data' : EMPTY_WORDS.noMatch.title}
          body="Try a different name or clear your filters."
          action={{ label: EMPTY_WORDS.noMatch.action, onclick: clearFilters }}
        />
      {:else if rows.length === 0}
        {#if !incomplete && instances.length && !pendingSetup.length}
          <EmptyState
            title={EMPTY_WORDS.noNodes.title}
            body={waitingForSetup
              ? 'Set up a backend to choose which connection modes your first node will serve.'
              : readyToAdd
                ? 'Add your first node to give members a way to connect.'
                : EMPTY_WORDS.noNodes.body}
            action={readyToAdd
              ? { label: 'Add a node', onclick: openAddNode }
              : waitingForSetup && setupTargets.length === 1
                ? { label: 'Continue setup', onclick: () => openSetup(setupTargets[0]!.slug) }
                : null}
          />
        {/if}
      {:else}
        <div class="bg-popover dark:bg-card overflow-hidden rounded-xl border">
          {#key JSON.stringify([query.value, show, layer, backend, sort, technical])}
            <PagedRows
              bind:this={pager}
              {rows}
              label="nodes"
              size={15}
              initialIndex={restored ? 0 : rows.findIndex((row) => row.key === selectedKey)}
            >
              {#snippet children(page)}
                <NodesTable
                  rows={page}
                  {technical}
                  {hidden}
                  showBackend={multi}
                  {sort}
                  onSort={setSort}
                  onOpenNode={openNode}
                  {canAdopt}
                  onAdopt={startAdopt}
                  onOpenRun={openRun}
                  busySlug={originActions.busySlug}
                  onProvision={(row) => originActions.askProvision(row)}
                  onProbe={(row) => originActions.probe(row)}
                />
              {/snippet}
            </PagedRows>
          {/key}
        </div>
      {/if}
    </section>
  {/if}

  {#if instances.length}
    <details
      bind:open={backendsOpen}
      id="backend-list"
      class="group bg-popover dark:bg-card rounded-xl border"
    >
      <summary
        class="flex cursor-pointer items-center justify-between gap-3 rounded-xl px-3 py-3 text-sm hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring sm:px-4 scroll-mt-4"
      >
        <span>
          <strong>{instances.length} {multi ? 'backends' : 'backend'}</strong>
          <span class="text-muted-foreground mt-0.5 block text-[13px]">
            Setup, recent reads and permissions
          </span>
        </span>
        <ChevronDown class="size-4 shrink-0 -rotate-90 group-open:rotate-0" aria-hidden="true" />
      </summary>
      {#each instances as i (i.slug)}
        {@const card = cardOf(i)}
        <BackendCard
          name={i.name}
          words={card.words}
          attention={card.attention}
          selected={backend === i.slug && multi}
          onDetails={() => openDetails(i.slug)}
          onAttention={() => {
            query.value = '';
            void showResults({ backend: i.slug, show: 'attention', layer: null });
          }}
          onSetUp={needsSetup(i) && !waitingForSetup ? () => openSetup(i.slug) : null}
        />
      {/each}
    </details>
  {/if}
</div>

{#if sheetInstance}
  <BackendSheet
    bind:open={backendSheetOpen}
    instance={sheetInstance}
    problems={table.kind === 'ready'
      ? sortNodeRows(
          allRows.filter(
            (r) => r.backend?.slug === sheetInstance.slug && r.attention && r.guidance,
          ),
          'worst',
        )
      : []}
    {manageOn}
    {observeOn}
    filtered={backend === sheetInstance.slug}
    onFilter={(on) => {
      detailsTrigger = null;
      backendParam.value = on ? sheetInstance.slug : null;
    }}
    onRestoreFocus={() => {
      if (setupOpen) return;
      if (detailsTrigger) detailsTrigger.focus();
      else document.getElementById('node-results')?.focus();
    }}
    onSetUp={() => openSetup(sheetInstance.slug)}
  />
{/if}

<AddBackendDialog
  bind:open={backendOpen}
  accounts={originAccounts}
  onDone={() => invalidateServers(qc)}
/>

{#if addNodeOpen && chooseEntry}
  <NodeStartDialog
    backends={addNodeBackends}
    selected={requestedServer.value}
    entry={{
      instances: instances.filter((i) => !backend || i.slug === backend),
      loading: summary.isPending || (manageOn && table.kind === 'loading'),
      failed: summary.isError || failures.length > 0,
      manageOn,
      observeOn,
      onOrigin: () => setSearchParams({ ...ADD_NODE_PARAMS, add: 'origin' }),
      onRetry: () => invalidateServers(qc),
      resume: paused,
    }}
    onAdopt={showAdoptable}
    onByHand={openAdd}
    onClose={closeAddNode}
  />
{:else if addNodeOpen}
  <AddNodeDialog
    backends={addNodeBackends}
    onPause={(value) => (paused = value)}
    onClose={closeAddNode}
    onFront={(slug, nodeUuid) =>
      setSearchParams({
        ...ADD_NODE_PARAMS,
        front: '1',
        run: null,
        backend: slug,
        node: nodeUuid,
      })}
    onByHand={openAdd}
    onAdopt={showAdoptable}
  />
{/if}
{#if addFor && treeOf(addFor) && canWriteOn(addFor)}
  <AddNodeByHandDialog bind:open={addOpen} slug={addFor} tree={treeOf(addFor)!} />
{/if}
{#if adopt && treeOf(adopt.slug) && canWriteOn(adopt.slug) && setupOf(adopt.slug)?.state === 'ready'}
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
  title="Create a new address?"
  body="Creates a billable resource at the provider and counts against today's account budget. You can follow the run on the node's page."
  confirmLabel="Provision"
  onConfirm={() => originActions.confirmProvision()}
>
  {#if originActions.provisionRow}
    <p class="text-muted-foreground">Node {originActions.provisionRow.relay.slug}</p>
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
