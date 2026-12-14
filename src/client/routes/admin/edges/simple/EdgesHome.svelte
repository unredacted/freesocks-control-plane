<script lang="ts">
  /**
   * Overview (`/admin/servers`, the first tab of the Servers tab bar): the
   * fleet at a glance. Top to bottom:
   *
   *   Fleet summary and grouped issues, followed by the busiest tasks.
   *   Resume setup when the fleet is empty. Once nodes exist, optional
   *   fronting steps follow the nodes and countries.
   *
   * URL state: `?protect=1` opens the protect sheet (`&server=<slug>&node=<uuid>`
   * preselect a node, as the Nodes page links to it), `?run=<id>` opens a run's
   * progress, `?account=new` opens Add a provider account (Getting started).
   *
   * Nothing here is asked of the server for this page alone: it reads what the
   * other tabs read (edge attention and summary, each backend's tree, intents,
   * setup, SNI transports, port changes and changes, the countries summary,
   * the provider accounts, the setup status). The model helpers are
   * ../../servers/overview/overviewModel.ts (Action needed) and fleetModel.ts
   * (verdict, headline, stats, node rows, country cards, Getting started).
   * BackendFeed hands up each active backend’s data. dataAge.ts dates the
   * snapshot independently of cache reads. Only an explicit Refresh backend
   * requests an observation. Missing figures are unknown or omitted.
   *
   * The switches that run the fleet live in Settings -> Everyday; the hero
   * only says where automatic replacement and paused work stand, each with a
   * link to its line there.
   */
  import { untrack } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { router } from '@client/stores/router.svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import {
    attentionQuery,
    countryViewSummaryQuery,
    edgeConfigQuery,
    edgeKeys,
    edgeSummaryQuery,
    invalidateOverview,
    invalidateRelay,
    maintenanceQuery,
    providersQuery,
    requireRelayEdges,
    retrySetupRun,
    setupStatusQuery,
  } from '@client/lib/edgesApi';
  import { sniKeys } from '@client/lib/sniApi';
  import { observationSummary, providerChecks } from '../../servers/overview/dataAge';
  import FleetPreview from '../../servers/overview/FleetPreview.svelte';
  import { serverKeys, serverSummaryQuery } from '@client/lib/serversApi';
  import { acknowledgedOrigins } from '../../servers/lib/alerts';
  import { useAcknowledgments } from '../../servers/lib/acknowledgments.svelte';
  import { actionNeededReader } from '../../servers/lib/actionNeeded.svelte';
  import ActionNeeded from '../../servers/overview/ActionNeeded.svelte';
  import BackendFeed, { type BackendReport } from '../../servers/overview/BackendFeed.svelte';
  import CountryCards from '../../servers/overview/CountryCards.svelte';
  import GettingStarted from '../../servers/overview/GettingStarted.svelte';
  import NodesCard from '../../servers/overview/NodesCard.svelte';
  import OverviewHero from '../../servers/overview/OverviewHero.svelte';
  import {
    type StartStep,
    countryCards,
    fleetNodeCounts,
    reviewTones,
    gettingStarted,
    heroStats,
    nodeKey,
    nodeLines,
    overviewHeadline,
    overviewVerdict,
    peopleOnline,
    trafficToday,
  } from '../../servers/overview/fleetModel';
  import { frontedCount, oldestRead } from '../../servers/overview/overviewModel';
  import { nodeRestarting, nodesBeingChanged } from '../../servers/lib/words';
  import { buildNodeRows, type BackendInput } from '../../servers/lib/nodesTable';
  import AdminListState from '../../AdminListState.svelte';
  import type { AttentionItem } from '../lib/attention';
  import { runAttentionCall } from '../lib/attentionCalls';
  import { attentionCallDeps } from '../lib/attentionCallDeps';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { statusIndex } from '../overview/derive';
  import { edgesPaths } from '../lib/routes';
  import EndpointTestCard from './EndpointTestCard.svelte';
  import FrontNodeDialog from './FrontNodeDialog.svelte';
  import ProviderAccountDialog from '../forms/ProviderAccountDialog.svelte';
  import { automationNote, automationState } from './runWords';

  const qc = useQueryClient();
  const summary = edgeSummaryQuery();
  const attention = attentionQuery();
  const config = edgeConfigQuery();
  const servers = serverSummaryQuery();
  const setup = setupStatusQuery(() => null);
  const countries = countryViewSummaryQuery();
  const providers = providersQuery();
  const maintenance = maintenanceQuery();

  const protectParam = searchParam('protect');
  const runParam = searchParam('run');
  const serverParam = searchParam('server');
  const nodeParam = searchParam('node');
  // Getting started's "Connect an account": Add a provider account, here (`?account=new`).
  const accountParam = searchParam('account');
  let accountOpen = $state(false);
  let accountSeen = '';
  $effect(() => {
    const v = accountParam.value;
    if (v === accountSeen) return;
    accountSeen = v;
    accountOpen = v === 'new';
  });
  // Closed (or added): the address forgets it.
  $effect(() => {
    if (!accountOpen && untrack(() => accountParam.value) === 'new') accountParam.value = null;
  });
  const sheetOpen = $derived(protectParam.value === '1' || runParam.value !== '');

  // Each observable backend's own queries (BackendFeed) hand their data up here, keyed by slug.
  const feedBackends = $derived(
    (servers.data?.instances ?? []).filter((i) => i.observable && i.isActive),
  );
  const reports = $state<Record<string, BackendReport>>({});
  function onBackendReport(slug: string, report: BackendReport | null) {
    if (report) reports[slug] = report;
    else delete reports[slug];
  }
  const backendReports = $derived(
    feedBackends.map((i) => reports[i.slug]).filter((r): r is BackendReport => !!r),
  );

  // --- Action needed: the same list (and count) as the top bar's fleet chip
  const prefs = useAcknowledgments();
  const action = actionNeededReader(
    () => backendReports,
    () => feedBackends.length,
  );
  const actionRows = $derived(action.rows);
  let now = $state(Date.now());
  $effect(() => {
    // Only advance displayed ages. The existing queries own all polling.
    const timer = setInterval(() => (now = Date.now()), 15_000);
    return () => clearInterval(timer);
  });
  const observations = $derived(backendReports.map((r) => r.observation));
  const age = $derived(observationSummary(observations, now));
  const hiddenBackendIds = $derived(
    new Set(servers.data?.instances.filter((i) => !i.isActive).map((i) => i.id)),
  );
  const failures = $derived.by(() => {
    const sources = [
      ['Backend list', servers],
      ['Origins', summary],
      ['Country checks', countries],
      ['Provider accounts', providers],
      ['Automation settings', config],
      ['Maintenance', maintenance],
      ['Setup status', setup],
    ] as const;
    return [
      ...sources.flatMap(([label, q]) =>
        q.isError
          ? [
              q.dataUpdatedAt
                ? label + ' (last loaded ' + new Date(q.dataUpdatedAt).toLocaleString() + ')'
                : label,
            ]
          : [],
      ),
      ...backendReports.flatMap((r) => {
        const missing = [...r.missing];
        if (r.observation.problem === 'reload') missing.unshift('Node data');
        return missing.length ? [r.input.name + ' · ' + missing.join(', ')] : [];
      }),
    ];
  });
  const incomplete = $derived(attention.isError || failures.length > 0);
  const groups = $derived(action.groups);

  // --- the fleet: the Nodes table's rows, worst first
  const nodeInputs = $derived<BackendInput[]>(
    feedBackends.flatMap((i): BackendInput[] => {
      const report = reports[i.slug];
      const view = report?.view;
      const applying = nodesBeingChanged(report?.ops ?? []);
      const now = Date.now();
      return view
        ? [
            {
              instance: { id: i.id, slug: i.slug, name: i.name },
              nodes: view.nodes,
              intents: view.intents,
              restarting: (node, intent) =>
                nodeRestarting(intent, applying.has(node.nodeUuid), now),
            },
          ]
        : [];
    }),
  );
  const nodeIndex = $derived(
    new Map(
      nodeInputs.flatMap((b) =>
        b.nodes.map((n) => [nodeKey(b.instance.slug, n.nodeUuid), n] as const),
      ),
    ),
  );
  const rows = $derived(
    buildNodeRows({
      backends: nodeInputs,
      origins: summary.data?.relays ?? [],
      hiddenBackendIds,
      statuses: statusIndex(attention.data?.origins),
      acknowledged: acknowledgedOrigins(attention.data?.items ?? [], prefs()),
    }),
  );
  const lines = $derived(nodeLines(rows, nodeIndex));
  // Include last-known nodes only when the snapshot has its own timestamp.
  const readIndex = $derived(
    new Map(
      nodeInputs
        .filter((b) => reports[b.instance.slug]?.observation.observedAt)
        .flatMap((b) => b.nodes.map((n) => [nodeKey(b.instance.slug, n.nodeUuid), n] as const)),
    ),
  );
  const nodeCounts = $derived(fleetNodeCounts(rows, readIndex));
  const nodesUnread = $derived(
    age.partial || summary.isError || servers.isError || attention.isError,
  );
  const allNodes = $derived([...readIndex.values()]);
  const fronted = $derived.by(() => {
    if (!attention.data) return null;
    const excluded = new Set(
      (summary.data?.relays ?? []).flatMap(({ relay }) =>
        relay.origin.kind === 'panel-node' && hiddenBackendIds.has(relay.origin.backendServerId)
          ? [relay.id]
          : [],
      ),
    );
    return frontedCount((attention.data.origins ?? []).filter((o) => !excluded.has(o.relayId)));
  });
  const treesPending = $derived(
    backendReports.length < feedBackends.length ||
      backendReports.some((r) => !r.view && !r.input.readFailed),
  );
  const verdict = $derived(
    overviewVerdict({
      tones: reviewTones(rows),
      countries: countries.data?.countries,
      nodes: nodeCounts,
      severities: groups.map((g) => g.severity),
      acknowledged: action.acknowledged[0]?.severity,
      incomplete,
      stale: age.stale,
      nodesUnread,
      anyBackend: (servers.data?.instances.length ?? 0) > 0,
    }),
  );
  const headline = $derived(
    overviewHeadline({
      nodes: nodeCounts,
      people: peopleOnline(allNodes),
      nodesUnread,
      partial: nodesUnread,
      lastKnown: age.stale,
    }),
  );
  const bytes = $derived(trafficToday(allNodes));
  const stats = $derived(
    heroStats({
      nodes: nodeCounts,
      fronted,
      trafficToday: bytes,
      frontedFailed: attention.isError || servers.isError || summary.isError,
      countriesFailed: countries.isError,
      trafficQualifier:
        age.partial ||
        servers.isError ||
        (bytes !== null && allNodes.some((n) => !n.numbers.trafficToday))
          ? 'Partial'
          : age.stale && bytes !== null
            ? 'Last known'
            : undefined,
      countries: countries.data?.countries ?? null,
    }),
  );

  const cards = $derived(countryCards(countries.data?.countries ?? [], allNodes));
  let historyOpen = $state(false);
  const compact = $derived(
    action.summary.critical > 0 && !historyOpen && lines.length > 0 && !treesPending,
  );
  const traffic = $derived(stats.find((stat) => stat.label === 'Traffic today'));
  const previewSize = 5;
  const hasHistory = $derived(
    [...lines.slice(0, previewSize), ...cards].some((row) =>
      row.bars?.some((mark) => mark !== 'none'),
    ),
  );
  const start = $derived(
    gettingStarted({
      backends: servers.data?.instances.length ?? null,
      nodes: nodesUnread || treesPending || incomplete ? null : lines.length,
      countries: countries.isError ? null : (countries.data?.countries.length ?? null),
      providerAccounts: providers.isError ? null : (providers.data?.accounts.length ?? null),
      fronted,
    }),
  );
  const firstRun = $derived(start !== null && !start.optional);

  const loadedAt = $derived(
    oldestRead([
      servers.dataUpdatedAt,
      summary.dataUpdatedAt,
      attention.dataUpdatedAt,
      countries.dataUpdatedAt,
      providers.dataUpdatedAt,
      config.dataUpdatedAt,
      setup.dataUpdatedAt,
      maintenance.dataUpdatedAt,
      ...backendReports.map((r) => r.updatedAt),
    ]),
  );
  async function reload() {
    const keys = [
      edgeKeys.summary,
      edgeKeys.attention,
      serverKeys.all,
      edgeKeys.countryViewSummary,
      edgeKeys.providersList,
      edgeKeys.config,
      edgeKeys.maintenance,
      edgeKeys.setupStatus(null),
      ...feedBackends.map((i) => sniKeys.transports(i.slug)),
    ];
    await Promise.all(keys.map((queryKey) => qc.refetchQueries({ queryKey, type: 'active' })));
    now = Date.now();
  }

  // --- automation
  const autoState = $derived(config.data ? automationState(config.data.config) : null);
  const automation = $derived(autoState ? autoState.replaces : null);
  const autoNote = $derived(autoState ? automationNote(autoState) : null);
  // --- the test card opened from an Action needed row (a spare, a retest, a go-live check)
  let testEdgeIds = $state<string[]>([]);
  let testRelayId = $state<string | null>(null);
  let testRelaySlug = $state<string | null>(null);
  let testRunId = $state<string | null>(null);
  function closeTest() {
    testEdgeIds = [];
    testRelayId = null;
    testRelaySlug = null;
    testRunId = null;
  }

  async function goLive(relayId: string, slug: string | null): Promise<void> {
    const res = await requireRelayEdges(relayId);
    if (res.pending.length > 0) {
      // The server already opened the activation run (needs_you: try_it): the
      // ticks go to that run, never to a second require-edges call.
      testEdgeIds = res.pending.map((p) => p.edgeId);
      testRelayId = relayId;
      testRelaySlug = slug;
      testRunId = res.runId;
      toast.message('Test each address first. Going live continues once every one works.');
      return;
    }
    closeTest();
    toast.success('Going live.');
    if (slug) invalidateRelay(qc, slug);
    else invalidateOverview(qc);
    runParam.value = res.runId;
  }

  /**
   * Server-call attention actions (lib/attentionCalls.ts): a publish puts the
   * named spare in use and opens its run, the test card and go-live open here.
   */
  const attentionDeps = attentionCallDeps(qc, {
    openTest: (item) => {
      testEdgeIds = item.edgeId ? [item.edgeId] : [];
      testRelayId = null;
      testRelaySlug = item.relaySlug;
      testRunId = null;
    },
    goLive: (item) => goLive(item.relayId!, item.relaySlug),
  });
  const onAction = (item: AttentionItem) => runAttentionCall(item, attentionDeps);

  // The preset node (`server`, `node`) belongs to one opening of the sheet only.
  function openProtect() {
    setSearchParams({ protect: '1', run: null, server: null, node: null });
  }
  function closeSheet() {
    setSearchParams({ protect: null, run: null, server: null, node: null });
    invalidateOverview(qc);
  }

  const LINKISH =
    'text-primary focus-visible:ring-ring/50 rounded-sm font-medium underline-offset-4 outline-none hover:underline focus-visible:ring-3 disabled:opacity-50';
</script>

{#each feedBackends as b (b.slug)}
  <BackendFeed
    slug={b.slug}
    name={b.name}
    writable={b.writable}
    setUp={b.setUp}
    manageOn={servers.data?.config['manage.enabled'] ?? false}
    onReport={onBackendReport}
  />
{/each}

<div class="space-y-4">
  {#if summary.isError && !summary.data}
    <AdminListState error={summary.error} onRetry={() => void summary.refetch()} />
  {:else if servers.isError && !servers.data}
    <AdminListState error={servers.error} onRetry={() => void servers.refetch()} />
  {:else if summary.isPending || servers.isPending || attention.isPending}
    <Skeleton class="h-48 w-full rounded-xl" />
  {:else}
    {#if testEdgeIds.length > 0}
      <EndpointTestCard
        edgeIds={testEdgeIds}
        runId={testRunId}
        onClose={closeTest}
        onRetried={(id) => {
          closeTest();
          setSearchParams({ run: id, protect: null, server: null, node: null });
        }}
        onDoesNotWork={testRelaySlug
          ? (edgeId) => {
              // The node page knows what the address is (in use or a spare) and how to replace it.
              const slug = testRelaySlug!;
              closeTest();
              router.navigate(edgesPaths.node(slug, { test: edgeId }));
            }
          : undefined}
        onAllDone={() => {
          const relayId = testRelayId;
          const runId = testRunId;
          closeTest();
          // Every address ticked: resume the activation run the server opened
          // (it re-checks the confirmations and carries on to go-live).
          if (runId)
            void retrySetupRun(runId, {})
              .then(() => {
                toast.success('Going live.');
                invalidateOverview(qc);
                runParam.value = runId;
              })
              .catch((e) => toast.error(edgeErrorMessage(e)));
          else if (relayId)
            void goLive(relayId, null).catch((e) => toast.error(edgeErrorMessage(e)));
        }}
      />
    {/if}

    {#snippet setupCard(step: StartStep)}
      <GettingStarted
        current={step}
        readiness={setup.data ?? null}
        onFront={openProtect}
        onAccount={() => (accountParam.value = 'new')}
      />
    {/snippet}
    {#if start && !start.optional}
      {@render setupCard(start)}
    {/if}

    {#snippet panel()}
      <!-- A failed edge attention read shows inline; the other sources' rows still list. -->
      <ActionNeeded
        variant="panel"
        partial={incomplete}
        max={Math.max(1, action.summary.critical)}
        rows={actionRows}
        {onAction}
        edgeError={attention.isError ? attention.error : null}
        onEdgeRetry={() => void attention.refetch()}
      />
    {/snippet}
    {#snippet foot()}
      <!-- The switches themselves are on Settings -> Everyday; here only where they stand. -->
      {#if automation !== null && (!firstRun || automation)}
        <p class="m-0">
          Automatic replacement:
          <b class="text-foreground">{automation ? 'on' : 'off'}</b>
          ·
          <Link href={edgesPaths.settings({ field: 'automation' })} class={LINKISH}>Settings</Link>
        </p>
        {#if automation && autoNote}<p class="m-0">{autoNote}</p>{/if}
      {/if}
      {#if maintenance.data?.frozen}
        <p class="m-0">
          New work: <b class="text-warning">paused</b>
          ·
          <Link href={edgesPaths.settings({ field: 'maintenance.pause' })} class={LINKISH}>
            Settings
          </Link>
        </p>
      {/if}
    {/snippet}
    {#if failures.length}
      <div
        class="border-destructive/40 bg-destructive/5 flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-3 text-sm"
      >
        <div role="alert" class="min-w-0 flex-1 basis-48 wrap-anywhere">
          <b>Some checks are unavailable</b>
          {#each failures as message}<p>{message}</p>{/each}
        </div>
        <button class={LINKISH + ' min-h-11 px-2'} onclick={reload}>Retry</button>
      </div>
    {/if}
    {#if treesPending}
      <Skeleton class="h-16 w-full rounded-xl" />
    {/if}
    {#if !firstRun && !treesPending && servers.data}
      <OverviewHero
        verdict={!action.ready && !action.summary.critical
          ? { tone: 'muted', label: 'Checking…' }
          : verdict}
        stats={[...headline, ...stats.filter((s) => !compact || s !== traffic)]}
        {now}
        {age}
        {observations}
        servers={servers.data}
        providerCheck={providerChecks(providers.data?.accounts ?? [])}
        {loadedAt}
        onReload={reload}
        {hasHistory}
        bind:historyOpen
      />
    {/if}
    {#if compact}
      <div class="grid items-start gap-4 lg:grid-cols-2">
        <div class="min-w-0">{@render panel()}</div>
        <FleetPreview
          {lines}
          {cards}
          {traffic}
          partial={nodesUnread}
          onFront={fronted !== null && fronted > 0 ? openProtect : undefined}
        />
      </div>
    {:else if actionRows.length > 0 || attention.isError}
      {@render panel()}
    {/if}
    {#if !treesPending && !firstRun && !compact}
      <div
        class="grid items-start gap-4 {lines.length && cards.length
          ? 'lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]'
          : ''}"
      >
        {#if lines.length > 0}
          <NodesCard
            {lines}
            max={previewSize}
            {historyOpen}
            onFront={fronted !== null && fronted > 0 ? openProtect : undefined}
          />
        {/if}
        {#if cards.length > 0}<CountryCards {cards} {historyOpen} />{/if}
      </div>
    {/if}
    {#if start?.optional}{@render setupCard(start)}{/if}
    <div class="text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 text-[13px] empty:hidden">
      {@render foot()}
    </div>
  {/if}
</div>

<ProviderAccountDialog bind:open={accountOpen} onCreated={() => (accountParam.value = null)} />

<!-- The node always comes first; the Where step adds an account when there is none. -->
{#if sheetOpen}
  <FrontNodeDialog
    open={sheetOpen}
    runId={runParam.value || null}
    server={serverParam.value || null}
    node={nodeParam.value || null}
    onRunCreated={(id) => setSearchParams({ run: id, protect: null, server: null, node: null })}
    onClose={closeSheet}
  />
{/if}
