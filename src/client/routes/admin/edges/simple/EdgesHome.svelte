<script lang="ts">
  /**
   * Overview (`/admin/servers`, the first tab of the Servers tab bar): the
   * fleet at a glance. Top to bottom:
   *
   *   the hero        a verdict ("Works, with 1 warning · checked 2 min ago"),
   *                   the headline ("9 nodes online · 1,284 people connected"),
   *                   three stats, and beside them ONE Action needed list,
   *                   worst first, one button per line, with the automation
   *                   line at its foot ("Automatic replacement: on · Pause")
   *   Getting started the first-run steps, only until the first node is fronted
   *                   (the fleet readiness checklist nests in "Front a node")
   *   Nodes           the worst five nodes with their 24 h check bars
   *   countries       one card per censored country, with its 24 h bars
   *
   * URL state: `?protect=1` opens the protect sheet (`&server=<slug>&node=<uuid>`
   * preselect a node, as the Nodes page links to it), `?run=<id>` opens a run's
   * progress, `?account=new` opens Add a provider account (Getting started).
   *
   * Nothing here is asked of the server for this page alone: it reads what the
   * other tabs read (edge attention and summary, each backend's tree, intents,
   * setup, SNI transports, port changes and changes, the countries summary,
   * the provider accounts, the setup status) and two pure modules merge it:
   * ../../servers/overview/overviewModel.ts (Action needed) and fleetModel.ts
   * (verdict, headline, stats, node rows, country cards, Getting started). Each
   * backend's queries run in a component that draws nothing (BackendFeed) and
   * hands its data up. A number not known is left out, never shown as 0.
   *
   * The switches that run the fleet live in Settings; the hero keeps the one
   * that matters day to day (automatic replacement) and a paused-work line.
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
    clientCheckStatusQuery,
    countryViewSummaryQuery,
    edgeConfigQuery,
    edgeKeys,
    edgeSummaryQuery,
    invalidateConfig,
    invalidateOverview,
    invalidateRelay,
    maintenanceQuery,
    providersQuery,
    requireRelayEdges,
    retrySetupRun,
    setEdgeAutomation,
    setupStatusQuery,
    thawMaintenance,
  } from '@client/lib/edgesApi';
  import { serverKeys, serverSummaryQuery } from '@client/lib/serversApi';
  import { actionNeededReader } from '../../servers/lib/actionNeeded.svelte';
  import ActionNeeded from '../../servers/overview/ActionNeeded.svelte';
  import BackendFeed, { type BackendReport } from '../../servers/overview/BackendFeed.svelte';
  import CountryCards from '../../servers/overview/CountryCards.svelte';
  import GettingStarted from '../../servers/overview/GettingStarted.svelte';
  import NodesCard from '../../servers/overview/NodesCard.svelte';
  import OverviewHero from '../../servers/overview/OverviewHero.svelte';
  import {
    countryCards,
    fleetNodeCounts,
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
  import { buildNodeRows, type BackendInput } from '../../servers/lib/nodesTable';
  import AdminListState from '../../AdminListState.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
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
  const feedBackends = $derived((servers.data?.instances ?? []).filter((i) => i.observable));
  const reports = $state<Record<string, BackendReport>>({});
  function onBackendReport(slug: string, report: BackendReport | null) {
    if (report) reports[slug] = report;
    else delete reports[slug];
  }
  const backendReports = $derived(
    feedBackends.map((i) => reports[i.slug]).filter((r): r is BackendReport => !!r),
  );

  // --- Action needed: the same list (and count) as the top bar's fleet chip
  const action = actionNeededReader(
    () => backendReports,
    () => feedBackends.length,
  );
  const actionRows = $derived(action.rows);
  const groups = $derived(action.groups);

  // --- the fleet: the Nodes table's rows, worst first
  const nodeInputs = $derived<BackendInput[]>(
    feedBackends.flatMap((i) => {
      const view = reports[i.slug]?.view;
      return view
        ? [
            {
              instance: { id: i.id, slug: i.slug, name: i.name },
              nodes: view.nodes,
              intents: view.intents,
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
      statuses: statusIndex(attention.data?.origins),
    }),
  );
  const lines = $derived(nodeLines(rows, nodeIndex));
  // The hero, the verdict and the Nodes card count the same rows. A node of a
  // panel that could not be read (cached rows) is listed but not counted online.
  const readIndex = $derived(
    new Map(
      nodeInputs
        .filter((b) => reports[b.instance.slug]?.nodes)
        .flatMap((b) => b.nodes.map((n) => [nodeKey(b.instance.slug, n.nodeUuid), n] as const)),
    ),
  );
  const nodeCounts = $derived(fleetNodeCounts(rows, readIndex));
  const nodesUnread = $derived(backendReports.some((r) => r.input.readFailed));
  const allNodes = $derived(backendReports.flatMap((r) => r.view?.nodes ?? []));
  // A loaded empty fleet is "0 fronted", not "not known".
  const fronted = $derived(attention.data ? frontedCount(attention.data.origins ?? []) : null);

  const verdict = $derived(
    overviewVerdict({
      nodes: nodeCounts,
      severities: groups.map((g) => g.severity),
      incomplete: attention.isError,
      nodesUnread,
      anyBackend: (servers.data?.instances.length ?? 0) > 0,
    }),
  );
  const headline = $derived(
    overviewHeadline({ nodes: nodeCounts, people: peopleOnline(allNodes), nodesUnread }),
  );
  const stats = $derived(
    heroStats({
      nodes: nodeCounts,
      fronted,
      trafficToday: trafficToday(allNodes),
      countries: countries.data?.countries ?? null,
    }),
  );

  const nodesLoading = $derived(
    servers.isPending ||
      summary.isPending ||
      (feedBackends.length > 0 && backendReports.length === 0),
  );

  // --- country cards and Getting started
  const cards = $derived(countryCards(countries.data?.countries ?? [], allNodes));
  const start = $derived(
    gettingStarted({
      backends: servers.data ? servers.data.instances.length : null,
      nodes: nodeCounts ? nodeCounts.total : feedBackends.length === 0 && servers.data ? 0 : null,
      countries: countries.data ? countries.data.countries.length : null,
      providerAccounts: providers.data ? providers.data.accounts.length : null,
      fronted,
    }),
  );

  // The oldest read of everything shown, so the line never claims fresher data.
  const updatedAt = $derived(
    oldestRead([
      summary.dataUpdatedAt,
      attention.dataUpdatedAt,
      countries.dataUpdatedAt,
      providers.dataUpdatedAt,
      ...backendReports.map((r) => r.updatedAt),
    ]),
  );
  const refreshNow = () =>
    Promise.all([
      qc.refetchQueries({ queryKey: edgeKeys.summary, type: 'active' }),
      qc.refetchQueries({ queryKey: edgeKeys.attention, type: 'active' }),
      qc.refetchQueries({ queryKey: serverKeys.all, type: 'active' }),
      qc.refetchQueries({ queryKey: edgeKeys.countryViewSummary, type: 'active' }),
      qc.refetchQueries({ queryKey: edgeKeys.providersList, type: 'active' }),
    ]);

  // --- automation
  const autoState = $derived(config.data ? automationState(config.data.config) : null);
  const automation = $derived(autoState ? autoState.replaces : null);
  const autoNote = $derived(autoState ? automationNote(autoState) : null);
  const anyLive = $derived(
    (attention.data?.origins ?? []).some((o) => o.status.kind === 'protected'),
  );
  // FCP's own client check is set up and answering: the switch then turns on
  // replacement without spares (edgeAdmin.setAutomation).
  const clientCheckStatus = clientCheckStatusQuery();
  const clientCheckReady = $derived(
    clientCheckStatus.data?.configured === true && clientCheckStatus.data.health?.ok === true,
  );
  let automationBusy = $state(false);
  let confirmOn = $state(false);
  async function setAutomation(on: boolean): Promise<void> {
    automationBusy = true;
    try {
      await setEdgeAutomation(on);
      toast.success(on ? 'Automatic replacement is on.' : 'Automatic replacement is paused.');
      invalidateConfig(qc);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      automationBusy = false;
    }
  }
  let thawBusy = $state(false);
  async function resumeWork(): Promise<void> {
    thawBusy = true;
    try {
      await thawMaintenance();
      toast.success('New work resumed.');
      void qc.invalidateQueries({ queryKey: edgeKeys.maintenance });
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      thawBusy = false;
    }
  }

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
  {#if summary.isError}
    <AdminListState error={summary.error} onRetry={() => void summary.refetch()} />
  {:else if summary.isPending || attention.isPending || servers.isPending}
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

    {#snippet panel()}
      <!-- A failed edge attention read shows inline; the other sources' rows still list. -->
      <ActionNeeded
        variant="panel"
        max={4}
        rows={actionRows}
        {onAction}
        edgeError={attention.isError ? attention.error : null}
        onEdgeRetry={() => void attention.refetch()}
      />
    {/snippet}
    {#snippet foot()}
      {#if automation !== null}
        <p class="m-0">
          Automatic replacement:
          <b class="text-foreground">{automation ? 'on' : 'off'}</b>
          {#if automation}
            ·
            <button
              type="button"
              class={LINKISH}
              disabled={automationBusy}
              onclick={() => void setAutomation(false)}
            >
              Pause
            </button>
          {:else if anyLive}
            ·
            <button
              type="button"
              class={LINKISH}
              disabled={automationBusy}
              onclick={() => (confirmOn = true)}
            >
              Turn on
            </button>
          {/if}
        </p>
        {#if automation && autoNote}<p class="m-0">{autoNote}</p>{/if}
      {/if}
      {#if maintenance.data?.frozen}
        <p class="m-0">
          New work: <b class="text-warning">paused</b>
          ·
          <button
            type="button"
            class={LINKISH}
            disabled={thawBusy}
            onclick={() => void resumeWork()}
          >
            Resume
          </button>
        </p>
      {/if}
      <p class="m-0">
        <Link href={edgesPaths.settings()} class={LINKISH}>All switches</Link>
      </p>
    {/snippet}
    <OverviewHero
      {verdict}
      {headline}
      {stats}
      {updatedAt}
      onRefresh={refreshNow}
      actionCount={action.summary.total}
      actionTone={action.summary.tone === 'bad' || action.summary.tone === 'warn'
        ? action.summary.tone
        : 'muted'}
      {panel}
      {foot}
    />

    {#if start.show}
      <GettingStarted
        steps={start.steps}
        done={start.done}
        readiness={setup.data ?? null}
        onFront={openProtect}
        onAccount={() => (accountParam.value = 'new')}
      />
    {/if}

    <!-- A first run says "no nodes" once, in Getting started: no empty Nodes card or country cards. -->
    {#if !(start.show && lines.length === 0 && !nodesLoading)}
      <NodesCard
        {lines}
        total={nodeCounts?.total ?? 0}
        loading={nodesLoading}
        onFront={!start.show && lines.length > 0 ? openProtect : undefined}
      />

      {#if cards.length > 0}<CountryCards {cards} />{/if}
    {/if}
  {/if}
</div>

<ConfirmDialog
  bind:open={confirmOn}
  title="Turn on automatic replacement?"
  confirmLabel="Turn on"
  busy={automationBusy}
  onConfirm={() => setAutomation(true)}
>
  {#if clientCheckReady}
    <p>
      When an address looks blocked, FCP makes a new one in a tested location, checks it with its
      own sing-box and Xray clients, and moves members to it. Nothing extra is billed until an
      address is blocked.
    </p>
    <p>
      With 2 addresses in use, members use the other one during a replacement. With 1, members in
      the blocking country wait about 10 to 15 minutes.
    </p>
  {:else}
    <p>
      FCP replaces an address that looks blocked on any fronted node. It keeps one spare per
      listener, billed by your provider.
    </p>
    <p>
      It switches to a spare you have tested. Test each new spare from Action needed before it can
      be used.
    </p>
  {/if}
</ConfirmDialog>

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
