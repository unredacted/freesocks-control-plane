<script lang="ts">
  /**
   * One node (`/admin/servers/nodes/:uuid?backend=<slug>`), the node's ONE
   * page. NodeShell separates backend connectivity from member delivery
   * and links to the next action, including this backend's mode groups.
   *
   *   Overview    delivery, required work and recent activity
   *   Ways in     how members reach the node, drawn: countries, every way in,
   *               the node; the open address (`?address=`), every address in
   *               one table and its settings (node/WaysTab.svelte); `?test=`
   *               opens the test card; not fronted: its one direct path and
   *               Front this node (`?front=1`)
   *   Transports  one card per transport with its SNIs, modes and actions
   *               (node/TransportCards.svelte, lib/transportRows.ts)
   *   Checks      every check of the node in one matrix: transports x app check
   *               x countries with 24 h bars, worst first; a row opens into why
   *               and what to do (node/ChecksTab.svelte, lib/waysWords.ts)
   *   Activity    the timeline by day with filters (node/ActivityTab.svelte)
   *   Advanced    the rare parts behind a menu (`?part=`, node/AdvancedTab.svelte):
   *               ids in mono, Hosts, raw transports, replacements, what apps
   *               receive, overrides, logging and egress, pause or remove
   *
   * An address's drawer (`?edge=`) and a replacement's (`?rotation=`) open on
   * any tab (edges/relay/OriginDrawers.svelte); a fronting run's progress
   * (`?run=`) shows on Overview. The old one-scroll addresses (`?section=`, the
   * origin details' `?tab=`) are redirected before this page draws
   * (lib/legacyRoutes.ts).
   *
   * Nothing on this page changes a backend unless changes are allowed and the
   * node role has handed it over. Wording: ./lib/words.ts, ./lib/nodePageWords.ts,
   * ./lib/waysWords.ts.
   */
  import ModeGroupsCard from './components/ModeGroupsCard.svelte';
  import OpsList from './components/OpsList.svelte';
  import { edgesPaths } from '../edges/lib/routes';
  import { STALE_READ_MS } from './lib/nodesPageWords';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import {
    egressQuery,
    intentsQuery,
    opsQuery,
    invalidateServers,
    refreshServer,
    renamesQuery,
    retryRename,
    serverSummaryQuery,
    serverTreeQuery,
    setupQuery,
  } from '@client/lib/serversApi';
  import { resultsBack } from './lib/nodeFilter.svelte';
  import { backendAuditHref } from './lib/serverAudit';
  import { router } from '@client/stores/router.svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import {
    NODE_NUMBERS_UNKNOWN,
    type AddressView,
    type TransportView,
  } from '../../../../shared/contracts/servers';
  import AdminListState from '../AdminListState.svelte';
  import {
    attentionQuery,
    edgeCountriesQuery,
    edgeSummaryQuery,
    invalidateOverview,
    invalidateProbes,
    probeRelay,
    relayEdgesQuery,
    relayListenersQuery,
    relayLookupQuery,
    relayRotationsQuery,
  } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import { transportsQuery } from '@client/lib/sniApi';
  import { transportName } from '@client/lib/transportName';
  import OriginNotices from '../edges/relay/OriginNotices.svelte';
  import OriginDrawers from '../edges/relay/OriginDrawers.svelte';
  import DeleteRelayDialog from '../edges/relay/DeleteRelayDialog.svelte';
  import FrontNodeDialog from '../edges/simple/FrontNodeDialog.svelte';
  import CopyButton from '../edges/components/CopyButton.svelte';
  import { runAttentionCall } from '../edges/lib/attentionCalls';
  import { attentionCallDeps } from '../edges/lib/attentionCallDeps';
  import { countryLine, statusOf } from '../edges/lib/statusWords';
  import { edgeCountryLines } from '../edges/lib/countryChecks';
  import type { AttentionItem } from '../edges/lib/attention';
  import ActivationSection from './components/ActivationSection.svelte';
  import HandToRoleCard from './components/HandToRoleCard.svelte';
  import HostDialog from './components/HostDialog.svelte';
  import NamesDialog from './components/NamesDialog.svelte';
  import NodeActions from './components/NodeActions.svelte';
  import AddTransportDialog from './components/AddTransportDialog.svelte';
  import PortDialog from './components/PortDialog.svelte';
  import RunProgress from './components/RunProgress.svelte';
  import NodeShell from './node/NodeShell.svelte';
  import OverviewTab from './node/OverviewTab.svelte';
  import TransportCards from './node/TransportCards.svelte';
  import ActivityTab from './node/ActivityTab.svelte';
  import AdvancedTab from './node/AdvancedTab.svelte';
  import ChecksTab from './node/ChecksTab.svelte';
  import WaysTab, { type DirectWay } from './node/WaysTab.svelte';
  import Card from './ui/Card.svelte';
  import Chip from './ui/Chip.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import StatusDot from '../edges/simple/StatusDot.svelte';
  import { codeOf } from './lib/run';
  import { machineNameShown } from './lib/machineName';
  import {
    NODE_TABS,
    TAB_LABELS,
    parsePart,
    parseTab,
    patchSearch,
    tabPatch,
    type AdvancedPart,
    type NodeTab,
  } from './lib/nodeSections';
  import {
    checkCountries,
    checkRows,
    loadWords,
    machineRows,
    modesServed,
    nodeProblems,
    peopleStats,
    waysStrip,
    warningCount,
  } from './lib/nodeOverview';
  import { serviceStatus } from './lib/nodeService';
  import { CHECK_NOTE, NODE_PAGE_EMPTY } from './lib/nodePageWords';
  import {
    orderCheckRows,
    checkMatrix,
    countriesOf,
    networksWords,
    replacingEdgeIds,
    shownAddresses,
    toneOfCountry,
    waysInCount,
    worstAddress,
    worstTone,
    type WayTone,
    type MatrixRow,
    type SeenRow,
  } from './lib/waysWords';
  import { addressText } from '../edges/simple/addressWords';
  import { transportGroups, REACH_WORDS } from './lib/transportRows';
  import { serversPaths, pickInstance } from './lib/routes';
  import {
    ago,
    countryLabel,
    nodeRestarting,
    nodesBeingChanged,
    needsYou,
    nodeNotes,
    renameWords,
    serverErrorWords,
  } from './lib/words';

  let { uuid }: { uuid: string } = $props();
  const summary = serverSummaryQuery();
  let slug = $derived(pickInstance(router.search, summary.data?.instances ?? []));
  const tree = serverTreeQuery(() => slug);
  const intents = intentsQuery(() => slug);
  const setup = setupQuery(() => slug);
  const egress = egressQuery();
  const qc = useQueryClient();
  const renames = renamesQuery(() => slug);
  // A rename of this node still running, or one that stopped, shown until it is old news.
  let renaming = $derived(
    (renames.data?.renames ?? []).find(
      (r) =>
        r.nodeUuid === uuid &&
        (r.state === 'running' ||
          (r.state === 'failed' && Date.now() - Date.parse(r.updatedAt) < 24 * 3600_000)),
    ) ?? null,
  );
  let instance = $derived(summary.data?.instances.find((i) => i.slug === slug) ?? null);
  let node = $derived(tree.data?.nodes.find((n) => n.nodeUuid === uuid) ?? null);
  // The enrolled node behind this backend row, when the node role enrolled it.
  let intent = $derived(
    intents.data?.intents.find((i) => i.nodeUuid === uuid || (node && i.name === node.name)) ??
      null,
  );
  // An enrolled node not live yet: its addresses are staged, so nobody gets them until go-live.
  let notLiveYet = $derived(!!intent && intent.stage !== 'live');
  let manageOn = $derived(summary.data?.config['manage.enabled'] ?? false);
  let canWrite = $derived(manageOn && !!instance?.writable && !!instance?.setUp);
  // The Edges origin in front of this node, if any.
  const edgeSummary = edgeSummaryQuery();
  let relaySlug = $derived(
    (edgeSummary.data?.relays ?? []).find(
      (r) =>
        r.relay.origin.kind === 'panel-node' &&
        r.relay.origin.backendServerId === instance?.id &&
        (r.relay.origin.nodeUuid === uuid || (!!node && r.relay.origin.nodeName === node.name)),
    )?.relay.slug ?? null,
  );
  // No answer yet, or a failed read: whether an origin fronts it is unknown.
  let frontingUnknown = $derived(!relaySlug && (edgeSummary.isPending || edgeSummary.isError));
  /** Nothing fronts it yet (known): the header's More menu offers Front this node. */
  let canFront = $derived(!relaySlug && !frontingUnknown && !!slug);
  const relayQ = relayLookupQuery(() => relaySlug);
  const relay = $derived(relaySlug ? (relayQ.data ?? null) : null);
  const edgesQ = relayEdgesQuery({
    slug: () => relaySlug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  });
  const attention = attentionQuery();
  const sniTransports = transportsQuery(() => slug);
  const back = resultsBack() ?? { href: serversPaths.nodes(), label: 'Nodes' };

  // --- tabs, the inline run, the front sheet
  const tab = $derived(parseTab(router.searchParams.get('tab')));
  const part = $derived(parsePart(router.searchParams.get('part')));
  const runParam = searchParam('run');
  const frontParam = searchParam('front');
  /** This page with some params changed. */
  const here = (patch: Record<string, string | null>) =>
    patchSearch(router.pathname, router.search, patch);
  // Keep the backend and the originating tab. Never consume an arbitrary return URL.
  const reviewingGroups = $derived(
    router.searchParams.get('review') === 'groups' &&
      !!slug &&
      router.searchParams.get('backend') === slug,
  );
  let previousReview = false;
  $effect(() => {
    if (reviewingGroups === previousReview) return;
    previousReview = reviewingGroups;
    // Query-only navigation keeps this page mounted. Follow the scoped link
    // back to its origin instead of leaving keyboard focus on the document.
    const target = reviewingGroups
      ? '[data-slot="page-header"] a'
      : tab === 'advanced' && part === 'transports'
        ? '[data-testid="node-advanced"] a[href*="review=groups"]'
        : 'a[href*="review=groups"]';
    document.querySelector<HTMLElement>(target)?.focus();
  });
  const groupsHref = $derived(here({ backend: slug, review: 'groups' }));
  const tabHref = (t: NodeTab) => here(tabPatch(t));
  const pickTab = (t: NodeTab) => setSearchParams(tabPatch(t));
  const partHref = (p: AdvancedPart) => here({ ...tabPatch('advanced'), part: p });
  const pickPart = (p: AdvancedPart) => setSearchParams({ ...tabPatch('advanced'), part: p });
  const runHref = (id: string) => here({ run: id, front: null, tab: 'overview' });
  const openRun = (id: string) => {
    setSearchParams({ run: id, front: null, tab: 'overview' });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };
  const openFront = () => setSearchParams({ front: '1', run: null, tab });
  const closeFront = () => {
    // A run started here goes on showing on the Overview.
    setSearchParams(runParam.value ? { front: null, tab: 'overview' } : { front: null });
    invalidateOverview(qc);
  };
  const openEdge = (edgeId: string) => setSearchParams({ edge: edgeId, rotation: null, tab });
  const openRotation = (rotationId: string) =>
    setSearchParams({ rotation: rotationId, edge: null, tab });

  let hostOpen = $state(false);
  let hostFor = $state<{ inbound: TransportView; host: AddressView | null } | null>(null);
  let namesOpen = $state(false);
  let namesFor = $state<{ profileUuid: string; inbound: TransportView } | null>(null);
  let portOpen = $state(false);
  let portFor = $state<{ profileUuid: string; inbound: TransportView } | null>(null);
  let addOpen = $state(false);
  let unfrontOpen = $state(false);
  const editHost = (inbound: TransportView, host: AddressView | null) => {
    hostFor = { inbound, host };
    hostOpen = true;
  };

  // --- what the tabs show
  const groups = $derived(
    node
      ? transportGroups({
          node,
          intent,
          modes: setup.data?.modes ?? null,
          fronted: frontingUnknown ? null : !!relaySlug,
          canWrite,
        })
      : [],
  );
  const reachOf = (transportUuid: string): string => {
    const r = groups
      .flatMap((g) => g.rows)
      .find((x) => x.transport.transportUuid === transportUuid);
    return r ? REACH_WORDS[r.reach].toLowerCase() : 'not reached';
  };
  const nameOf = (tag: string) => {
    const t = node?.transports.find((x) => x.tag === tag);
    return transportName(
      tag,
      (t?.modeGroups ?? []).map((g) => g.name),
    );
  };
  const egressBackend = $derived(egress.data?.backends.find((b) => b.slug === slug) ?? null);
  const warp = $derived(
    egressBackend && node
      ? {
          backend: egressBackend.state,
          node: egressBackend.nodes.find((n) => n.name === node!.name)?.state ?? null,
          rules: egress.data?.config.rules.length ?? 0,
        }
      : null,
  );
  const edges = $derived((edgesQ.data ?? []).filter((e) => e.status !== 'destroyed'));
  const rows = $derived(node ? checkRows(node, nameOf) : []);
  // --- Ways in and Checks
  const countriesQ = edgeCountriesQuery({});
  const VERDICT_SEEN = {
    ok: { tone: 'ok', label: 'Reachable' },
    warn: { tone: 'warn', label: 'Some networks' },
    bad: { tone: 'bad', label: 'Blocked' },
  } as const;
  /** The node's own address: the transports served on it and how each country sees them. */
  const direct = $derived.by<DirectWay | null>(() => {
    if (!node) return null;
    const directRows = groups.flatMap((g) =>
      g.rows
        .filter((r) => r.reach === 'direct' && !r.unassigned)
        .map((r) => ({ group: g.name, transport: r.transport })),
    );
    const tags = new Set(directRows.map((r) => r.transport.tag));
    const RANK = { ok: 1, warn: 2, bad: 3 } as const;
    const worst = new Map<string, 'ok' | 'warn' | 'bad'>();
    for (const r of rows.filter((x) => tags.has(x.tag)))
      for (const [cc, v] of Object.entries(r.countries)) {
        if (!v || !(v.tone in RANK)) continue;
        const t = v.tone as 'ok' | 'warn' | 'bad';
        const was = worst.get(cc);
        if (!was || RANK[t] > RANK[was]) worst.set(cc, t);
      }
    const seen: SeenRow[] = [...worst].map(([country, t]) => ({
      country,
      tone: VERDICT_SEEN[t].tone,
      label: VERDICT_SEEN[t].label,
      detail: null,
    }));
    return {
      address: node.address ?? null,
      serves: directRows.map(
        (r) =>
          `${r.group} · ${r.transport.security === 'reality' ? 'REALITY' : nameOf(r.transport.tag)}`,
      ),
      seen,
    };
  });
  const cells = $derived(
    waysStrip({
      node,
      direct: groups.flatMap((g) =>
        g.rows
          .filter((r) => r.reach === 'direct' && !r.unassigned)
          .map(
            (r) =>
              `${g.name} · ${r.transport.security === 'reality' ? 'REALITY' : nameOf(r.transport.tag)}`,
          ),
      ),
      // Fronted, but its addresses not read yet: not known.
      fronted: frontingUnknown || (!!relaySlug && !edgesQ.isSuccess) ? null : !!relaySlug,
      // What the checked countries see, the colours the Ways in tab draws.
      directSeen: direct ? worstTone(direct.seen.map((x) => x.tone as WayTone)) : undefined,
      edges: edges.map((e) => ({
        layer: e.layer,
        publication: e.publication,
        status: e.status,
        health: e.health,
        addresses: e.addresses,
        seen: worstTone(
          edgeCountryLines(countriesQ.data, e.id).map((line) =>
            toneOfCountry(countryLine(line, Date.now()).tone),
          ),
        ),
      })),
      warp,
    }),
  );
  const reachOfTag = (tag: string): boolean | null => {
    if (frontingUnknown) return null;
    const r = groups.flatMap((g) => g.rows).find((x) => x.transport.tag === tag);
    return r ? r.reach === 'fronted' || r.reach === 'twin' : null;
  };
  /** The networks line of a transport in a country: the worst newest round of its addresses there. */
  const networksOf = (tag: string, country: string): string | null => {
    const ids = (node?.checks?.addresses ?? [])
      .filter((a) => a.tag === tag && a.targetKind === 'edge')
      .map((a) => a.targetRef);
    let worst: { ok: number; fail: number; networks: number } | null = null;
    for (const id of ids) {
      const round = countriesQ.data?.edges
        .find((e) => e.edgeId === id)
        ?.countries.find((c) => c.country === country)?.lastRound;
      if (round && round.networks > 0 && (!worst || round.fail > worst.fail)) worst = round;
    }
    return networksWords(worst);
  };
  const originStatus = $derived(relaySlug ? statusOf(attention.data?.origins, relaySlug) : null);
  const edgeItems = $derived(
    relaySlug ? (attention.data?.items ?? []).filter((i) => i.relaySlug === relaySlug) : [],
  );
  // The last replacement failed and its alert is up: what Checks says to do (a spare
  // that could not be built was no replacement).
  const lastFailure = $derived.by(() => {
    const failed = edgeItems.find(
      (i) => i.kind === 'rotation_failed' && i.facts.kind === 'replace',
    );
    return failed ? (failed.code ?? '') : null;
  });
  /** FCP's decided state of an address in a country (a mark first): what Ways in says. */
  const decidedState = (edgeId: string, country: string): 'blocked' | 'proven' | null => {
    const line = edgeCountryLines(countriesQ.data, edgeId).find((l) => l.country === country);
    if (!line) return null;
    return (line.edgeMark ?? line.groupMark)?.state ?? line.row?.effective?.state ?? null;
  };
  const matrix = $derived<MatrixRow[]>(
    node
      ? checkMatrix({
          node,
          rows,
          edgeLabel: (id) => {
            const e = edges.find((x) => x.id === id);
            return e ? addressText(e) : null;
          },
          networks: networksOf,
          frontedOf: reachOfTag,
          auto: relay?.autoRotate ?? false,
          failed: lastFailure,
          decided: decidedState,
        }).map((row) =>
          groups.some((g) => g.rows.some((r) => r.unassigned && r.transport.tag === row.tag))
            ? {
                ...row,
                todo: {
                  title: 'No group assigned',
                  body: 'A country check can reach a transport even when no key grants access.',
                  action: 'groups' as const,
                  label: 'Review mode groups',
                },
              }
            : row,
        )
      : [],
  );
  const openAddress = (edgeId: string) => setSearchParams({ ...tabPatch('ways'), address: edgeId });
  function onTodo(r: MatrixRow) {
    if (r.todo.action === 'replace') {
      const id = worstAddress(r);
      setSearchParams({ ...tabPatch('ways'), address: id });
    } else if (r.todo.action === 'front') openFront();
    else if (r.todo.action === 'groups') setSearchParams({ backend: slug, review: 'groups' });
    else if (r.todo.action === 'transport') pickTab('transports');
  }

  // A reply parsed by an older client may lack the numbers: every line is then left out.
  const numbers = $derived(node?.numbers ?? NODE_NUMBERS_UNKNOWN);
  const ops = opsQuery(
    () => slug,
    () => !!node && !node.online && !node.isDisabled,
  );
  const restarting = $derived(
    nodeRestarting(intent, nodesBeingChanged(ops.data?.ops ?? []).has(uuid), Date.now()),
  );
  // The service header covers the node state. The list covers individual transport issues.
  const issues = $derived(
    node && tree.data
      ? nodeProblems({
          needs: needsYou(tree.data).filter((n) => n.nodeUuid === uuid),
          notes: nodeNotes(node),
        })
      : [],
  );
  const partial = $derived(
    frontingUnknown ||
      intents.isPending ||
      intents.isError ||
      (!!relaySlug && (!originStatus || attention.isError || edgesQ.isError || relayQ.isError)),
  );
  const service = $derived(
    node
      ? serviceStatus(
          {
            groups,
            backend: slug ?? undefined,
            canWrite,
            origin: originStatus,
            edgeItems,
            checks: matrix,
            incomplete: partial,
            warnings:
              warningCount([
                ...issues.map((p) => p.severity),
                ...edgeItems.map((i) => i.severity),
              ]) > 0,
          },
          node,
          intent,
          restarting,
        )
      : null,
  );
  const connection = $derived.by(() => {
    if (!node || !service) return null;
    if (node.isDisabled) return { kind: 'muted' as const, label: 'Disabled' };
    if (node.online) return { kind: 'ok' as const, label: 'Online' };
    if (restarting)
      return {
        kind: 'busy' as const,
        label: service.label === 'Setting up' ? 'Setting up' : 'Restarting',
      };
    return { kind: 'bad' as const, label: 'Offline' };
  });
  const observation = $derived(tree.data?.state.observedAt);
  const age = $derived(observation ? Date.now() - Date.parse(observation) : null);
  const lastRead = $derived(age !== null ? ago(age) : 'No reading');
  const stale = $derived(tree.data?.state.ok === false || (age !== null && age > STALE_READ_MS));
  const checksWarn = $derived(
    rows.filter((r) =>
      [r.app, ...Object.values(r.countries)].some(
        (v) => v && (v.tone === 'bad' || v.tone === 'warn'),
      ),
    ).length,
  );
  const checksBad = $derived(
    rows.some((r) => [r.app, ...Object.values(r.countries)].some((v) => v?.tone === 'bad')),
  );
  // The ways in, counted as the Ways in diagram counts them (waysInCount).
  const listenersQ = relayListenersQuery({
    slug: () => relaySlug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  });
  const rotationsQ = relayRotationsQuery({
    slug: () => relaySlug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  });
  const waysCount = $derived.by(() => {
    if (frontingUnknown || !direct) return null;
    const showDirect = direct.serves.length > 0 || !relaySlug;
    if (!relaySlug) return showDirect ? 1 : null;
    if (!edgesQ.isSuccess || !listenersQ.isSuccess) return null;
    return waysInCount({
      direct: showDirect,
      edges: shownAddresses(
        edges,
        new Set(listenersQ.data.listeners.filter((l) => !l.retired).map((l) => l.id)),
      ),
      replacing: replacingEdgeIds(rotationsQ.data ?? []),
    });
  });
  const tabs = $derived(
    NODE_TABS.map((id) => ({
      id,
      label: TAB_LABELS[id],
      count:
        id === 'ways'
          ? waysCount
          : id === 'transports'
            ? (node?.transports.length ?? null)
            : id === 'checks'
              ? checksWarn || null
              : null,
      countTone:
        id === 'checks' ? (checksBad ? ('bad' as const) : ('warn' as const)) : ('muted' as const),
    })),
  );
  const twinOn = $derived(
    !!intent?.twin && intent.twin.state !== 'removing'
      ? true
      : !!node?.transports.some((t) => t.twin),
  );
  const warpReady = $derived(!!warp && warp.backend === 'active' && warp.node === 'ready');
  const backendName = $derived(instance?.name ?? slug ?? null);
  const detailsHref = (p: {
    tab: string;
    edge?: string | null;
    rotation?: string | null;
    listener?: string | null;
  }) =>
    here({
      section: 'details',
      tab: p.tab,
      edge: p.edge ?? null,
      rotation: p.rotation ?? null,
      listener: p.listener ?? null,
      part: null,
    });
  const attentionDeps = $derived(attentionCallDeps(qc));

  let checking = $state(false);
  async function checkNow() {
    if (!slug || checking) return;
    checking = true;
    try {
      const probe = !reviewingGroups && relay;
      if (probe) await probeRelay(probe.id);
      await refreshServer(slug);
      toast.success(
        probe
          ? 'Checking from every country now. Results come in over a few minutes.'
          : 'Read the backend again.',
      );
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      checking = false;
      invalidateServers(qc);
      invalidateProbes(qc);
    }
  }
</script>

{#if summary.isPending || (slug && (tree.isPending || (!node && intents.isPending)))}
  <PageHeader title="Node" {back} />
  <div class="space-y-3"><Skeleton class="h-6 w-72" /><Skeleton class="h-32 w-full" /></div>
{:else if summary.isError || tree.isError || (!node && intents.isError)}
  <PageHeader title="Node" {back} />
  <AdminListState
    error={summary.error ?? tree.error ?? intents.error}
    onRetry={() => void invalidateServers(qc)}
  />
{:else if !node && slug && intent?.retirement}
  <!-- Retiring removes the panel row before the machine is wiped: the steps stay here. -->
  <PageHeader
    title={intent.name}
    mono
    {back}
    status={{
      kind: 'muted',
      label: intent.retirement.stage === 'retired' ? 'Retired' : 'Retiring',
    }}
    verdict={machineNameShown(intent.name, intent.machineName)}
  />
  <ActivationSection {slug} {intent} onOpenRun={openRun} />
{:else if !node || !slug}
  <PageHeader title="Node not found" {back} />
  <p class="text-muted-foreground text-sm">
    This backend has no node with that ID. Check the backend on the <Link
      href={back.href}
      class="underline"
    >
      Nodes page
    </Link> or look for a removal in the <Link href="/admin/audit" class="underline">
      audit log
    </Link>.
  </p>
{:else if reviewingGroups && tree.data}
  <PageHeader
    title={backendName ?? slug}
    back={{ href: here({ review: null }), label: 'Back to ' + TAB_LABELS[tab] }}
  />
  <div
    class="bg-popover flex flex-col gap-4 rounded-xl border p-4 text-sm [overflow-wrap:anywhere]"
  >
    <p class="m-0">
      <b>{node.name}</b> · {node.profile?.name ?? 'No profile'}
      {#if node.transports.length}
        <span class="text-muted-foreground block">
          Transports on this node · {node.transports.map((t) => t.tag).join(', ')}
        </span>
      {/if}
    </p>
    <p class="border-warning border-s-2 ps-3">
      {#if canWrite}
        Choose the group for the intended mode and select its transport. Changes apply to all keys
        in the group and can restart connections on other nodes.
      {:else}
        This view is read-only. Ask a backend administrator to open the mode group on {slug}, select
        the transport and save the group.
      {/if}
    </p>
    {#if stale}
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-warning">Last read {lastRead}.</span>
        <Button variant="outline" disabled={checking} onclick={checkNow}>
          {checking ? 'Checking…' : 'Refresh backend'}
        </Button>
      </div>
    {/if}
    <ModeGroupsCard {slug} tree={tree.data} {canWrite} />
  </div>
{:else}
  {@const load = loadWords(numbers)}
  <NodeShell
    title={node.name}
    flag={node.countryCode}
    status={connection}
    diagnosis={service}
    verdict={service?.verdict}
    overviewListsIssues={issues.length > 0 || edgeItems.length > 0}
    next={service?.repair === 'groups'
      ? { href: groupsHref, label: 'Review mode groups' }
      : service?.repair === 'rendering'
        ? { href: edgesPaths.settings({ group: 'subscriptions' }), label: 'Review rendering' }
        : service?.next === 'remove'
          ? canWrite && !(tab === 'advanced' && part === 'remove')
            ? { href: partHref('remove'), label: 'Turn on options' }
            : null
          : service?.next && service.next !== tab
            ? {
                href: tabHref(service.next),
                label:
                  service.next === 'overview' ? 'View details' : 'Open ' + TAB_LABELS[service.next],
              }
            : null}
    {back}
    {tabs}
    current={tab}
    hrefOf={tabHref}
    onPick={pickTab}
  >
    {#snippet chips()}
      {#if relaySlug}<Chip label="Fronted" tone="accent" />{/if}
      {#if warpReady}<Chip label="WARP" tone="info" />{/if}
      {#if twinOn}<Chip label="Encrypted twin" tone="muted" />{/if}
    {/snippet}
    {#snippet meta()}
      {#if countryLabel(node.countryCode)}<span>{countryLabel(node.countryCode)}</span>{/if}
      {#if backendName}<span>
          Backend <b class="text-foreground font-semibold">{backendName}</b>
        </span>{/if}
      {#if node.address}
        <span class="text-foreground inline-flex min-w-0 items-center gap-1 font-mono text-xs">
          {node.address}<CopyButton
            value={node.address}
            label="Copy the node's address"
            class="size-6 max-sm:size-11"
          />
        </span>
      {/if}

      {#if load && tab === 'overview'}<span>{load}</span>{/if}
      {#if stale}<span class="text-warning">
          Last read {lastRead}. Refresh before making changes.
        </span>{/if}
    {/snippet}
    {#snippet actions()}
      <Button variant="outline" disabled={checking} onclick={checkNow}>
        {checking ? 'Checking…' : relay ? 'Check now' : 'Refresh backend'}
      </Button>
      {#if canWrite || (intent && !intent.retirement) || canFront}
        <NodeActions {slug} {node} {canWrite} {intent} onFront={canFront ? openFront : undefined} />
      {/if}
    {/snippet}

    {#if !canWrite && service?.repair !== 'groups'}
      <p class="text-muted-foreground mb-3 text-[13px]">
        {#if !manageOn}
          Backend changes are off.
        {:else if instance && !instance.setUp}
          Set up or adopt this backend to make changes.
        {:else}
          This backend is read-only.
        {/if}
        <Link href={serversPaths.backends({ backend: slug })} class="underline underline-offset-4">
          Backend settings
        </Link>
      </p>
    {/if}

    {#if edgeSummary.isError || intents.isError || (relaySlug && (attention.isError || edgesQ.isError || relayQ.isError))}
      <div
        class="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-sm"
        role="alert"
      >
        {intents.isError ? 'Setup and retirement status could not be read.' : ''}
        {edgeSummary.isError ||
        (relaySlug && (attention.isError || edgesQ.isError || relayQ.isError))
          ? 'Address status could not be read.'
          : ''}
        <Button
          variant="outline"
          size="sm"
          onclick={() => {
            for (const q of [edgeSummary, intents, attention, edgesQ, relayQ])
              if (q.isError) void q.refetch();
          }}
        >
          Retry
        </Button>
      </div>
    {/if}
    {#if tab === 'overview'}
      <OverviewTab
        {cells}
        problems={issues}
        backend={slug ?? undefined}
        nodeUuid={uuid}
        transportsHref={tabHref('transports')}
        advancedHref={tabHref('advanced')}
        waysHref={tabHref('ways')}
        edgeItems={service?.repair === 'rendering'
          ? edgeItems.filter((i) => i.kind !== 'members_dark')
          : edgeItems}
        onAttention={(item: AttentionItem) => runAttentionCall(item, attentionDeps)}
        checkRows={orderCheckRows(rows)}
        checksHref={tabHref('checks')}
        stats={peopleStats(numbers)}
        line={numbers.online?.line.map((p) => p.max) ?? []}
        modes={modesServed({ transports: node.transports, numbers }, reachOf)}
        recent={relaySlug ? recent : undefined}
        activityHref={tabHref('activity')}
      >
        {#snippet notices()}
          {#if renaming}
            {@const rw = renameWords(renaming)}
            <p
              class="bg-popover flex flex-wrap items-center gap-2 rounded-xl border p-4 text-sm [overflow-wrap:anywhere]"
              role="status"
            >
              <StatusDot dot={rw.dot} />
              {rw.sentence}
              {#if canWrite && renaming.code === 'servers.rename_host_refused' && slug}
                <Button
                  variant="outline"
                  size="sm"
                  onclick={async () => {
                    try {
                      await retryRename(slug!, renaming!.id);
                      toast.success('Trying again.');
                    } catch (e) {
                      toast.error(serverErrorWords(codeOf(e)));
                    } finally {
                      invalidateServers(qc);
                    }
                  }}
                >
                  Retry
                </Button>
              {/if}
            </p>
          {/if}
          {#if relay}
            <OriginNotices {relay} onOpenEdge={openEdge} onOpenRotation={openRotation} />
          {/if}
          {#if runParam.value}
            <RunProgress runId={runParam.value} onClose={() => (runParam.value = null)} />
          {/if}
        {/snippet}
        {#snippet lifecycle()}
          {#if intent && slug}
            <ActivationSection
              {slug}
              {intent}
              origin={!!relaySlug}
              onFront={openFront}
              onOpenRun={openRun}
              inlineRunId={runParam.value || null}
              summary={service?.verdict}
            />
            <HandToRoleCard {slug} {intent} {canWrite} />
          {/if}
        {/snippet}
      </OverviewTab>
    {:else if tab === 'ways'}
      {#if relaySlug || !frontingUnknown}
        <WaysTab
          slug={relaySlug}
          node={{ name: node.name, country: node.countryCode ?? null }}
          {direct}
          enrolled={intent ? { stage: intent.stage } : null}
          {runHref}
          protectHref={() => here({ front: '1', run: null })}
          edgeHref={(id) => here({ edge: id, rotation: null, tab: 'ways' })}
          onFront={openFront}
          onCheckNode={checkNow}
          nodeChecking={checking}
        />
      {:else if edgeSummary.isError}
        <!-- Not knowing whether anything fronts it is not the same as nothing. -->
        <AdminListState error={edgeSummary.error} onRetry={() => void edgeSummary.refetch()} />
      {:else}
        <Skeleton class="h-[360px] w-full rounded-xl" />
      {/if}
    {:else if tab === 'transports'}
      <TransportCards
        {slug}
        {node}
        {intent}
        {canWrite}
        fronted={frontingUnknown ? null : !!relaySlug}
        {notLiveYet}
        sniList={(transportUuid) =>
          sniTransports.isError || !sniTransports.data
            ? 'unknown'
            : (sniTransports.data.transports.find((t) => t.transportUuid === transportUuid)?.list ??
              null)}
        sniTransports={sniTransports.data}
        sniError={sniTransports.isError}
        {groupsHref}
        checksHref={tabHref('checks')}
        groupsInHeader={service?.repair === 'groups'}
        barsOf={(tag) => rows.find((r) => r.tag === tag)?.bars ?? []}
        waysHref={tabHref('ways')}
        onEditHost={editHost}
        onChangePort={(inbound) => {
          portFor = { profileUuid: node.profile!.profileUuid, inbound };
          portOpen = true;
        }}
        onEditNames={(inbound) => {
          namesFor = { profileUuid: node.profile!.profileUuid, inbound };
          namesOpen = true;
        }}
        onAddTransport={() => (addOpen = true)}
        onFront={openFront}
      />
    {:else if tab === 'checks'}
      <ChecksTab
        backend={{ label: connection?.label ?? 'Unknown', lastRead, stale }}
        from={node.checks?.from}
        appCheck={intent?.appCheck}
        rows={matrix}
        countries={countriesOf(countriesQ.data?.countries ?? [], checkCountries(rows))}
        {onTodo}
        onAddress={openAddress}
        onCheck={relay ? checkNow : undefined}
        {checking}
        note={relay ? CHECK_NOTE : CHECK_NOTE + ' Refresh backend only updates the node status.'}
        empty={NODE_PAGE_EMPTY.noChecks}
      />
    {:else if tab === 'activity'}
      {#if relaySlug}
        <ActivityTab slug={relaySlug} {detailsHref} {runHref} />
      {:else if frontingUnknown}
        <p class="text-muted-foreground text-sm">
          Whether anything fronts this node could not be read yet.
        </p>
      {:else}
        <div class="bg-card rounded-xl border p-4 text-sm" data-testid="node-activity">
          <p class="m-0">This node has no fronted addresses to track.</p>
        </div>
      {/if}
      <!-- This node's own events first; the backend's changes cover every node on it. -->
      <details class="bg-card mt-4 rounded-xl border text-sm [overflow-wrap:anywhere]">
        <summary class="flex min-h-11 cursor-pointer items-center px-4 py-2 font-semibold">
          Changes on the backend · {backendName}
        </summary>
        <div class="border-border/70 border-t px-4 py-3">
          <p class="text-muted-foreground m-0">
            These cover every node on this backend, not only this one.
            <Link
              href={instance ? backendAuditHref(uuid, instance) : '/admin/audit'}
              class="text-primary font-semibold hover:underline"
            >
              {instance ? 'View backend audit log' : 'View audit log'}
            </Link>
          </p>
          {#if manageOn && instance?.writable}
            <div class="mt-3"><OpsList {slug} /></div>
          {/if}
        </div>
      </details>
    {:else}
      <AdvancedTab
        machine={machineRows({
          numbers,
          xrayVersion: null,
          intent: intent
            ? {
                adopted: intent.adopted,
                roleSeenAt: intent.roleSeenAt,
                machineName: intent.machineName,
              }
            : null,
          machineName: null,
          now: Date.now(),
        })}
        exit={cells.find((c) => c.key === 'exit')}
        {groupsHref}
        {part}
        hrefOf={partHref}
        onPick={pickPart}
        {relaySlug}
        {node}
        backend={instance ? { slug: instance.slug, name: instance.name } : null}
        machineName={machineNameShown(node.name, intent?.machineName)}
        {canWrite}
        {warp}
        onEditHost={editHost}
      >
        {#snippet remove()}
          <Card label="Pause or remove">
            <div class="border-border/70 border-t">
              <NodeActions {slug} {node} {canWrite} {intent} layout="list" />
            </div>
            {#if relay}
              <div
                class="border-border/70 flex flex-wrap items-center gap-3 border-t px-4 py-3 text-[13.5px] sm:px-[18px]"
              >
                <span class="min-w-0 flex-1 basis-60">
                  <b class="font-semibold">Stop fronting</b>
                  <span class="text-muted-foreground block">
                    Members get the node's own address again, and its provider addresses are
                    deleted.
                  </span>
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  class="text-destructive"
                  onclick={() => (unfrontOpen = true)}
                >
                  Stop fronting…
                </Button>
              </div>
            {/if}
          </Card>
        {/snippet}
      </AdvancedTab>
    {/if}
  </NodeShell>

  {#snippet recent()}
    {#if relaySlug}
      <ActivityTab slug={relaySlug} {detailsHref} {runHref} limit={3} />
    {/if}
  {/snippet}

  {#if relaySlug}
    <OriginDrawers slug={relaySlug} />
  {/if}
  {#if relay}
    <DeleteRelayDialog bind:open={unfrontOpen} {relay} edgeCount={edges.length} />
  {/if}
  {#if hostFor}
    <HostDialog
      bind:open={hostOpen}
      {slug}
      transportUuid={hostFor.inbound.transportUuid}
      transportTag={hostFor.inbound.tag}
      host={hostFor.host}
    />
  {/if}
  {#if portFor}
    <PortDialog
      bind:open={portOpen}
      {slug}
      profileUuid={portFor.profileUuid}
      inbound={portFor.inbound}
    />
  {/if}
  {#if node.profile}
    <AddTransportDialog
      bind:open={addOpen}
      {slug}
      profileUuid={node.profile.profileUuid}
      profileName={node.profile.name}
    />
  {/if}
  {#if namesFor}
    <NamesDialog
      bind:open={namesOpen}
      {slug}
      profileUuid={namesFor.profileUuid}
      inbound={namesFor.inbound}
    />
  {/if}
  {#if frontParam.value === '1'}
    <!-- The run stays in the dialog as its Run step (`front=1&run=`); closing it
         leaves `run`, so the Overview shows the same progress inline. -->
    <FrontNodeDialog
      open={true}
      runId={runParam.value || null}
      server={slug}
      node={uuid}
      onRunCreated={(id) => setSearchParams({ run: id })}
      onClose={closeFront}
    />
  {/if}
{/if}
