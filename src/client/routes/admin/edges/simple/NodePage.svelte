<script lang="ts">
  /**
   * `/admin/servers/origins/:slug`. A backend node has ONE page, its Servers node
   * page: this address redirects there (`nodeHomeOf`), keeping the query
   * (`?test=<edgeId>`, `?tab=`, ...). An origin added by hand (manual, a whole
   * Outline server) has no Servers page, so it gets the same shell here
   * (servers/node/NodeShell.svelte) without Transports (it serves no transport
   * of its own; servers/lib/nodeSections.ts `ORIGIN_TABS`):
   *
   *   Overview   what it says first (quarantine, deleting, a running
   *              replacement, a run's progress `?run=`), the ways-in strip,
   *              Action needed, Recently
   *   Ways in    how members reach it, drawn, the open address and every
   *              address in one table (servers/node/WaysTab.svelte)
   *   Checks     its transports x countries from its addresses' newest checks
   *              (no history is kept for it: no bars, no app check;
   *              servers/node/ChecksTab.svelte, waysWords.ts `addressMatrix`)
   *   Activity   its timeline by day
   *   Advanced   the rare parts (servers/node/AdvancedTab.svelte, no node)
   */
  import { untrack } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { ApiCallError } from '@client/lib/api';
  import { countryName } from '@client/lib/countries';
  import {
    attentionQuery,
    invalidateProbes,
    probeRelay,
    edgeCountriesQuery,
    relayEdgesQuery,
    relayListenersQuery,
    relayLookupQuery,
    relayRotationsQuery,
  } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import { serverSummaryQuery, serverTreeQuery } from '@client/lib/serversApi';
  import { router } from '@client/stores/router.svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { instanceSlugOf, nodeHomeOf, serversPaths } from '../../servers/lib/routes';
  import {
    ORIGIN_TABS,
    TAB_LABELS,
    joinSearch,
    parsePart,
    parseTab,
    patchSearch,
    tabPatch,
    type AdvancedPart,
    type NodeTab,
  } from '../../servers/lib/nodeSections';
  import { waysStrip } from '../../servers/lib/nodeOverview';
  import { serviceStatus } from '../../servers/lib/nodeService';
  import {
    addressMatrix,
    CHECKS_WORDS,
    replacingEdgeIds,
    shownAddresses,
    waysInCount,
    seenRows,
    worstAddress,
    type MatrixRow,
  } from '../../servers/lib/waysWords';
  import WaysTab from '../../servers/node/WaysTab.svelte';
  import ChecksTab from '../../servers/node/ChecksTab.svelte';
  import { edgeCountryLines, newestRoundAt } from '../lib/countryChecks';
  import { countryLine } from '../lib/statusWords';
  import { transportName } from '../lib/format';
  import { addressText } from './addressWords';
  import NodeShell from '../../servers/node/NodeShell.svelte';
  import OverviewTab from '../../servers/node/OverviewTab.svelte';
  import ActivityTab from '../../servers/node/ActivityTab.svelte';
  import AdvancedTab from '../../servers/node/AdvancedTab.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import Chip from '../../servers/ui/Chip.svelte';
  import { resultsBack } from '../../servers/lib/nodeFilter.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import RunProgress from '../../servers/components/RunProgress.svelte';
  import { runAttentionCall } from '../lib/attentionCalls';
  import { attentionCallDeps } from '../lib/attentionCallDeps';
  import { statusOf } from '../lib/statusWords';
  import OriginNotices from '../relay/OriginNotices.svelte';
  import OriginDrawers from '../relay/OriginDrawers.svelte';
  import DeleteRelayDialog from '../relay/DeleteRelayDialog.svelte';

  interface Props {
    slug: string;
  }
  let { slug }: Props = $props();

  const qc = useQueryClient();
  const relayQ = relayLookupQuery(() => slug);
  const relay = $derived(relayQ.data ?? null);
  const notFound = $derived(relayQ.error instanceof ApiCallError && relayQ.error.status === 404);
  const panelNode = $derived(relay?.origin.kind === 'panel-node' ? relay.origin : null);
  const summary = serverSummaryQuery();
  // An origin made before node uuids were recorded: its node is found by name.
  const tree = serverTreeQuery(() =>
    panelNode && !panelNode.nodeUuid
      ? instanceSlugOf(summary.data?.instances, panelNode.backendServerId)
      : null,
  );
  const target = $derived(
    relay ? nodeHomeOf(relay.origin, summary.data?.instances, tree.data?.nodes) : null,
  );
  // Still finding out where a backend node lives (or about to move there).
  const resolving = $derived(
    !!panelNode && (!!target || summary.isPending || (!panelNode.nodeUuid && tree.isLoading)),
  );
  // Once: the move changes the address this page would read again.
  let moved = false;
  $effect(() => {
    if (!target || moved) return;
    moved = true;
    router.navigate(
      joinSearch(
        target,
        untrack(() => router.search),
      ),
      { replace: true },
    );
  });
  const back = resultsBack() ?? { href: serversPaths.nodes({ show: 'by-hand' }), label: 'Nodes' };

  const edgesQ = relayEdgesQuery({
    slug: () => slug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  });
  const edges = $derived((edgesQ.data ?? []).filter((e) => e.status !== 'destroyed'));
  const attention = attentionQuery();
  const status = $derived(statusOf(attention.data?.origins, slug));
  const edgeItems = $derived((attention.data?.items ?? []).filter((i) => i.relaySlug === slug));
  const attentionDeps = $derived(attentionCallDeps(qc));

  const tab = $derived(parseTab(router.searchParams.get('tab'), ORIGIN_TABS));
  const part = $derived(parsePart(router.searchParams.get('part')));
  const runParam = searchParam('run');
  const here = (patch: Record<string, string | null>) =>
    patchSearch(router.pathname, router.search, patch);
  const tabHref = (t: NodeTab) => here(tabPatch(t));
  const partHref = (p: AdvancedPart) => here({ ...tabPatch('advanced'), part: p });
  const runHref = (id: string) => here({ run: id, tab: 'overview' });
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
  const tabs = $derived(
    ORIGIN_TABS.map((id) => ({
      id,
      label: TAB_LABELS[id],
      // The ways in, counted as the Ways in diagram counts them (waysInCount).
      count:
        id === 'ways' && edgesQ.isSuccess && listenersQ.isSuccess
          ? waysInCount({
              direct: false,
              edges: shownAddresses(
                edges,
                new Set(listenersQ.data.listeners.filter((l) => !l.retired).map((l) => l.id)),
              ),
              replacing: replacingEdgeIds(rotationsQ.data ?? []),
            })
          : null,
    })),
  );
  const cells = $derived(
    waysStrip({
      node: relay
        ? { address: relay.originAddress, online: true, isDisabled: !relay.enabled }
        : null,
      direct: [],
      fronted: edgesQ.isSuccess ? true : null,
      edges: edges.map((e) => ({
        layer: e.layer,
        publication: e.publication,
        status: e.status,
        health: e.health,
        addresses: e.addresses,
      })),
      warp: 'unknown',
    }),
  );
  // --- Checks: from its addresses' newest country checks
  const listenersQ = relayListenersQuery({
    slug: () => slug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  });
  const countriesQ = edgeCountriesQuery({});
  const rotationsQ = relayRotationsQuery({
    slug: () => slug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  });
  const matrix = $derived.by<MatrixRow[]>(() => {
    const now = Date.now();
    const failed = edgeItems.find(
      (i) => i.kind === 'rotation_failed' && i.facts.kind === 'replace',
    );
    return addressMatrix({
      auto: relay?.autoRotate ?? false,
      failed: failed ? (failed.code ?? '') : null,
      transports: (listenersQ.data?.listeners ?? [])
        .filter((l) => !l.retired)
        .map((l) => ({
          key: l.id,
          name: transportName(l),
          where: `${l.transport}/${l.originPort}`,
          edges: edges
            .filter((e) => e.listenerId === l.id && e.publication === 'published')
            .map((e) => {
              const lines = edgeCountryLines(countriesQ.data, e.id);
              return {
                id: e.id,
                label: addressText(e),
                seen: seenRows(lines.map((line) => ({ words: countryLine(line, now) }))),
                rounds: Object.fromEntries(
                  lines.map((line) => [line.country, line.row?.lastRound ?? null]),
                ),
              };
            }),
        })),
    });
  });
  const newestCountry = $derived(
    (countriesQ.data?.edges ?? [])
      .filter((e) => edges.some((a) => a.id === e.edgeId && a.publication === 'published'))
      .map(newestRoundAt)
      .filter((at): at is string => !!at)
      .sort()
      .at(-1),
  );
  function onTodo(r: MatrixRow) {
    if (r.todo.action === 'replace')
      setSearchParams({ ...tabPatch('ways'), address: worstAddress(r) });
  }
  const service = $derived(
    serviceStatus({
      origin: status,
      edgeItems,
      checks: matrix,
      warnings: edgeItems.some((i) => i.severity !== 'info'),
      incomplete: attention.isError || edgesQ.isError || listenersQ.isError || countriesQ.isError,
    }),
  );
  let deleteOpen = $state(false);
  let checking = $state(false);
  async function checkNow() {
    if (!relay || checking) return;
    checking = true;
    try {
      await probeRelay(relay.id);
      toast.success('Checking from every country now. Results come in over a few minutes.');
    } catch {
      toast.error('The check could not start. Try again in a moment.');
    } finally {
      checking = false;
      invalidateProbes(qc);
    }
  }
</script>

{#if notFound}
  <PageHeader title="Origin not found" {back} />
  <p class="text-muted-foreground text-sm">
    This origin may have been removed. Check the list of origins added by hand under Nodes.
  </p>
{:else if !relay || resolving}
  <PageHeader title={slug} mono {back} />
  {#if relayQ.error}
    <WaysTab {slug} node={{ name: slug, country: null }} />
  {:else}
    <div class="space-y-3"><Skeleton class="h-6 w-72" /><Skeleton class="h-32 w-full" /></div>
  {/if}
{:else}
  <NodeShell
    title={relay.label ?? (panelNode ? panelNode.nodeName : relay.slug)}
    flag={relay.locationCode}
    status={panelNode ? service : null}
    diagnosis={service}
    overviewListsIssues={edgeItems.length > 0}
    verdict={panelNode || service.label === 'Manual setup'
      ? service.verdict
      : 'You distribute client settings by hand. ' + service.verdict}
    next={service.next && service.next !== 'remove' && service.next !== tab
      ? {
          href: tabHref(service.next),
          label: service.next === 'overview' ? 'View details' : 'Open ' + TAB_LABELS[service.next],
        }
      : null}
    {back}
    {tabs}
    current={tab}
    hrefOf={tabHref}
    onPick={(t) => setSearchParams(tabPatch(t))}
  >
    {#snippet chips()}
      {#if !panelNode}<Chip label="Added by hand" tone="muted" />{/if}
    {/snippet}
    {#snippet meta()}
      {#if relay.locationCode}<span>{countryName(relay.locationCode, 'en')}</span>{/if}
      <span class="text-foreground font-mono text-xs">{relay.originAddress}</span>
    {/snippet}
    {#snippet actions()}
      <Button variant="outline" disabled={checking} onclick={checkNow}>
        {checking ? 'Checking…' : 'Check now'}
      </Button>
    {/snippet}

    {#if attention.isError || edgesQ.isError || listenersQ.isError || countriesQ.isError}
      <div
        class="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-sm"
        role="alert"
      >
        Some address or check results could not be read.
        <Button
          size="sm"
          variant="outline"
          onclick={() => {
            for (const q of [attention, edgesQ, listenersQ, countriesQ])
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
        problems={[]}
        {edgeItems}
        onAttention={(item) => runAttentionCall(item, attentionDeps)}
        waysHref={tabHref('ways')}
        checkRows={null}
        checksHref={tabHref('checks')}
        stats={[]}
        line={[]}
        modes={null}
        {recent}
        activityHref={tabHref('activity')}
      >
        {#snippet notices()}
          <OriginNotices
            {relay}
            onOpenEdge={(edgeId) => setSearchParams({ edge: edgeId, rotation: null, tab })}
            onOpenRotation={(rotationId) =>
              setSearchParams({ rotation: rotationId, edge: null, tab })}
          />
          {#if runParam.value}
            <RunProgress runId={runParam.value} onClose={() => (runParam.value = null)} />
          {/if}
        {/snippet}
      </OverviewTab>
    {:else if tab === 'ways'}
      <WaysTab
        {slug}
        node={{
          name: relay.label ?? (panelNode ? panelNode.nodeName : relay.slug),
          country: relay.locationCode ?? null,
        }}
        {runHref}
        edgeHref={(id) => here({ edge: id, rotation: null, tab: 'ways' })}
      />
    {:else if tab === 'checks'}
      <ChecksTab
        {newestCountry}
        rows={matrix}
        countries={countriesQ.data?.countries ?? []}
        {onTodo}
        onAddress={(id) => setSearchParams({ ...tabPatch('ways'), address: id })}
        note={CHECKS_WORDS.byHandNote}
        empty={countriesQ.isError || edgesQ.isError || listenersQ.isError
          ? 'Country results are unavailable.'
          : 'No country results yet for the published addresses. Use Check now to request a check.'}
      />
    {:else if tab === 'activity'}
      <ActivityTab {slug} {detailsHref} {runHref} />
    {:else}
      <AdvancedTab
        {part}
        hrefOf={partHref}
        onPick={(p) => setSearchParams({ ...tabPatch('advanced'), part: p })}
        relaySlug={slug}
        node={null}
        backend={null}
        canWrite={false}
      >
        {#snippet remove()}
          <Card label="Pause or remove">
            <div
              class="border-border/70 flex flex-wrap items-center gap-3 border-t px-4 py-3 text-[13.5px] sm:px-[18px]"
            >
              <span class="min-w-0 flex-1 basis-60">
                <b class="font-semibold">Remove this origin</b>
                <span class="text-muted-foreground block">
                  Review which addresses will be deleted and what members will receive afterwards.
                </span>
              </span>
              <Button
                size="sm"
                variant="outline"
                class="text-destructive"
                onclick={() => (deleteOpen = true)}
              >
                Remove…
              </Button>
            </div>
            <p
              class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-[13px] sm:px-[18px]"
            >
              To pause it, turn it off under Identity, Actions.
            </p>
          </Card>
        {/snippet}
      </AdvancedTab>
    {/if}
  </NodeShell>

  {#snippet recent()}
    <ActivityTab {slug} {detailsHref} {runHref} limit={3} />
  {/snippet}

  <OriginDrawers {slug} />
  <DeleteRelayDialog bind:open={deleteOpen} {relay} edgeCount={edges.length} />
{/if}
