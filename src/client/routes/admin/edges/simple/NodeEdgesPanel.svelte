<script lang="ts">
  /**
   * A node's edges, as one panel (no tabs): the status sentence (the server's
   * origin status, worded by lib/statusWords.ts), the actions (Go live or
   * Replace address, and More: a spare, Protect again, Technical details, Remove
   * protection), the paused card, the test card, the addresses in use per
   * transport, the per-node automatic switch and recent activity in plain
   * words. URL state: `?test=<edgeId>` opens the test card for that address.
   *
   * It lives on the node's own page: the Servers node page embeds it (lazily)
   * for a backend node, and `/admin/servers/origins/<slug>` shows it for an origin
   * that is not a backend node (manual, a whole Outline server).
   *
   * It keeps itself current (lib/livePoll.ts): its lists poll every 30 s, every
   * 4 s while something runs on the node, and a change the origin lookup or
   * attention sees (an automatic replacement shorter than one poll) refreshes
   * them at once. "Updated N s ago" beside the status reads them again now.
   *
   * "Protect again" (an enrolled node that is live behind edges): a re-protect
   * run (new addresses, Try it, the approval when one is needed) in the protect
   * sheet's progress. Members keep what they have until it goes live; a cancel
   * drops only the new addresses. It is the primary action while the node waits
   * to be protected again (its stage is not `live`).
   *
   * On the test card "Doesn't work" replaces that one address: an address in
   * use opens "Replace now", a spare is renewed (SpareDialog), a go-live check
   * retries its run for that line.
   *
   * "Put it in use" on a spare: while fewer addresses are in use than the node
   * wants, the server's `pool_below_desired` attention item names the one spare
   * that passes the publish checks; its line offers the same publish as the
   * Edges home (lib/attentionCalls.ts), which opens the run. When the free slot
   * is held for what the node still lacks (reserved allocation: the item's code
   * `pool_reserved`, or the providers view's `spares`), the confirm says the
   * address would stay a spare and for which location the slot is held, and
   * offers Replace address instead of a publish that ends as a spare.
   *
   * While a removal runs, its step is shown under the status. A removal held
   * at the direct check (no member can get the node's direct address back,
   * e.g. its direct Host was deleted from the backend) says why and offers
   * "Skip restoring direct": its confirm says members on the node then keep no
   * direct entry, and the removal finishes now.
   *
   * Recent activity names a failed run by what it was (adding a spare is no
   * replacement) with the provider's words, and links it to the run.
   *
   * A retiring address (drained after a Replace) says when it is deleted;
   * "Keep as a spare" puts it back among the spares (the operator reactivate),
   * refused while a rotation, a restore or a pause holds the origin, so it is
   * offered only when nothing does.
   *
   * Taking one address out of use, deleting one (a retiring one early
   * included) and removing a location live ONLY in Technical details (Edges
   * tab: each edge's menu, relay/NodeLocationsCard.svelte). "Retire or remove"
   * beside the addresses (RetireRemoveButton) opens the fold at that tab.
   *
   * Each address in use or spare says what it counts as from each checked
   * country (works, blocked since, down, not checked, why, and whether that
   * comes from its own checks, its location or a mark), with "Mark for a
   * country" and "Check from every country now" in its Countries menu. The
   * checks read every 30 s, every 4 s while a check asked for here is out.
   *
   * A node on the legacy address pick shows "Spread members over the
   * addresses" (`relays.edgePick`): its dialog reads how many members would
   * get a different pair before the operator switches (spreadWords.ts). A
   * spread node shows its trusted addresses instead (LanesCard.svelte), and each
   * address in use says which lane it is in while lanes are on.
   *
   * Props:
   *   slug: string                          the origin's slug
   *   enrolled?: { stage: string } | null   the enrolled node behind it (Servers knows)
   *   heading?: boolean                     its own "Edges" heading (default true; a node
   *                                         page's Addresses section has its own)
   *   activity?: boolean                    Recent activity at its foot (default true; a node
   *                                         page shows it as its Activity section, NodeActivity)
   *   runHref?: (runId) => string           where a run's progress opens (default: the
   *                                         protect sheet on Overview; a node page shows it inline)
   *   protectHref?: (server, node) => string  where "Continue setup" opens the protect sheet
   *   detailsHref?: string                  where "Technical details" goes (default: the
   *                                         origin details address, which finds the fold)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Switch } from '@client/components/ui/switch';
  import { Label } from '@client/components/ui/label';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import Link from '@client/components/Link.svelte';
  import { router } from '@client/stores/router.svelte';
  import { searchParam } from '@client/lib/urlState.svelte';
  import {
    PLAIN_ATTENTION_ACTION_LABELS,
    codeExplain,
    codeLabel,
    plainWords,
    restorePhaseWords,
    SKIP_DIRECT,
    skipDirectHeldWords,
    skipDirectOffered,
  } from '@client/lib/edgeCodes';
  import {
    attentionQuery,
    deleteRelay,
    edgeConfigQuery,
    edgeCountriesQuery,
    edgeKeys,
    fetchRelayEdgePick,
    invalidateRelay,
    relayEdgesQuery,
    relayListenersQuery,
    relayLookupQuery,
    relayProvidersQuery,
    reprotectRelay,
    requireRelayEdges,
    resolveEdgeOperator,
    resumeAutoReplace,
    retrySetupRun,
    setRelayEdgePick,
    skipRestoreDirect,
    updateRelay,
  } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import type { EdgeAdmin, EdgePickView } from '@shared/contracts/edges';
  import AdminListState from '../../AdminListState.svelte';
  import UpdatedAgo from '../../UpdatedAgo.svelte';
  import ActionConfirm from '../relay/ActionConfirm.svelte';
  import ReplaceDialog from '../relay/ReplaceDialog.svelte';
  import { ATTENTION_ACTION_PLAN } from '../lib/attention';
  import { runAttentionCall } from '../lib/attentionCalls';
  import { attentionCallDeps } from '../lib/attentionCallDeps';
  import { anyCountryCheckPending } from '../lib/countryCheckRequests';
  import { assertEdgeOk, edgeErrorMessage } from '../lib/edgeErrors';
  import { transportName } from '../lib/format';
  import { edgesPaths, type RelayTab } from '../lib/routes';
  import { sectionId } from '../../servers/lib/nodeSectionState.svelte';
  import { withTab } from './detailsLink';
  import { oneAddressNote, originSentence, statusOf } from '../lib/statusWords';
  import EndpointTestCard from './EndpointTestCard.svelte';
  import AddressRow from './AddressRow.svelte';
  import NodeActivity from './NodeActivity.svelte';
  import NodeProvidersCard from './NodeProvidersCard.svelte';
  import PausedCard from './PausedCard.svelte';
  import SpareDialog from './SpareDialog.svelte';
  import StatusDot from './StatusDot.svelte';
  import IssueRow from '../components/IssueRow.svelte';
  import MoreText from '../components/MoreText.svelte';
  import { splitLead } from '@client/lib/splitLead';
  import RetireRemoveButton from './RetireRemoveButton.svelte';
  import { SPREAD_CARD, SPREAD_CONFIRM, spreadMovesWords } from './spreadWords';
  import LanesCard from './LanesCard.svelte';
  import {
    heldSpareWords,
    nodeAutomationWords,
    spareInUseWords,
    upkeepAddsMissing,
    type SpareSlot,
  } from './runWords';

  interface Props {
    slug: string;
    enrolled?: { stage: string } | null;
    heading?: boolean;
    activity?: boolean;
    runHref?: (runId: string) => string;
    protectHref?: (server: string, node: string) => string;
    detailsHref?: string;
  }
  let {
    slug,
    enrolled = null,
    heading = true,
    activity = true,
    runHref,
    protectHref,
    detailsHref,
  }: Props = $props();
  const DETAILS_SECTION_ID = sectionId('details');
  /** Where a run's progress opens: the page's own place, else the protect sheet on Overview. */
  const runLink = (id: string): string => (runHref ? runHref(id) : edgesPaths.home({ run: id }));
  /**
   * The node's Technical details, at `tab` when given: the page's own fold
   * (`detailsHref`) or the origin details address, which finds it. Scrolled
   * to as well, since the address may already name the fold (no scroll then).
   */
  function openDetails(tab?: RelayTab): void {
    const base = detailsHref ?? edgesPaths.relay(slug);
    router.navigate(tab ? withTab(base, tab) : base);
    requestAnimationFrame(() =>
      document
        .getElementById(DETAILS_SECTION_ID)
        ?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
    );
  }
  const uid = $props.id();

  const qc = useQueryClient();
  const relayQ = relayLookupQuery(() => slug);
  const relay = $derived(relayQ.data ?? null);
  const attention = attentionQuery();
  const ref = {
    slug: () => slug,
    id: () => relay?.id ?? null,
    // Faster while anything runs on the node: a rotation, a setup run, a restore.
    rotating: () =>
      (!!relay && originBusy(relay)) || !!statusOf(attention.data?.origins, slug)?.runId,
  };
  const listenersQ = relayListenersQuery(ref);
  const edgesQ = relayEdgesQuery(ref);
  // The pool against the provider set: what the free slots are held for, per spare.
  const setQ = relayProvidersQuery(ref);
  const config = edgeConfigQuery();
  const countriesQ = edgeCountriesQuery({ busy: (d) => anyCountryCheckPending(d) });
  const testParam = searchParam('test');

  const listeners = $derived((listenersQ.data?.listeners ?? []).filter((l) => !l.retired));
  const edges = $derived((edgesQ.data ?? []).filter((e) => e.status !== 'destroyed'));
  const published = $derived(edges.filter((e) => e.publication === 'published'));
  // Every address the page lists, of a transport still served: in use, spares,
  // then retiring (draining, or being deleted at the provider).
  const shownEdges = $derived.by(() => {
    const live = new Set(listeners.map((l) => l.id));
    const mine = edges.filter((e) => live.has(e.listenerId));
    return [
      ...mine.filter((e) => e.publication === 'published' && e.status !== 'destroying'),
      ...mine.filter((e) => e.publication === 'unpublished' && e.status === 'active'),
      ...mine.filter((e) => e.publication === 'draining' || e.status === 'destroying'),
    ];
  });
  const transportOf = (e: EdgeAdmin): string | null => {
    const l = listeners.find((x) => x.id === e.listenerId);
    return l ? transportName(l) : null;
  };
  // Automatic replacement held for some transports (a replacement blocked again
  // soon), paused for some countries (a new name blocked there before use), and
  // skipped where a country refuses the CDN outright (its reference site fails
  // there too; re-read every pass, so nothing to resume).
  const wholeHolds = $derived((relay?.autoReplaceHolds ?? []).filter((h) => h.countries === null));
  const freshHolds = $derived(
    (relay?.autoReplaceHolds ?? []).filter((h) => h.countries !== null && h.code !== 'cdn_refused'),
  );
  const refusedLines = $derived(
    (relay?.autoReplaceHolds ?? [])
      .filter((h) => h.code === 'cdn_refused')
      .map((h) => {
        const l = listeners.find((x) => x.id === h.listenerId);
        const name = l ? transportName(l) : 'A transport';
        return `${name}: refused in ${(h.countries ?? []).join(', ')}.`;
      }),
  );
  const heldNames = $derived(
    wholeHolds
      .map((h) => listeners.find((l) => l.id === h.listenerId))
      .filter((l) => !!l)
      .map((l) => transportName(l)),
  );
  const pausedLines = $derived(
    freshHolds.map((h) => {
      const l = listeners.find((x) => x.id === h.listenerId);
      const name = l ? transportName(l) : 'A transport';
      const until = h.until ? ` until ${new Date(h.until).toLocaleString()}` : '';
      return `${name}: paused in ${(h.countries ?? []).join(', ')}${until}.`;
    }),
  );
  let resumeBusy = $state(false);
  // Every hold of the node, or only its fresh-name pauses (a re-block hold stays).
  async function resume(scope?: 'fresh') {
    if (!relay) return;
    resumeBusy = true;
    try {
      await resumeAutoReplace(relay.id, scope ? { scope } : {});
      toast.success('Automatic replacement resumed.');
      invalidateRelay(qc, slug);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      resumeBusy = false;
    }
  }
  // The ONE status the server judged for this origin (the attention response).
  const status = $derived(statusOf(attention.data?.origins, slug));
  const runId = $derived(status?.runId ?? null);
  // The newest setup run when it stopped: its sheet has Try again.
  const failedRunId = $derived(status?.failedRunId ?? null);
  const autoWords = $derived(
    config.data && relay
      ? nodeAutomationWords(config.data.config, { ...relay, runLive: !!runId })
      : null,
  );
  /** Where one spare (or retiring address) stands against the pool. */
  const slotOf = (edgeId: string): SpareSlot | null =>
    setQ.data
      ? {
          takesSlot: setQ.data.spares.find((x) => x.edgeId === edgeId)?.takesSlot ?? null,
          missing: setQ.data.missing,
          held: setQ.data.pool?.held,
        }
      : null;
  // Whether automatic upkeep adds what the node still lacks (the providers card says).
  const upkeepAdds = $derived(
    !!config.data && !!relay && upkeepAddsMissing(config.data.config, relay),
  );
  // The oldest of what the panel shows, and one way to read it all again now.
  const updatedAt = $derived(
    Math.min(relayQ.dataUpdatedAt, listenersQ.dataUpdatedAt, edgesQ.dataUpdatedAt),
  );
  const refreshNow = () =>
    Promise.all([
      qc.refetchQueries({ queryKey: edgeKeys.relay(slug), type: 'active' }),
      qc.refetchQueries({ queryKey: edgeKeys.attention, type: 'active' }),
    ]);
  const name = $derived(
    relay
      ? (relay.label ?? (relay.origin.kind === 'panel-node' ? relay.origin.nodeName : relay.slug))
      : slug,
  );
  const busy = $derived(!!relay?.activeRotationId || !!runId);
  // Protect again: an enrolled node that is live behind edges, nothing else running on it.
  const canProtectAgain = $derived(
    !!enrolled &&
      !!relay &&
      relay.origin.kind === 'panel-node' &&
      !relay.bindingDeferred &&
      !relay.setupOwned &&
      !relay.restore &&
      !relay.deleting &&
      !relay.quarantine &&
      !busy,
  );
  const protectAgainFirst = $derived(canProtectAgain && enrolled?.stage !== 'live');
  // A first protection that stopped short with nothing in use and no run to
  // open (an earlier cancel left it): the protect sheet picks it up again.
  const continueSetup = $derived(
    relay &&
      relay.origin.kind === 'panel-node' &&
      relay.origin.nodeUuid &&
      relay.setupOwned &&
      !runId &&
      !failedRunId &&
      !relay.restore &&
      !relay.deleting &&
      published.length === 0
      ? protectHref
        ? protectHref(relay.origin.backendServerId, relay.origin.nodeUuid)
        : edgesPaths.home({
            protect: '1',
            server: relay.origin.backendServerId,
            node: relay.origin.nodeUuid,
          })
      : null,
  );

  // Put a spare in use: the server's publish item for this origin (it names the
  // spare that passes the publish checks), and the same call the Edges home makes.
  const putInUse = $derived(
    attention.data?.items.find(
      (i) =>
        i.kind === 'pool_below_desired' &&
        (i.action === 'publish' || i.code === 'pool_reserved') &&
        i.relaySlug === slug &&
        i.edgeId,
    ) ?? null,
  );
  // That spare would stay a spare: its free slot is held for what the node lacks.
  const putInUseHeld = $derived(
    !!putInUse &&
      (putInUse.code === 'pool_reserved' || slotOf(putInUse.edgeId!)?.takesSlot === false),
  );
  const PUBLISH = ATTENTION_ACTION_PLAN.publish.confirm;
  const publishDeps = attentionCallDeps(qc, { plain: true });
  let putInUseOpen = $state(false);

  // Replace: one published address, or a choice when several are in use.
  // `spare`: a held spare to replace with (its transport's addresses only, and
  // the Replace dialog starts on that spare instead of Automatic).
  type Replacing = { kind: 'rotate' | 'burn'; edge: EdgeAdmin; spareEdgeId?: string };
  let replacing = $state<Replacing | null>(null);
  let choosing = $state<{
    kind: 'rotate' | 'burn';
    candidates: EdgeAdmin[];
    spareEdgeId?: string;
  } | null>(null);
  function replace(kind: 'rotate' | 'burn', spare?: EdgeAdmin) {
    const candidates = spare
      ? published.filter((e) => e.listenerId === spare.listenerId)
      : published;
    const spareEdgeId = spare?.id;
    if (candidates.length === 1) replacing = { kind, edge: candidates[0]!, spareEdgeId };
    else if (candidates.length > 1) choosing = { kind, candidates, spareEdgeId };
  }
  /** The address picked in "Which address?": the choice is read before it is cleared. */
  function pick(edge: EdgeAdmin) {
    if (!choosing) return;
    const { kind, spareEdgeId } = choosing;
    choosing = null;
    replacing = { kind, edge, spareEdgeId };
  }
  // A retiring address: keep it as a spare (ending it early is in Technical details).
  let ending = $state<{ edge: EdgeAdmin; action: 'keep' } | null>(null);
  const canEndDrains = $derived(
    !!relay && !relay.deleting && !relay.restore && !relay.quarantine && !relay.activeRotationId,
  );
  const addressOf = (e: EdgeAdmin) =>
    e.addresses.hostname ?? e.addresses.v4 ?? e.addresses.v6 ?? e.name;
  let spareOpen = $state(false);
  let renewing = $state<{ edgeId: string; listenerId: string; listenerKey: string } | null>(null);
  let removeOpen = $state(false);
  // "Skip restoring direct": a removal held at the direct check.
  let skipDirectOpen = $state(false);
  let againOpen = $state(false);
  // "Spread members": the estimate is read when the dialog opens.
  let spreadOpen = $state(false);
  let spreadView = $state<EdgePickView | null>(null);
  let spreadError = $state<string | null>(null);
  $effect(() => {
    if (!spreadOpen || !relay) return;
    spreadView = null;
    spreadError = null;
    fetchRelayEdgePick(relay.id)
      .then((v) => (spreadView = v))
      .catch((e) => (spreadError = edgeErrorMessage(e)));
  });
  let testEdgeIds = $state<string[]>([]);
  // The activation run the server opened when go-live found untested addresses.
  let testRunId = $state<string | null>(null);
  $effect(() => {
    if (testParam.value) testEdgeIds = [testParam.value];
  });

  function closeTest() {
    testEdgeIds = [];
    testParam.value = null;
    testRunId = null;
  }
  /** "Doesn't work" outside a run: replace the address in use, or renew the spare. */
  function doesNotWork(edgeId: string) {
    const edge = edges.find((e) => e.id === edgeId);
    if (!edge) return;
    closeTest();
    if (edge.publication === 'published') {
      replacing = { kind: 'burn', edge };
      return;
    }
    const listenerKey = listeners.find((l) => l.id === edge.listenerId)?.listenerKey;
    if (listenerKey) renewing = { edgeId, listenerId: edge.listenerId, listenerKey };
  }

  let autoBusy = $state(false);
  async function setAuto(next: boolean) {
    if (!relay) return;
    autoBusy = true;
    try {
      assertEdgeOk(await updateRelay(relay.id, { autoRotate: next }));
      invalidateRelay(qc, slug);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      autoBusy = false;
    }
  }
  let goLiveBusy = $state(false);
  async function goLive() {
    if (!relay) return;
    goLiveBusy = true;
    try {
      const res = await requireRelayEdges(relay.id);
      if (res.pending.length > 0) {
        testEdgeIds = res.pending.map((p) => p.edgeId);
        testRunId = res.runId;
        toast.message('Test each address first. Going live continues once every one works.');
      } else {
        toast.success('Going live.');
        router.navigate(runLink(res.runId));
      }
      invalidateRelay(qc, slug);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      goLiveBusy = false;
    }
  }
</script>

<section
  aria-labelledby={heading ? `${uid}-edges` : undefined}
  aria-label={heading ? undefined : 'Edges'}
  class="touch-44 space-y-6"
>
  <div class="flex flex-wrap items-start justify-between gap-3">
    <div class="min-w-0">
      {#if heading}
        <h2 id={`${uid}-edges`} class="text-base font-semibold">Edges</h2>
      {/if}
      {#if relay && status}
        <p class="mt-1 flex flex-wrap items-center gap-x-2 text-sm font-medium" role="status">
          <StatusDot dot={status.dot} />
          <MoreText text={originSentence(status, { onNode: true })} />
          {#if runId}
            <Link
              href={runLink(runId)}
              class="text-primary inline-flex min-h-11 items-center text-sm font-normal underline underline-offset-4 sm:min-h-0"
            >
              Watch
            </Link>
          {:else if failedRunId}
            <Link
              href={runLink(failedRunId)}
              class="text-primary inline-flex min-h-11 items-center text-sm font-normal underline underline-offset-4 sm:min-h-0"
            >
              Open the run
            </Link>
          {/if}
        </p>
        {#if relay.restore}
          <p class="text-muted-foreground mt-1 text-sm">
            Removing fronting: {restorePhaseWords(relay.restore.phase)}.
          </p>
          {#if skipDirectOffered(relay.restore)}
            <p class="mt-1 max-w-prose text-sm">
              <MoreText text={skipDirectHeldWords(relay.restore.lastError)} />
            </p>
            <div class="mt-2">
              <Button size="sm" variant="outline" onclick={() => (skipDirectOpen = true)}>
                {SKIP_DIRECT.button}
              </Button>
            </div>
          {/if}
        {/if}
        <UpdatedAgo at={updatedAt} onRefresh={refreshNow} />
      {:else if !relayQ.error}
        <Skeleton class="mt-2 h-5 w-64" />
      {/if}
    </div>
    {#if relay}
      <div class="flex shrink-0 flex-wrap items-center gap-2">
        {#if protectAgainFirst}
          <Button onclick={() => (againOpen = true)}>Front again</Button>
        {:else if relay.bindingDeferred && !runId && published.length > 0}
          <Button disabled={goLiveBusy} onclick={goLive}>Go live</Button>
        {:else if published.length > 0}
          <Button disabled={busy} onclick={() => replace('rotate')}>Replace address</Button>
        {:else if continueSetup}
          <Button onclick={() => router.navigate(continueSetup)}>Continue setup</Button>
        {/if}
        <DropdownMenu.Root>
          <DropdownMenu.Trigger>
            {#snippet child({ props })}
              <Button {...props} variant="outline" aria-label="More edge actions">
                More <ChevronDown aria-hidden="true" />
              </Button>
            {/snippet}
          </DropdownMenu.Trigger>
          <DropdownMenu.Content align="end" class="w-64">
            {#if published.length > 0}
              <DropdownMenu.Item disabled={busy} onSelect={() => replace('burn')}>
                Replace now, address is blocked
              </DropdownMenu.Item>
            {/if}
            <DropdownMenu.Item disabled={busy} onSelect={() => (spareOpen = true)}>
              Add a spare address
            </DropdownMenu.Item>
            {#if canProtectAgain && !protectAgainFirst}
              <DropdownMenu.Item onSelect={() => (againOpen = true)}>Front again</DropdownMenu.Item>
            {/if}
            <DropdownMenu.Item onSelect={() => openDetails()}>Technical details</DropdownMenu.Item>
            <DropdownMenu.Separator />
            <DropdownMenu.Item
              variant="destructive"
              disabled={relay.deleting || !!relay.restore}
              onSelect={() => (removeOpen = true)}
            >
              Remove fronting
            </DropdownMenu.Item>
          </DropdownMenu.Content>
        </DropdownMenu.Root>
      </div>
    {/if}
  </div>

  {#if relayQ.error && !relay}
    <AdminListState error={relayQ.error} onRetry={() => void relayQ.refetch()} />
  {:else if relay}
    {#if relay.quarantine}
      <PausedCard {relay} />
    {/if}

    {#if testEdgeIds.length > 0}
      <EndpointTestCard
        edgeIds={testEdgeIds}
        runId={testRunId}
        nameOf={(key) => {
          const l = listeners.find((x) => x.listenerKey === key);
          return l ? transportName(l) : null;
        }}
        onClose={closeTest}
        onRetried={(id) => {
          closeTest();
          router.navigate(runLink(id));
        }}
        onDoesNotWork={doesNotWork}
        onAllDone={() => {
          const runId = testRunId;
          closeTest();
          invalidateRelay(qc, slug);
          // Every address ticked: resume the activation run the server opened
          // rather than asking for go-live a second time.
          if (runId)
            void retrySetupRun(runId, {})
              .then(() => {
                toast.success('Going live.');
                router.navigate(runLink(runId));
              })
              .catch((e) => toast.error(edgeErrorMessage(e)));
        }}
      />
    {/if}

    {#if relay && (freshHolds.length > 0 || refusedLines.length > 0 || wholeHolds.length > 0)}
      <!-- What holds automatic replacement here, one line each; why behind the chevron. -->
      <ul class="bg-card divide-y rounded-lg border" aria-label="Automatic replacement">
        {#if wholeHolds.length > 0}
          <li role="alert">
            {#snippet heldDetails()}<p>{codeExplain('auto_replace_held')}</p>{/snippet}
            {#snippet heldAction()}
              <Button size="sm" disabled={resumeBusy} onclick={() => void resume()}>Resume</Button>
            {/snippet}
            <IssueRow
              severity="critical"
              title="Automatic replacement is held"
              subject={heldNames.join(', ') || null}
              details={heldDetails}
              action={heldAction}
            />
          </li>
        {/if}
        {#if freshHolds.length > 0}
          <li>
            {#snippet freshDetails()}
              <p>{codeExplain('fresh_name_blocked')}</p>
              {#if pausedLines.length > 1}
                <ul class="list-disc ps-5">
                  {#each pausedLines as line (line)}<li>{line}</li>{/each}
                </ul>
              {/if}
            {/snippet}
            {#snippet freshAction()}
              <Button
                size="sm"
                variant="outline"
                disabled={resumeBusy}
                onclick={() => void resume('fresh')}
              >
                Resume now
              </Button>
            {/snippet}
            <IssueRow
              severity="warning"
              title={codeLabel('fresh_name_blocked')}
              count={pausedLines.length}
              line={pausedLines.length === 1 ? pausedLines[0] : null}
              details={freshDetails}
              action={freshAction}
            />
          </li>
        {/if}
        {#if refusedLines.length > 0}
          <li>
            {#snippet refusedDetails()}
              <p>{codeExplain('cdn_refused')}</p>
              {#if refusedLines.length > 1}
                <ul class="list-disc ps-5">
                  {#each refusedLines as line (line)}<li>{line}</li>{/each}
                </ul>
              {/if}
            {/snippet}
            <IssueRow
              severity="info"
              title={codeLabel('cdn_refused')}
              count={refusedLines.length}
              line={refusedLines.length === 1 ? refusedLines[0] : null}
              details={refusedDetails}
            />
          </li>
        {/if}
      </ul>
    {/if}

    <!-- One row per address (AddressRow), under the location it comes from on a
         panel node (NodeProvidersCard), else in one list. -->
    {#snippet addressRows(locationId: string | null, known: string[])}
      {@const rows = shownEdges.filter((e) =>
        locationId === null
          ? !e.locationId || !known.includes(e.locationId)
          : e.locationId === locationId,
      )}
      {#if rows.length > 0}
        <ul class="divide-y">
          {#each rows as e (e.id)}
            <AddressRow
              edge={e}
              transport={listeners.length > 1 ? transportOf(e) : null}
              lanes={!!relay.lanes}
              countries={countriesQ.data ?? null}
              onTest={(edgeId) => (testEdgeIds = [edgeId])}
              publishable={!busy && putInUse?.edgeId === e.id}
              onPublish={() => (putInUseOpen = true)}
              onRetiring={canEndDrains ? (edge, action) => (ending = { edge, action }) : undefined}
            />
          {/each}
        </ul>
      {:else if locationId !== null}
        <p class="text-muted-foreground py-1 text-xs">No address here yet.</p>
      {/if}
    {/snippet}

    {#if listenersQ.isPending || edgesQ.isPending}
      <Skeleton class="h-20 w-full" />
    {:else if listenersQ.isError}
      <AdminListState error={listenersQ.error} onRetry={() => void listenersQ.refetch()} />
    {:else if edgesQ.isError}
      <AdminListState error={edgesQ.error} onRetry={() => void edgesQ.refetch()} />
    {:else if listeners.length === 0}
      <p class="text-muted-foreground text-sm">This node has no transport FCP can front yet.</p>
    {:else if relay.origin.kind === 'panel-node'}
      <NodeProvidersCard
        relay={{
          id: relay.id,
          slug: relay.slug,
          wanted: relay.wantedPublished,
          follows: relay.poolFollowsLocations,
        }}
        {busy}
        {upkeepAdds}
        nameOf={(key) => {
          const l = listeners.find((x) => x.listenerKey === key);
          return l ? transportName(l) : key;
        }}
        onRunStarted={(id) => router.navigate(runLink(id))}
        rows={addressRows}
        onRetireRemove={() => openDetails('edges')}
      />
    {:else}
      <section aria-labelledby={`${uid}-addresses`}>
        <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 id={`${uid}-addresses`} class="text-sm font-semibold">Addresses</h3>
          <RetireRemoveButton onclick={() => openDetails('edges')} />
        </div>
        <div class="rounded-lg border px-3">
          {#if shownEdges.length === 0}
            <p class="text-muted-foreground py-3 text-sm">No address yet.</p>
          {:else}
            {@render addressRows(null, [])}
          {/if}
        </div>
      </section>
    {/if}
    {#if config.data?.config.clientCheck.enabled && published.length === 1}
      <p class="text-muted-foreground -mt-4 text-xs">
        <MoreText text={oneAddressNote(relay.wantedPublished)} />
      </p>
    {/if}

    {#if relay.edgePick === 'hrw1'}
      <LanesCard
        relay={{ id: relay.id, slug: relay.slug, lanes: relay.lanes }}
        {busy}
        promoteAfterDays={config.data?.config.trust.promoteAfterDays ?? 14}
        nameOf={(key) => {
          const l = listeners.find((x) => x.listenerKey === key);
          return l ? transportName(l) : key;
        }}
      />
    {:else}
      {@const spread = splitLead(SPREAD_CARD.body)}
      {#snippet spreadDetails()}<p>{spread.rest}</p>{/snippet}
      {#snippet spreadAction()}
        <Button size="sm" variant="outline" disabled={busy} onclick={() => (spreadOpen = true)}>
          {SPREAD_CARD.action}
        </Button>
      {/snippet}
      <div class="rounded-lg border">
        <IssueRow
          severity={null}
          title={SPREAD_CARD.title}
          line={spread.lead}
          details={spread.rest ? spreadDetails : undefined}
          action={spreadAction}
        />
      </div>
    {/if}

    <section class="flex items-start justify-between gap-4 rounded-lg border p-3">
      <div class="min-w-0">
        <Label for={`${uid}-auto`}>Replace addresses automatically on this node</Label>
        {#if autoWords}
          <p class="text-muted-foreground text-xs">
            <MoreText text={[autoWords.line, autoWords.spares].filter(Boolean).join(' ')} />
          </p>
        {/if}
      </div>
      <Switch
        id={`${uid}-auto`}
        checked={relay.autoRotate}
        disabled={autoBusy}
        onCheckedChange={(v) => void setAuto(v)}
      />
    </section>

    {#if activity}
      <NodeActivity {slug} />
    {/if}
  {:else}
    <Skeleton class="h-32 w-full" />
  {/if}
</section>

{#if relay}
  {#if replacing}
    <ReplaceDialog
      open={true}
      plain
      kind={replacing.kind}
      spareEdgeId={replacing.spareEdgeId ?? null}
      {relay}
      {edges}
      edge={replacing.edge}
      onClose={() => (replacing = null)}
      onStarted={() => {
        toast.success('Replacing the address. Members move over on their next refresh.');
        replacing = null;
      }}
    />
  {/if}
  {#if choosing}
    <ActionConfirm
      open={true}
      title="Which address?"
      body="Several addresses are in use on this node. Pick the one to replace."
      confirmLabel="Choose"
      disabled
      run={async () => {}}
      onClose={() => (choosing = null)}
    >
      <div class="flex flex-col gap-2">
        {#each choosing.candidates as e (e.id)}
          <Button variant="outline" size="sm" onclick={() => pick(e)}>
            {addressOf(e)}
          </Button>
        {/each}
      </div>
    </ActionConfirm>
  {/if}
  {#if ending}
    {@const e = ending.edge}
    {@const keepNote = config.data
      ? spareInUseWords(config.data.config, relay, slotOf(e.id))
      : null}
    <ActionConfirm
      open={true}
      title={`Keep ${addressOf(e)} as a spare?`}
      body={`It stops retiring and waits as a spare that can go in use again later. Members are not given it, and your provider keeps billing for it.${
        keepNote ? ` ${keepNote}` : ''
      }`}
      confirmLabel="Keep as a spare"
      onClose={() => (ending = null)}
      run={async () => {
        assertEdgeOk(await resolveEdgeOperator(e.id, 'reactivate'));
        toast.success(`${addressOf(e)} is a spare again.`);
        invalidateRelay(qc, slug);
      }}
    />
  {/if}
  <SpareDialog
    bind:open={spareOpen}
    {relay}
    listeners={listeners.map((l) => ({ id: l.id, listenerKey: l.listenerKey }))}
  />
  {#if putInUse && putInUseHeld}
    {@const spare = edges.find((x) => x.id === putInUse.edgeId)}
    <!-- The free slot is held for what the node lacks: a publish would end as a spare. -->
    <ActionConfirm
      bind:open={putInUseOpen}
      title={`${spare ? addressOf(spare) : 'This address'} stays a spare`}
      body={heldSpareWords(slotOf(putInUse.edgeId!) ?? { missing: [] })}
      confirmLabel="Replace address"
      disabled={busy || !spare || !published.some((e) => e.listenerId === spare.listenerId)}
      run={async () => replace('rotate', spare)}
    />
  {:else if putInUse}
    {@const item = putInUse}
    <ActionConfirm
      bind:open={putInUseOpen}
      title={plainWords(PUBLISH.title)}
      body={plainWords(PUBLISH.body)}
      confirmLabel={PLAIN_ATTENTION_ACTION_LABELS.publish}
      run={() => runAttentionCall(item, publishDeps)}
    />
  {/if}
  {#if renewing}
    <SpareDialog open={true} {relay} renew={renewing} onClose={() => (renewing = null)} />
  {/if}
  <ActionConfirm
    bind:open={spreadOpen}
    title={SPREAD_CONFIRM.title}
    body={SPREAD_CONFIRM.body}
    confirmLabel={SPREAD_CONFIRM.label}
    disabled={!spreadView}
    run={async () => {
      await setRelayEdgePick(relay.id, 'hrw1');
      toast.success('Members are spread over the addresses from their next refresh.');
      invalidateRelay(qc, slug);
    }}
  >
    <p class="text-sm">
      {spreadError ?? spreadMovesWords(spreadView) ?? 'Working out how many members move.'}
    </p>
  </ActionConfirm>
  <ActionConfirm
    bind:open={againOpen}
    title={`Front ${name} again?`}
    body="FCP makes a new address for each transport for you to test in a real app, then you approve go-live if the node needs it. Members keep their current addresses until the new ones go live. Cancelling drops only the new addresses."
    confirmLabel="Front again"
    run={async () => {
      const res = await reprotectRelay(relay.id);
      toast.success('Fronting again. The progress opens now.');
      invalidateRelay(qc, slug);
      router.navigate(runLink(res.runId));
    }}
  />
  <ActionConfirm
    bind:open={removeOpen}
    title={`Remove fronting from ${name}?`}
    body="Members get the node's own address back at their next refresh, which exposes it again. FCP restores the panel step by step, then destroys the provider addresses."
    typed={relay.slug}
    confirmLabel="Remove fronting"
    danger
    run={async () => {
      assertEdgeOk(await deleteRelay(relay.id, 'restore-direct'));
      toast.success('Removing fronting. The node page shows each step.');
      invalidateRelay(qc, slug);
    }}
  />
  <ActionConfirm
    bind:open={skipDirectOpen}
    title={SKIP_DIRECT.title}
    body={SKIP_DIRECT.body}
    confirmLabel={SKIP_DIRECT.confirm}
    danger
    run={async () => {
      assertEdgeOk(await skipRestoreDirect(relay.id));
      toast.success(SKIP_DIRECT.done);
      invalidateRelay(qc, slug);
    }}
  />
{/if}
