<script lang="ts" module>
  import type { SeenRow } from '../lib/waysWords';

  /** The node's own address, as the page knows it. */
  export interface DirectWay {
    address: string | null;
    /** The transports served on it ("Censorship · REALITY"). */
    serves: string[];
    seen: SeenRow[];
  }
</script>

<script lang="ts">
  /**
   * The node page's Ways in tab (lib/waysWords.ts): how members reach the node.
   *
   * Lead with delivery, then the address list and selected address. The
   * country diagram stays available under the list, open for a ?seen= link.
   * ?address= selects a row, ?edge= opens its full details, and ?test= opens
   * a standalone app test. A go-live run can ask for several tests together.
   *
   * Props:
   *   slug: string | null                   the node's fronting (null: not fronted)
   *   node: { name, country }               the node's box in the diagram
   *   direct: DirectWay | null              the node's own address (null: not known here)
   *   enrolled?: { stage } | null           the enrolled node behind it
   *   runHref?: (runId) => string           where a run's progress opens
   *   protectHref?: (server, node) => string   where Continue setup opens
   *   edgeHref?: (edgeId) => string         an address's full sheet
   *   onFront?: () => void                  Front this node (absent: not offered)
   *   onCheckNode?: () => void              Check now on the node's own address
   *   nodeChecking?: boolean
   */
  import { tick } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Check from '@lucide/svelte/icons/check';
  import { cn } from '@client/lib/utils';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Switch } from '@client/components/ui/switch';
  import * as Dialog from '@client/components/ui/dialog';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { router } from '@client/stores/router.svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { countryName } from '@client/lib/countries';
  import {
    codeExplain,
    codeLabel,
    restorePhaseWords,
    SKIP_DIRECT,
    skipDirectHeldWords,
    skipDirectOffered,
  } from '@client/lib/edgeCodes';
  import {
    attentionQuery,
    clientCheckEdge,
    clientCheckStatusQuery,
    deleteEdge,
    deleteRelay,
    edgeConfigQuery,
    edgeCountriesQuery,
    providersQuery,
    fetchRelayEdgePick,
    invalidateCountries,
    invalidateRelay,
    relayEdgesQuery,
    relayListenersQuery,
    relayLookupQuery,
    relayProvidersQuery,
    relayRotationsQuery,
    reprotectRelay,
    requestCountryCheck,
    requireRelayEdges,
    resolveEdgeOperator,
    resumeAutoReplace,
    retrySetupRun,
    setRelayEdgePick,
    skipRestoreDirect,
    unpublishEdge,
    updateRelay,
  } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import type { EdgeAdmin, EdgePickView } from '@shared/contracts/edges';
  import AdminListState from '../../AdminListState.svelte';
  import ActionConfirm from '../../edges/relay/ActionConfirm.svelte';
  import ReplaceDialog from '../../edges/relay/ReplaceDialog.svelte';
  import NodeLocationsCard from '../../edges/relay/NodeLocationsCard.svelte';
  import ImportFrontDialog from '../../edges/relay/ImportFrontDialog.svelte';
  import { ENTRY_IDS } from '../../edges/settings/fields';
  import { patchSearch, tabPatch, type AdvancedPart } from '../lib/nodeSections';
  import { waysDelivery } from '../lib/waysDelivery';
  import { runAttentionCall } from '../../edges/lib/attentionCalls';
  import { attentionCallDeps } from '../../edges/lib/attentionCallDeps';
  import { edgeCountryLines } from '../../edges/lib/countryChecks';
  import { anyCountryCheckPending } from '../../edges/lib/countryCheckRequests';
  import { assertEdgeOk, edgeErrorMessage } from '../../edges/lib/edgeErrors';
  import { providerLabel, transportName } from '../../edges/lib/format';
  import { edgesPaths } from '../../edges/lib/routes';
  import { countryLine, statusOf } from '../../edges/lib/statusWords';
  import { CONFIRM_FIT, DIALOG_FIT } from '../../edges/lib/dialogLayout';
  import EndpointTestCard from '../../edges/simple/EndpointTestCard.svelte';
  import NodeProvidersCard from '../../edges/simple/NodeProvidersCard.svelte';
  import AddLocationDialog from '../../edges/simple/AddLocationDialog.svelte';
  import LanesCard from '../../edges/simple/LanesCard.svelte';
  import PausedCard from '../../edges/simple/PausedCard.svelte';
  import SpareDialog from '../../edges/simple/SpareDialog.svelte';
  import MoreText from '../../edges/components/MoreText.svelte';
  import ConfirmDialog from '../../edges/components/ConfirmDialog.svelte';
  import { accountText, addressText, testedWord } from '../../edges/simple/addressWords';
  import { clientCheckLine, clientCheckToast } from '../../edges/simple/clientCheckWords';
  import { endNowWords, retiringWords } from '../../edges/simple/drainWords';
  import { SPREAD_CARD, SPREAD_CONFIRM, spreadMovesWords } from '../../edges/simple/spreadWords';
  import {
    heldSpareWords,
    nodeAutomationWords,
    spareInUseWords,
    upkeepAddsMissing,
    type SpareSlot,
  } from '../../edges/simple/runWords';
  import Card from '../ui/Card.svelte';
  import KvRow from '../ui/KvRow.svelte';
  import { alertFor, observeAlerts, useAcknowledgments } from '../lib/acknowledgments.svelte';
  import { edgeAlert } from '../lib/alerts';
  import Acknowledge from '../ui/Acknowledge.svelte';
  import Acknowledged from '../ui/Acknowledged.svelte';
  import ProblemRow from '../ui/ProblemRow.svelte';
  import WaysDiagram from './WaysDiagram.svelte';
  import AddressPanel, { type PanelActions, type PanelWay } from './AddressPanel.svelte';
  import AddressTable, { type AddressTableRow } from './AddressTable.svelte';
  import {
    countriesOf,
    drawnAddresses,
    shownAddresses,
    fillSeen,
    testedLine,
    orderEntries,
    replacingEdgeIds,
    seenRows,
    sinceWords,
    stateLine,
    wayKind,
    wayState,
    WAYS_WORDS,
    wayTitle,
    type WayEntry,
  } from '../lib/waysWords';

  interface Props {
    slug: string | null;
    node: { name: string; country: string | null };
    direct?: DirectWay | null;
    enrolled?: { stage: string } | null;
    runHref?: (runId: string) => string;
    protectHref?: (server: string, node: string) => string;
    edgeHref?: (edgeId: string) => string;
    onFront?: () => void;
    onCheckNode?: () => void;
    nodeChecking?: boolean;
  }
  let {
    slug,
    node,
    direct = null,
    enrolled = null,
    runHref,
    protectHref,
    edgeHref,
    onFront,
    onCheckNode,
    nodeChecking = false,
  }: Props = $props();

  const runLink = (id: string): string => (runHref ? runHref(id) : edgesPaths.home({ run: id }));
  const uid = $props.id();
  const qc = useQueryClient();

  // --- reads
  const relayQ = relayLookupQuery(() => slug);
  const relay = $derived(slug ? (relayQ.data ?? null) : null);
  const attention = attentionQuery();
  const ref = {
    slug: () => slug,
    id: () => relay?.id ?? null,
    rotating: () =>
      (!!relay && originBusy(relay)) ||
      (!!slug && !!statusOf(attention.data?.origins, slug)?.runId),
  };
  const listenersQ = relayListenersQuery(ref);
  const edgesQ = relayEdgesQuery(ref);
  const setQ = relayProvidersQuery(ref);
  const rotationsQ = relayRotationsQuery(ref);
  const config = edgeConfigQuery();
  // Provider accounts, for bringing in an address the operator already runs.
  const providersQ = providersQuery();
  const countriesQ = edgeCountriesQuery({ busy: (d) => anyCountryCheckPending(d) });
  const clientCheckStatus = clientCheckStatusQuery();
  const actionParam = searchParam('wayAction');
  // "Add a location" may start on one account (and location): the account page's "Use on a node".
  const wayAccountParam = searchParam('wayAccount');
  const wayLocationParam = searchParam('wayLocation');
  function openAddLocation() {
    locationsOpen = false;
    actionParam.value = 'location';
  }
  const testParam = searchParam('test');
  const renderingHref = edgesPaths.settings({ field: 'render.enabled' });
  const advancedHref = (part: AdvancedPart) =>
    patchSearch(router.pathname, router.search, { ...tabPatch('advanced'), part });
  const transportHref = $derived(
    patchSearch(router.pathname, router.search, tabPatch('transports')),
  );
  const addressParam = searchParam('address');
  const seenParam = searchParam('seen');

  const listeners = $derived((listenersQ.data?.listeners ?? []).filter((l) => !l.retired));
  const edges = $derived((edgesQ.data ?? []).filter((e) => e.status !== 'destroyed'));
  const published = $derived(edges.filter((e) => e.publication === 'published'));
  // Every address of a transport still served: in use, spares, then retiring.
  const shownEdges = $derived(shownAddresses(edges, new Set(listeners.map((l) => l.id))));
  const replacing = $derived(replacingEdgeIds(rotationsQ.data ?? []));

  // --- what each address is
  const places = $derived.by(() => {
    const m = new Map<string, { label: string; account: string }>();
    for (const p of [...(setQ.data?.picks ?? []), ...(setQ.data?.outside ?? [])])
      m.set(p.locationId, { label: p.label, account: accountText(p.accountName, p.provider) });
    return m;
  });
  const listenerOf = (e: EdgeAdmin) => listeners.find((l) => l.id === e.listenerId) ?? null;
  const transportOf = (e: EdgeAdmin): string | null => {
    const l = listenerOf(e);
    if (!l) return null;
    const port = e.listeners[0]?.edgePort;
    return e.layer === 'l7'
      ? `${transportName(l)} · via CDN`
      : `${transportName(l)}${port ? ` · tcp/${port}` : ''}`;
  };
  const now = $derived(
    Math.max(Date.now(), countriesQ.dataUpdatedAt || 0, edgesQ.dataUpdatedAt || 0),
  );
  // Every country the node is checked from: each way in lists all of them ("Not checked yet").
  const countries = $derived(
    countriesOf(
      countriesQ.data?.countries ?? [],
      (direct?.seen ?? []).map((s) => s.country),
    ),
  );
  const seenOf = (e: EdgeAdmin): SeenRow[] =>
    fillSeen(
      seenRows(
        edgeCountryLines(countriesQ.data, e.id).map((line) => ({
          words: countryLine(line, now),
          round: line.row?.lastRound ?? null,
        })),
      ),
      countries,
    );
  const entryOf = (e: EdgeAdmin): WayEntry => ({
    id: e.id,
    kind: 'address',
    title: wayTitle(
      wayKind(e.layer),
      e.locationId ? (places.get(e.locationId)?.label ?? null) : null,
    ),
    address: addressText(e),
    state: wayState(e, replacing),
    seen: seenOf(e),
  });
  const addressEntries = $derived(shownEdges.map(entryOf));
  // The node's own address is a way in when members reach it, or when nothing fronts the node.
  const showDirect = $derived(!!direct && (direct.serves.length > 0 || !slug));
  const directEntry = $derived<WayEntry | null>(
    showDirect && direct
      ? {
          id: 'direct',
          kind: 'direct',
          title: WAYS_WORDS.direct,
          address: direct.address ?? 'Not known',
          state: null,
          seen: fillSeen(direct.seen, countries),
        }
      : null,
  );
  // The diagram draws what members use: the node's own address and the addresses in use
  // (the spares too while none is in use yet). Every address is in the table.
  // Its count is the tab's number too (waysInCount).
  const diagramEntries = $derived(
    orderEntries([...(directEntry ? [directEntry] : []), ...drawnAddresses(addressEntries)]),
  );
  const tableRows = $derived<AddressTableRow[]>(
    orderEntries(addressEntries).map((entry) => {
      const e = shownEdges.find((x) => x.id === entry.id)!;
      return { entry, since: sinceWords(entry.state!, e, now) };
    }),
  );
  const seen = $derived(
    seenParam.value && countries.includes(seenParam.value) ? seenParam.value : null,
  );
  let routesOpen = $state(false);
  $effect(() => {
    if (seen) routesOpen = true;
  });
  const selectedId = $derived.by(() => {
    const want = addressParam.value;
    if (want && (want === directEntry?.id || shownEdges.some((e) => e.id === want))) return want;
    return !slug && directEntry ? 'direct' : null;
  });
  let panel: HTMLDivElement | undefined = $state();
  function select(id: string) {
    addressParam.value = id;
    void tick().then(() => {
      panel?.focus({ preventScroll: true });
      panel?.scrollIntoView?.({ block: 'nearest' });
    });
  }

  // --- automatic replacement: held, paused for some countries, refused by the CDN
  const holds = $derived(relay?.autoReplaceHolds ?? []);
  const nameOfListener = (listenerId: string) => {
    const l = listeners.find((x) => x.id === listenerId);
    return l ? transportName(l) : 'A transport';
  };
  const wholeHolds = $derived(holds.filter((h) => h.countries === null));
  const freshLines = $derived(
    holds
      .filter(
        (h) => h.countries !== null && h.code !== 'cdn_refused' && h.code !== 'transport_blocked',
      )
      .map((h) => {
        const until = h.until ? ` until ${new Date(h.until).toLocaleString()}` : '';
        return `${nameOfListener(h.listenerId)}: paused in ${(h.countries ?? []).join(', ')}${until}.`;
      }),
  );
  const refusedLines = $derived(
    holds
      .filter((h) => h.code === 'cdn_refused')
      .map((h) => `${nameOfListener(h.listenerId)}: refused in ${(h.countries ?? []).join(', ')}.`),
  );
  const blockedLines = $derived(
    holds
      .filter((h) => h.code === 'transport_blocked')
      .map((h) => {
        const waits = h.until !== null && Date.parse(h.until) > Date.now();
        const next = waits
          ? `A new address is tried after ${new Date(h.until!).toLocaleString()}.`
          : 'A new address is being tried.';
        return `${nameOfListener(h.listenerId)}: blocked in ${(h.countries ?? []).join(', ')}. ${next}`;
      }),
  );
  // Keep the full scope of Resume visible, even for a partly acknowledged group.
  // Where the feeds agree, share the exact occurrence with Overview.
  const prefs = useAcknowledgments();
  const source = $derived('ways:' + relay?.id);
  const alerts = $derived.by(() => {
    const items = attention.data?.items ?? [];
    const restore = relay?.restore;
    const restoring = items.find(
      (i) =>
        i.kind === 'restore_in_progress' &&
        i.relayId === relay?.id &&
        i.since === restore?.startedAt &&
        i.code === restore?.lastError &&
        i.facts.purpose === restore?.purpose &&
        i.facts.phase === restore?.phase &&
        i.facts.attempt === restore?.attempt,
    );
    const groups = {
      restore: restore
        ? [
            restoring
              ? edgeAlert(restoring)
              : alertFor(source, restore, 'Removing fronting', restorePhaseWords(restore.phase)),
          ]
        : [],
      held: [] as ReturnType<typeof edgeAlert>[],
      fresh: [] as ReturnType<typeof edgeAlert>[],
      refused: [] as ReturnType<typeof edgeAlert>[],
      blocked: [] as ReturnType<typeof edgeAlert>[],
    };
    // Two providers may refuse the same listener simultaneously. The relay
    // read omits the provider, so pair each occurrence at most once.
    const used = new Set<string>();
    for (const h of holds) {
      const group =
        h.code === 'cdn_refused'
          ? 'refused'
          : h.code === 'transport_blocked'
            ? 'blocked'
            : h.countries === null
              ? 'held'
              : 'fresh';
      const kind =
        group === 'refused'
          ? 'cdn_refused'
          : group === 'blocked'
            ? 'transport_blocked'
            : group === 'held'
              ? 'auto_replace_held'
              : 'fresh_name_blocked';
      const id = `${kind}:${relay?.id}:${h.listenerId}`;
      const item = items.find(
        (i) =>
          (i.id === id || i.id.startsWith(id + ':')) &&
          !used.has(i.id) &&
          i.since === h.at &&
          i.code === h.code &&
          JSON.stringify(i.facts.countries ?? []) === JSON.stringify(h.countries ?? []),
      );
      if (item) used.add(item.id);
      const alert = item
        ? edgeAlert(item)
        : alertFor(source, h, codeLabel(kind), nameOfListener(h.listenerId));
      if (!groups[group].some((a) => a.id === alert.id)) groups[group].push(alert);
    }
    return groups;
  });
  const allAlerts = $derived(Object.values(alerts).flat());
  observeAlerts(
    () => source,
    () => (relay && !relayQ.isError ? allAlerts : null),
  );
  const pending = (group: keyof typeof alerts) =>
    alerts[group].filter((item) => !prefs().has(item));
  const acknowledged = $derived(allAlerts.filter((item) => prefs().has(item)));
  let resumeBusy = $state(false);
  async function resume(scope?: 'fresh') {
    if (!relay) return;
    resumeBusy = true;
    try {
      await resumeAutoReplace(relay.id, scope ? { scope } : {});
      toast.success('Automatic replacement resumed.');
      invalidateRelay(qc, relay.slug);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      resumeBusy = false;
    }
  }

  // --- the node's one status, what runs on it
  const status = $derived(slug ? statusOf(attention.data?.origins, slug) : null);
  const inventoryError = $derived(!!slug && (listenersQ.isError || edgesQ.isError));
  const manual = $derived(relay?.origin.kind === 'manual');
  const delivery = $derived(
    waysDelivery({
      fronting: !!slug,
      manual,
      status: attention.isError ? null : status,
      direct: !!direct?.serves.length,
      staged: !!enrolled && enrolled.stage !== 'live',
      published: inventoryError ? null : published.length,
      rendering: config.isError ? undefined : config.data?.config.render.enabled,
    }),
  );
  const deliveryNote = $derived.by(() => {
    if (delivery.action === 'plan') return 'Send updated settings to clients by hand.';
    if (delivery.action === 'retry') return 'Member delivery could not be confirmed.';
    if (delivery.reviewRenderingNext || delivery.action === 'render')
      return 'Members cannot download new configurations until rendering is on.';
    if (status?.delivery?.kind === 'direct')
      return 'Subscriptions will not include it until go-live.';
    if (status?.delivery?.kind === 'serving')
      return 'Members can receive the change on their next successful refresh.';
    return 'Members can receive the change once delivery is available.';
  });
  const runId = $derived(status?.runId ?? null);
  const failedRunId = $derived(status?.failedRunId ?? null);
  const busy = $derived(!!relay?.activeRotationId || !!runId);
  const autoWords = $derived(
    config.data && relay
      ? nodeAutomationWords(config.data.config, { ...relay, runLive: !!runId })
      : null,
  );
  const slotOf = (edgeId: string): SpareSlot | null =>
    setQ.data
      ? {
          takesSlot: setQ.data.spares.find((x) => x.edgeId === edgeId)?.takesSlot ?? null,
          missing: setQ.data.missing,
          held: setQ.data.pool?.held,
        }
      : null;
  const upkeepAdds = $derived(
    !!config.data && !!relay && upkeepAddsMissing(config.data.config, relay),
  );
  const name = $derived(
    relay
      ? (relay.label ?? (relay.origin.kind === 'panel-node' ? relay.origin.nodeName : relay.slug))
      : node.name,
  );
  const canFrontAgain = $derived(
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
  const frontAgainFirst = $derived(canFrontAgain && enrolled?.stage !== 'live');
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

  // --- put a spare in use: the server's publish item names the spare that passes the checks
  const putInUse = $derived(
    slug
      ? (attention.data?.items.find(
          (i) =>
            i.kind === 'pool_below_desired' &&
            (i.action === 'publish' || i.code === 'pool_reserved') &&
            i.relaySlug === slug &&
            i.edgeId,
        ) ?? null)
      : null,
  );
  const putInUseHeld = $derived(
    !attention.isError &&
      !!putInUse &&
      (putInUse.code === 'pool_reserved' || slotOf(putInUse.edgeId!)?.takesSlot === false),
  );
  const poolSpare = $derived(
    shownEdges.find(
      (e) => e.id === putInUse?.edgeId && e.publication === 'unpublished' && e.status === 'active',
    ),
  );
  const testSpare = $derived(
    shownEdges.find(
      (e) =>
        e.publication === 'unpublished' &&
        e.status === 'active' &&
        slotOf(e.id)?.takesSlot !== false &&
        testedWord(e, false)?.needsTest,
    ),
  );
  const canPublish = $derived(
    !attention.isError &&
      !!poolSpare &&
      putInUse?.action === 'publish' &&
      !putInUseHeld &&
      !testedWord(poolSpare, false)?.needsTest,
  );
  const canEdit = $derived(
    !!relay && !busy && !relay.restore && !relay.deleting && !relay.quarantine && !inventoryError,
  );
  let testRunId = $state<string | null>(null);
  const canGoLive = $derived(
    canEdit &&
      !failedRunId &&
      !attention.isError &&
      status?.delivery?.kind === 'direct' &&
      relay?.bindingDeferred &&
      relay.enabled &&
      published.length > 0 &&
      !testRunId,
  );
  const poolNeeded = $derived(
    delivery.action === 'pool' || (status?.delivery?.kind === 'direct' && !published.length),
  );

  let testTrigger: HTMLElement | null = null;
  function startTest(id: string) {
    testTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    testParam.value = id;
    showTest();
  }
  const publishDeps = attentionCallDeps(qc);
  let reviewSpare = $state<string | null>(null);
  function closeSpareReview() {
    reviewSpare = null;
  }

  // --- dialogs
  type Replacing = { kind: 'rotate' | 'burn'; edge: EdgeAdmin; spareEdgeId?: string };
  let replacingDlg = $state<Replacing | null>(null);
  // A held spare's transport with several addresses in use: which one it replaces.
  let choosing = $state<{ candidates: EdgeAdmin[]; spareEdgeId: string } | null>(null);
  /** Replace an address in use of a held spare's transport, starting on that spare. */
  function replaceFor(spare: EdgeAdmin) {
    const candidates = published.filter((e) => e.listenerId === spare.listenerId);
    if (candidates.length === 1)
      replacingDlg = { kind: 'rotate', edge: candidates[0]!, spareEdgeId: spare.id };
    else if (candidates.length > 1) choosing = { candidates, spareEdgeId: spare.id };
  }
  let confirm = $state<{
    title: string;
    body: string;
    label: string;
    danger?: boolean;
    run: () => Promise<void>;
  } | null>(null);

  let renewing = $state<{ edgeId: string; listenerId: string; listenerKey: string } | null>(null);
  let removeOpen = $state(false);
  let skipDirectOpen = $state(false);
  let againOpen = $state(false);
  let locationsOpen = $state(false);

  let lanesOpen = $state(false);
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
  const canEndDrains = $derived(
    !!relay && !relay.deleting && !relay.restore && !relay.quarantine && !relay.activeRotationId,
  );

  // --- the test card
  let deliveryHeading = $state<HTMLHeadingElement>();
  let testPanel = $state<HTMLDivElement>();
  let pendingTests = $state<string[]>([]);
  const testEdgeIds = $derived(
    pendingTests.length ? pendingTests : testParam.value ? [testParam.value] : [],
  );
  function showTest() {
    void tick().then(() => {
      testPanel?.focus({ preventScroll: true });
      testPanel?.scrollIntoView?.({ block: 'start' });
    });
  }
  function closeTest() {
    testTrigger = null;
    pendingTests = [];
    testParam.value = null;
    testRunId = null;
  }
  function dismissTest() {
    const trigger = testTrigger;
    closeTest();
    void tick().then(() => {
      const target =
        trigger?.isConnected && trigger !== document.body ? trigger : (panel ?? deliveryHeading);
      target?.focus();
    });
  }
  /** "Doesn't work" outside a run: replace the address in use, or renew the spare. */
  function doesNotWork(edgeId: string) {
    const edge = edges.find((e) => e.id === edgeId);
    if (!edge) return;
    closeTest();
    if (edge.publication === 'published') {
      replacingDlg = { kind: 'burn', edge };
      return;
    }
    const listenerKey = listenerOf(edge)?.listenerKey;
    if (listenerKey) renewing = { edgeId, listenerId: edge.listenerId, listenerKey };
  }

  let autoBusy = $state(false);
  async function setAuto(next: boolean) {
    if (!relay) return;
    autoBusy = true;
    try {
      assertEdgeOk(await updateRelay(relay.id, { autoRotate: next }));
      invalidateRelay(qc, relay.slug);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      autoBusy = false;
    }
  }
  let goLiveBusy = $state(false);
  let goLiveError = $state<string | null>(null);
  let stoppedRun = $state<string | null>(null);
  async function goLive() {
    if (!relay || !canGoLive || goLiveBusy) return;
    actionParam.value = null;
    goLiveBusy = true;
    goLiveError = null;
    stoppedRun = null;
    try {
      const res = await requireRelayEdges(relay.id);
      if (res.pending.length > 0) {
        pendingTests = res.pending.map((p) => p.edgeId);
        testRunId = res.runId;
        showTest();
      } else {
        toast.success('Going live.');
        router.navigate(runLink(res.runId));
      }
      invalidateRelay(qc, relay.slug);
    } catch (e) {
      goLiveError = edgeErrorMessage(e);
    } finally {
      goLiveBusy = false;
    }
  }
  let checkingId = $state<string | null>(null);
  async function checkAddress(edgeId: string) {
    checkingId = edgeId;
    try {
      await requestCountryCheck(edgeId);
      toast.success(WAYS_WORDS.checking);
      invalidateCountries(qc);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    } finally {
      checkingId = null;
    }
  }

  async function appCheck(edgeId: string) {
    try {
      const t = clientCheckToast(await clientCheckEdge(edgeId));
      toast[t.tone](t.title, { description: t.body });
      if (slug) invalidateRelay(qc, slug);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
    }
  }

  // --- the open way in
  const openEdge = $derived(
    selectedId && selectedId !== 'direct'
      ? (shownEdges.find((e) => e.id === selectedId) ?? null)
      : null,
  );
  const panelWay = $derived.by<PanelWay | null>(() => {
    if (selectedId === 'direct' && direct)
      return {
        kind: 'direct',
        address: direct.address,
        serves: direct.serves,
        seen: fillSeen(direct.seen, countries),
      };
    const e = openEdge;
    if (!e) return null;
    const entry = addressEntries.find((x) => x.id === e.id)!;
    const state = entry.state!;
    const retiring = state === 'retiring';
    const place = e.locationId ? places.get(e.locationId) : undefined;
    // A spare of its transport takes over only once tested (the server's
    // standbyEligible): only a tested one is promised as ready.
    const spares =
      state === 'in_use' || state === 'replacing'
        ? shownEdges.filter(
            (x) =>
              x.listenerId === e.listenerId &&
              x.publication === 'unpublished' &&
              x.status === 'active',
          )
        : [];
    const readySpare = spares.find(
      (x) => x.verification.current && !testedWord(x, false)?.needsTest,
    );
    const awaitingTest = spares.find((x) => testedWord(x, false)?.needsTest);
    const spareLine = readySpare
      ? WAYS_WORDS.spareReady(addressText(readySpare))
      : awaitingTest
        ? WAYS_WORDS.spareUntested(addressText(awaitingTest))
        : null;
    return {
      kind: 'address',
      edge: e,
      state,
      stateLine: stateLine(state, e, now),
      provider: place?.account ?? (e.provider ? providerLabel(e.provider) : null),
      serves: transportOf(e),
      tested: testedLine(e, retiring, now),
      appCheck: retiring ? null : clientCheckLine(e.clientCheck),
      only:
        e.audience.length > 0
          ? `Limited to ${e.audience.map((c) => countryName(c, 'en')).join(', ')}`
          : null,
      lane:
        relay?.lanes && state !== 'spare' && !retiring
          ? e.lane === 'trusted'
            ? 'Trusted'
            : 'Open'
          : null,
      seen: entry.seen,
      spareReady: spareLine,
    };
  });
  const panelActions = $derived.by<PanelActions>(() => {
    if (selectedId === 'direct')
      // Front this node sits in the Ways in card's head: never twice.
      return { check: onCheckNode, checking: nodeChecking };
    const e = openEdge;
    if (!e || !relay) return {};
    const state = wayState(e, replacing);
    const a = addressText(e);
    const base: PanelActions = {
      detailsHref: edgeHref?.(e.id),
      check: () => void checkAddress(e.id),
      checking: checkingId === e.id,
      appCheck:
        clientCheckStatus.data?.configured === true && e.layer !== 'l7'
          ? () => void appCheck(e.id)
          : undefined,
    };
    if (state === 'in_use' || state === 'replacing')
      return {
        ...base,
        replace:
          state === 'in_use' ? () => (replacingDlg = { kind: 'rotate', edge: e }) : undefined,
        replaceNow: () => (replacingDlg = { kind: 'burn', edge: e }),
        retire: () =>
          (confirm = {
            title: `Retire ${a}?`,
            body: manual
              ? `Update clients by hand before retiring this address on ${name}. FCP deletes it after the retirement period. Clients still using it will lose service.`
              : `It leaves new configurations for ${name} immediately. FCP deletes it after the retirement period. Clients still using it then lose service. ${published.length === 1 ? 'This is the last published address. Members may lose service until you publish another.' : deliveryNote}`,
            label: 'Retire',
            danger: true,
            run: async () => {
              assertEdgeOk(await unpublishEdge(e.id, false));
              toast.success(`Retiring ${a}. FCP deletes it after the retirement period.`);
              invalidateRelay(qc, relay.slug);
            },
          }),
        takeOut: () =>
          (confirm = {
            title: `Take ${a} out of use?`,
            body: `It leaves the published addresses for ${name} and stays billable as a spare. ${deliveryNote}`,
            label: 'Take out of use',
            run: async () => {
              assertEdgeOk(await unpublishEdge(e.id, true));
              toast.success(`${a} is a spare now.`);
              invalidateRelay(qc, relay.slug);
            },
          }),
      };
    if (state === 'spare') {
      const t = testedWord(e, false);
      return {
        ...base,
        putInUse:
          putInUse?.edgeId === e.id &&
          canEdit &&
          (canPublish || (putInUseHeld && published.some((x) => x.listenerId === e.listenerId)))
            ? () => (reviewSpare = e.id)
            : undefined,
        test: t?.needsTest ? () => startTest(e.id) : undefined,
        deleteNow: {
          label: 'Delete',
          run: () =>
            (confirm = {
              title: `Delete ${a}?`,
              body: manual
                ? 'Check that no client still uses this address before deleting it at the provider.'
                : 'FCP deletes it at your provider. New configurations do not include this spare.',
              label: 'Delete',
              danger: true,
              run: async () => {
                assertEdgeOk(await deleteEdge(e.id));
                toast.success(`Deleting ${a}.`);
                invalidateRelay(qc, relay.slug);
              },
            }),
        },
      };
    }
    // Retiring
    const r = retiringWords(e, now);
    const end = endNowWords(e, a, now);
    return {
      detailsHref: base.detailsHref,
      keep:
        canEndDrains && r.canKeep
          ? () =>
              (confirm = {
                title: `Keep ${a} as a spare?`,
                body: `It stops retiring and waits as a spare that can go in use again later. Members are not given it, and your provider keeps billing for it.${(() => {
                  const note = config.data
                    ? spareInUseWords(config.data.config, relay, slotOf(e.id))
                    : null;
                  return note ? ` ${note}` : '';
                })()}`,
                label: 'Keep as a spare',
                run: async () => {
                  assertEdgeOk(await resolveEdgeOperator(e.id, 'reactivate'));
                  toast.success(`${a} is a spare again.`);
                  invalidateRelay(qc, relay.slug);
                },
              })
          : undefined,
      deleteNow:
        canEndDrains && r.canDelete
          ? {
              label: end.label,
              run: () =>
                (confirm = {
                  title: end.title,
                  body: end.body,
                  label: end.label,
                  danger: true,
                  run: async () => {
                    assertEdgeOk(await deleteEdge(e.id));
                    toast.success(end.done);
                    invalidateRelay(qc, relay.slug);
                  },
                }),
            }
          : undefined,
    };
  });

  // --- the settings rows
  const pickNames = $derived((setQ.data?.picks ?? []).map((p) => p.label));
  const trustedLine = $derived(
    relay?.edgePick === 'hrw1'
      ? relay.lanes
        ? `On: ${relay.lanes.open} open, ${relay.lanes.trusted} trusted per transport.`
        : 'Off. All published addresses are open.'
      : 'Members who share an address move together when it is replaced.',
  );
  // Subscribe to each pending flag before the dependent reads start.
  const loading = $derived(
    !!slug && [relayQ.isPending, listenersQ.isPending, edgesQ.isPending].some(Boolean),
  );
</script>

<div class="space-y-4" data-testid="node-ways">
  {#if slug && relayQ.error && !relay}
    <AdminListState error={relayQ.error} onRetry={() => void relayQ.refetch()} />
  {:else if loading}
    <Skeleton class="h-[360px] w-full rounded-xl" />
  {:else}
    <section
      aria-labelledby={uid + '-delivery'}
      class={cn(
        'space-y-2 rounded-xl border p-3.5 text-sm sm:p-4 [overflow-wrap:anywhere]',
        delivery.tone === 'danger'
          ? 'border-red-300/80 bg-red-50 dark:border-red-400/40 dark:bg-red-950/30'
          : delivery.tone === 'warning'
            ? 'border-warning/40 bg-warning-soft'
            : 'bg-well',
      )}
    >
      <h2
        bind:this={deliveryHeading}
        tabindex="-1"
        id={uid + '-delivery'}
        class={cn(
          'text-[17px] font-bold leading-snug',
          delivery.tone === 'danger' && 'text-red-800 dark:text-red-300',
        )}
      >
        {delivery.headline}
      </h2>
      <p>{delivery.detail}</p>
      {#if runId}
        <Button size="sm" href={runLink(runId)}>Open the current run</Button>
      {:else if failedRunId}
        <p>The last run stopped. Check the failed step before trying again.</p>
        <Button size="sm" href={runLink(failedRunId)}>Review failed run</Button>
      {:else if delivery.action === 'retry'}
        <Button
          size="sm"
          variant="outline"
          disabled={attention.isFetching}
          onclick={() => {
            void attention.refetch();
            void edgesQ.refetch();
          }}
        >
          Check delivery again
        </Button>
      {:else if delivery.action === 'transports'}
        <Button size="sm" href={transportHref}>Open Transports</Button>
      {:else if !slug}
        {#if onFront}<Button size="sm" variant="outline" onclick={onFront}>
            {WAYS_WORDS.frontThis}
          </Button>{/if}
      {:else if delivery.action === 'plan'}
        <Button size="sm" variant="outline" href={advancedHref('apps')}>
          View connection plan
        </Button>
      {:else if delivery.action === 'enable'}
        <Button size="sm" href={advancedHref('identity')}>Review node settings</Button>
      {:else if delivery.action === 'bindings'}
        <Button size="sm" href={edgesPaths.settings({ field: ENTRY_IDS.deliveryPlaces })}>
          Review delivery requirements
        </Button>
      {:else if delivery.action === 'render'}
        <Button size="sm" href={renderingHref}>Review rendering</Button>
      {:else if delivery.action === 'apps'}
        <Button size="sm" href={advancedHref('apps')}>Review what apps receive</Button>
      {:else if canEdit}
        {#if delivery.reviewRenderingNext}
          <ol class="list-decimal space-y-1 ps-5">
            <li>Publish a tested address.</li>
            <li>
              Turn on subscription rendering. <a
                class="text-primary font-semibold hover:underline"
                href={renderingHref}
              >
                Review rendering
              </a>
            </li>
          </ol>
        {/if}
        {#if frontAgainFirst}
          <Button size="sm" onclick={() => (againOpen = true)}>Front again</Button>
        {:else if continueSetup}
          <Button size="sm" href={continueSetup}>Continue setup</Button>
        {:else if poolNeeded}
          {#if !listeners.length}
            <Button size="sm" href={advancedHref('transports')}>Review transports</Button>
          {:else if canPublish && poolSpare}
            <p>
              {poolSpare.verification.current ? 'Tested spare' : 'Eligible spare'}
              <b>{addressText(poolSpare)}</b> can fill this slot.
            </p>
            <Button size="sm" onclick={() => (reviewSpare = poolSpare!.id)}>Review spare</Button>
          {:else if testSpare}
            <p>Test {addressText(testSpare)} before publishing it.</p>
            <Button size="sm" onclick={() => startTest(testSpare!.id)}>Test spare</Button>
          {:else}
            <p>
              {putInUseHeld ? 'The open slot is reserved for another location. ' : ''}Review the
              provider cost before adding an address.
            </p>
            <Button size="sm" onclick={() => (actionParam.value = 'add')}>Review cost</Button>
          {/if}
        {:else if canGoLive}
          <Button size="sm" onclick={() => (actionParam.value = 'live')}>Review go-live</Button>
        {/if}
      {/if}
    </section>

    {#if relay && (relay.restore || wholeHolds.length > 0 || blockedLines.length > 0 || freshLines.length > 0 || refusedLines.length > 0)}
      <Card label={acknowledged.length === allAlerts.length ? 'Alerts' : 'Action needed'} level={3}>
        {#if relay.restore && pending('restore').length}
          <ProblemRow
            severity={skipDirectOffered(relay.restore) ? 'warning' : 'info'}
            title="Removing fronting"
            fact={`${restorePhaseWords(relay.restore.phase)}.`}
            open={skipDirectOffered(relay.restore)}
            body={skipDirectOffered(relay.restore) || prefs().key ? skipBody : undefined}
          />
        {/if}
        {#if pending('held').length}
          <ProblemRow
            severity="critical"
            title="Automatic replacement is held"
            subject={wholeHolds.map((h) => nameOfListener(h.listenerId)).join(', ') || null}
            body={heldBody}
          />
        {/if}
        {#if pending('blocked').length}
          <ProblemRow
            severity="warning"
            title={codeLabel('transport_blocked')}
            count={blockedLines.length}
            fact={blockedLines.length === 1 ? blockedLines[0] : null}
            body={blockedBody}
          />
        {/if}
        {#if pending('fresh').length}
          <ProblemRow
            severity="warning"
            title={codeLabel('fresh_name_blocked')}
            count={freshLines.length}
            fact={freshLines.length === 1 ? freshLines[0] : null}
            body={freshBody}
          />
        {/if}
        {#if pending('refused').length}
          <ProblemRow
            severity="info"
            title={codeLabel('cdn_refused')}
            count={refusedLines.length}
            fact={refusedLines.length === 1 ? refusedLines[0] : null}
            body={refusedBody}
          />
        {/if}
        <Acknowledged items={acknowledged} />
      </Card>
    {/if}

    {#if relay?.quarantine}
      <PausedCard {relay} />
    {/if}

    {#if goLiveError}
      <p role="alert" class="bg-warning-soft rounded-lg p-3 text-sm">
        Couldn’t confirm go-live. {goLiveError}
        {#if stoppedRun}
          <Button variant="link" href={runLink(stoppedRun)}>Open run</Button>
        {/if}
      </p>
    {/if}

    {#if relay && testEdgeIds.length > 0}
      {#key testEdgeIds.join(',')}
        <div
          bind:this={testPanel}
          tabindex="-1"
          class="scroll-mt-3 rounded-xl focus-visible:ring-2 focus-visible:ring-ring"
        >
          <EndpointTestCard
            edgeIds={testEdgeIds}
            runId={testRunId}
            nameOf={(key) => {
              const l = listeners.find((x) => x.listenerKey === key);
              return l ? transportName(l) : null;
            }}
            onClose={dismissTest}
            onRetried={(id) => {
              closeTest();
              router.navigate(runLink(id));
            }}
            onDoesNotWork={doesNotWork}
            onAllDone={() => {
              const run = testRunId;
              closeTest();
              invalidateRelay(qc, relay.slug);
              if (run)
                void retrySetupRun(run, {})
                  .then(() => {
                    toast.success('Going live.');
                    router.navigate(runLink(run));
                  })
                  .catch((e) => {
                    goLiveError = edgeErrorMessage(e);
                    stoppedRun = run;
                  });
            }}
          />
        </div>
      {/key}
    {/if}

    {#if slug && (listenersQ.isError || edgesQ.isError)}
      <AdminListState
        error={listenersQ.error ?? edgesQ.error}
        onRetry={() => void (listenersQ.isError ? listenersQ.refetch() : edgesQ.refetch())}
      />
    {:else}
      {#if relay}
        <AddressTable
          rows={tableRows}
          selected={selectedId}
          inventory={delivery.inventory}
          onSelect={(id) => {
            if (id === selectedId) addressParam.value = null;
            else select(id);
          }}
          panel={details}
        >
          {#if config.data?.config.clientCheck.enabled && published.length === 1}
            <p class="text-muted-foreground m-0 px-4 py-2.5 text-xs">
              Only one address is published. If it is blocked, members may have to wait for a
              replacement.
            </p>
          {/if}
        </AddressTable>
      {/if}
      {#if panelWay?.kind === 'direct'}{@render details()}{/if}
      {#if relay}
        <details class="bg-well group overflow-hidden rounded-xl border">
          <summary
            class="hover:bg-accent/40 flex cursor-pointer list-none items-center justify-between gap-2 px-4 py-3 text-sm focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring [&::-webkit-details-marker]:hidden"
          >
            <span>
              <b class="block font-semibold">Address settings</b>
              <span class="text-muted-foreground text-[13px]">
                {relay.origin.kind === 'panel-node'
                  ? 'Locations and automatic replacements'
                  : 'Automatic replacements and trusted addresses'}
              </span>
            </span>
            <ChevronDown
              class="size-4 shrink-0 -rotate-90 group-open:rotate-0"
              aria-hidden="true"
            />
          </summary>
          <KvRow
            label={WAYS_WORDS.auto}
            hint={autoWords ? [autoWords.line, autoWords.spares].filter(Boolean).join(' ') : null}
          >
            {#snippet right()}
              <Switch
                id={`${uid}-auto`}
                aria-label={WAYS_WORDS.auto}
                checked={relay.autoRotate}
                disabled={autoBusy}
                onCheckedChange={(v) => void setAuto(v)}
              />
            {/snippet}
          </KvRow>
          {#if relay.origin.kind === 'panel-node'}
            <KvRow label={WAYS_WORDS.locations} keyWidth="25%">
              <span class="text-muted-foreground">
                {pickNames.length > 0 ? pickNames.join(', ') : 'Any trusted location'}
                {#if relay.poolFollowsLocations}· targets {relay.wantedPublished} published{/if}
              </span>
              {#snippet right()}
                <Button
                  size="sm"
                  variant="ghost"
                  class="h-7"
                  disabled={busy}
                  onclick={() => (locationsOpen = true)}
                >
                  {WAYS_WORDS.change}
                </Button>
              {/snippet}
            </KvRow>
          {/if}
          <KvRow label={WAYS_WORDS.trusted} keyWidth="25%">
            <span class="text-muted-foreground [overflow-wrap:anywhere]">{trustedLine}</span>
            {#snippet right()}
              {#if relay.edgePick === 'hrw1'}
                <Button size="sm" variant="ghost" class="h-7" onclick={() => (lanesOpen = true)}>
                  {WAYS_WORDS.change}
                </Button>
              {:else}
                <Button
                  size="sm"
                  variant="ghost"
                  class="h-7"
                  disabled={busy}
                  onclick={() => (spreadOpen = true)}
                >
                  {SPREAD_CARD.action}
                </Button>
              {/if}
            {/snippet}
          </KvRow>
        </details>
      {/if}
      {@render routes()}
      {#if relay}
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-x-4">
            {#if relay.origin.kind === 'panel-node'}
              <Button variant="link" class="px-0" disabled={busy} onclick={openAddLocation}>
                {WAYS_WORDS.addLocation}
              </Button>
            {/if}
            <Button
              variant="link"
              class="px-0"
              disabled={busy}
              onclick={() => (actionParam.value = 'add')}
            >
              {WAYS_WORDS.add}
            </Button>
          </div>
          <DropdownMenu.Root>
            <DropdownMenu.Trigger>
              {#snippet child({ props })}
                <Button
                  {...props}
                  size="sm"
                  variant="ghost"
                  class="min-h-11"
                  aria-label="More for the ways in"
                >
                  More <Ellipsis aria-hidden="true" />
                </Button>
              {/snippet}
            </DropdownMenu.Trigger>
            <DropdownMenu.Content align="end" class="w-60">
              <DropdownMenu.Item
                disabled={relay.deleting}
                onSelect={() => (actionParam.value = 'import')}
              >
                {WAYS_WORDS.importExisting}
              </DropdownMenu.Item>
              {#if relay.origin.kind === 'panel-node'}
                <DropdownMenu.Item onSelect={() => (locationsOpen = true)}>
                  Add or remove a location
                </DropdownMenu.Item>
              {/if}
              {#if canFrontAgain}
                <DropdownMenu.Item onSelect={() => (againOpen = true)}>
                  Front again
                </DropdownMenu.Item>
              {/if}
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
    {/if}
  {/if}
</div>

{#snippet details()}
  {#if panelWay}
    <div
      bind:this={panel}
      tabindex="-1"
      class="min-w-0 scroll-mt-4 rounded-xl focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
    >
      <AddressPanel way={panelWay} actions={panelActions} {busy} />
    </div>
  {/if}
{/snippet}

{#snippet skipBody()}
  {#if relay?.restore && skipDirectOffered(relay.restore)}
    <p class="m-0"><MoreText text={skipDirectHeldWords(relay.restore.lastError)} /></p>
    <div class="mt-2">
      <Button size="sm" variant="outline" onclick={() => (skipDirectOpen = true)}>
        {SKIP_DIRECT.button}
      </Button>
    </div>
  {/if}
  <Acknowledge items={pending('restore')} />
{/snippet}
{#snippet heldBody()}
  <p class="m-0">{codeExplain('auto_replace_held')}</p>
  <div class="mt-2">
    <Button size="sm" disabled={resumeBusy} onclick={() => void resume()}>Resume</Button>
  </div>
  <Acknowledge items={pending('held')} />
{/snippet}
{#snippet blockedBody()}
  <p class="m-0">{codeExplain('transport_blocked')}</p>
  {#if blockedLines.length > 1}
    <ul class="list-disc ps-5">
      {#each blockedLines as line (line)}<li>{line}</li>{/each}
    </ul>
  {/if}
  <Acknowledge items={pending('blocked')} />
{/snippet}
{#snippet freshBody()}
  <p class="m-0">{codeExplain('fresh_name_blocked')}</p>
  {#if freshLines.length > 1}
    <ul class="list-disc ps-5">
      {#each freshLines as line (line)}<li>{line}</li>{/each}
    </ul>
  {/if}
  <div class="mt-2">
    <Button size="sm" variant="outline" disabled={resumeBusy} onclick={() => void resume('fresh')}>
      Resume now
    </Button>
  </div>
  <Acknowledge items={pending('fresh')} />
{/snippet}
{#snippet refusedBody()}
  <p class="m-0">{codeExplain('cdn_refused')}</p>
  {#if refusedLines.length > 1}
    <ul class="list-disc ps-5">
      {#each refusedLines as line}<li>{line}</li>{/each}
    </ul>
  {/if}
  <Acknowledge items={pending('refused')} />
{/snippet}

{#if relay}
  {#if replacingDlg}
    <ReplaceDialog
      open={true}
      brief
      {deliveryNote}
      kind={replacingDlg.kind}
      spareEdgeId={replacingDlg.spareEdgeId ?? null}
      {relay}
      {edges}
      edge={replacingDlg.edge}
      onClose={() => (replacingDlg = null)}
      onStarted={() => {
        toast.success('Replacement started.');
        replacingDlg = null;
      }}
    />
  {/if}
  {#if choosing}
    {@const ch = choosing}
    <AlertDialog.Root
      open
      onOpenChange={(open) => {
        if (!open) choosing = null;
      }}
    >
      <AlertDialog.Content class={CONFIRM_FIT}>
        <AlertDialog.Header>
          <AlertDialog.Title>Which address?</AlertDialog.Title>
          <AlertDialog.Description>
            Choose the address the spare will replace. You’ll review the switch before it starts.
          </AlertDialog.Description>
        </AlertDialog.Header>
        <div class="touch-44 flex min-h-0 flex-col gap-2 overflow-y-auto">
          {#each ch.candidates as e (e.id)}
            <Button
              variant="outline"
              class="h-auto min-h-9 whitespace-normal break-all"
              size="sm"
              onclick={() => {
                // Read before clearing: `ch` follows `choosing`.
                const spareEdgeId = ch.spareEdgeId;
                choosing = null;
                replacingDlg = { kind: 'rotate', edge: e, spareEdgeId };
              }}
            >
              {addressText(e)}
            </Button>
          {/each}
        </div>
        <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
      </AlertDialog.Content>
    </AlertDialog.Root>
  {/if}
  {#if confirm}
    {@const c = confirm}
    <ActionConfirm
      open={true}
      title={c.title}
      body={c.body}
      confirmLabel={c.label}
      danger={c.danger}
      onClose={() => (confirm = null)}
      run={c.run}
    />
  {/if}
  <SpareDialog
    bind:open={
      () => actionParam.value === 'add' && !busy && !inventoryError && !loading,
      (open) => (actionParam.value = open ? 'add' : null)
    }
    {relay}
    listeners={listeners.map((l) => ({ id: l.id, listenerKey: l.listenerKey }))}
  />
  {#if canGoLive}
    <ConfirmDialog
      bind:open={
        () => actionParam.value === 'live', (open) => (actionParam.value = open ? 'live' : null)
      }
      title={`Go live on ${name}?`}
      body="After the required tests and checks pass, subscriptions will use provider addresses. Existing clients switch when they refresh."
      confirmLabel="Go live"
      confirmDisabled={goLiveBusy || !canGoLive}
      onConfirm={goLive}
    >
      <div class="space-y-2 [overflow-wrap:anywhere]">
        {#each published as e (e.id)}
          <p><b>{addressText(e)}</b> · {testedWord(e, false)?.word ?? 'No app test required'}</p>
        {/each}
        <p>Uses existing addresses. No new provider allocation.</p>
        {#if !config.data?.config.render.enabled || config.isError}
          <p class="bg-warning-soft rounded-lg p-3">
            {config.isError || !config.data
              ? 'Rendering status unknown.'
              : 'Subscription rendering is off.'} Going live turns it on for all enabled nodes.
          </p>
        {/if}
      </div>
    </ConfirmDialog>
  {/if}
  {#if reviewSpare && putInUse?.edgeId === reviewSpare && canEdit && putInUseHeld}
    {@const spare = edges.find((x) => x.id === putInUse.edgeId)}
    <ActionConfirm
      open={true}
      onClose={closeSpareReview}
      title={`${spare ? addressText(spare) : 'This address'} stays a spare`}
      body={heldSpareWords(slotOf(putInUse.edgeId!) ?? { missing: [] })}
      confirmLabel="Replace address"
      disabled={busy || !spare || !published.some((e) => e.listenerId === spare.listenerId)}
      run={async () => {
        if (spare) replaceFor(spare);
      }}
    />
  {:else if reviewSpare && putInUse?.edgeId === reviewSpare && canEdit && poolSpare && canPublish}
    {@const item = putInUse}
    <ActionConfirm
      open={true}
      onClose={closeSpareReview}
      title={`Publish ${addressText(poolSpare)} on ${name}?`}
      body={deliveryNote}
      disabled={busy}
      confirmLabel="Publish address"
      run={() => runAttentionCall(item, publishDeps)}
    >
      <p>
        Existing spare · {testedWord(poolSpare, false)?.word ?? 'No app test required'}. No new
        provider charge or allocation.
      </p>
    </ActionConfirm>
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
      invalidateRelay(qc, relay.slug);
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
      invalidateRelay(qc, relay.slug);
      router.navigate(runLink(res.runId));
    }}
  />
  <ActionConfirm
    bind:open={removeOpen}
    title={`Remove fronting from ${name}?`}
    body="Members get the node's own address back at their next refresh, which exposes it again. FCP restores the backend step by step, then deletes the addresses at the provider."
    typed={relay.slug}
    confirmLabel="Remove fronting"
    danger
    run={async () => {
      assertEdgeOk(await deleteRelay(relay.id, 'restore-direct'));
      toast.success('Removing fronting. This page shows each step.');
      invalidateRelay(qc, relay.slug);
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
      invalidateRelay(qc, relay.slug);
    }}
  />
  <ImportFrontDialog
    bind:open={
      () => actionParam.value === 'import' && !relay.deleting && !inventoryError && !loading,
      (open) => (actionParam.value = open ? 'import' : null)
    }
    {deliveryNote}
    {relay}
    {listeners}
    accounts={providersQ.data?.accounts ?? []}
    onImported={(edgeId) => {
      invalidateRelay(qc, relay.slug);
      select(edgeId);
    }}
  />
  {#if relay.origin.kind === 'panel-node'}
    <AddLocationDialog
      bind:open={
        () => actionParam.value === 'location' && !inventoryError && !loading,
        (open) => {
          if (open) actionParam.value = 'location';
        }
      }
      relay={{ id: relay.id, slug: relay.slug, name }}
      {busy}
      account={wayAccountParam.value || null}
      location={wayLocationParam.value || null}
      nameOf={(key) => {
        const l = listeners.find((x) => x.listenerKey === key);
        return l ? transportName(l) : key;
      }}
      onClose={() => setSearchParams({ wayAction: null, wayAccount: null, wayLocation: null })}
    />
  {/if}
  <Dialog.Root bind:open={locationsOpen}>
    <Dialog.Content class={`${DIALOG_FIT} sm:max-w-2xl`}>
      <Dialog.Header>
        <Dialog.Title>{WAYS_WORDS.locations}</Dialog.Title>
        <Dialog.Description>
          Where this node's addresses come from. Adding a location makes its addresses; removing one
          retires them.
        </Dialog.Description>
      </Dialog.Header>
      {#if locationsOpen}
        <div class="space-y-6">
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
            onRunStarted={(id) => {
              locationsOpen = false;
              router.navigate(runLink(id));
            }}
            onAdd={openAddLocation}
          />
          <NodeLocationsCard relay={{ id: relay.id, slug: relay.slug }} {busy} />
        </div>
      {/if}
    </Dialog.Content>
  </Dialog.Root>
  <Dialog.Root bind:open={lanesOpen}>
    <Dialog.Content class={`${DIALOG_FIT} sm:max-w-xl`}>
      <Dialog.Header>
        <Dialog.Title>{WAYS_WORDS.trusted}</Dialog.Title>
      </Dialog.Header>
      {#if lanesOpen}
        <LanesCard
          relay={{ id: relay.id, slug: relay.slug, lanes: relay.lanes }}
          {busy}
          promoteAfterDays={config.data?.config.trust.promoteAfterDays ?? 14}
          nameOf={(key) => {
            const l = listeners.find((x) => x.listenerKey === key);
            return l ? transportName(l) : key;
          }}
        />
      {/if}
    </Dialog.Content>
  </Dialog.Root>
{/if}

{#snippet routes()}
  {#if diagramEntries.length > 0}
    <details bind:open={routesOpen} class="bg-well group rounded-xl border">
      <summary
        class="hover:bg-accent/40 flex cursor-pointer list-none items-center justify-between rounded-xl px-4 py-3 text-sm font-semibold [&::-webkit-details-marker]:hidden"
      >
        Routes by country
        <ChevronDown class="size-4 shrink-0 -rotate-90 group-open:rotate-0" aria-hidden="true" />
      </summary>
      <div class="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-1.5 text-xs">
        <span class="text-muted-foreground">Select a route to see its address and checks.</span>
        {#if countries.length > 1}
          <DropdownMenu.Root>
            <DropdownMenu.Trigger>
              {#snippet child({ props })}
                <Button {...props} size="sm" variant="ghost" class="h-7 px-2 text-xs">
                  <span class="text-muted-foreground hidden sm:inline">
                    {WAYS_WORDS.seenFrom}
                  </span>
                  <b class="font-semibold">
                    {seen ? countryName(seen, 'en') : WAYS_WORDS.allCountries}
                  </b>
                  <ChevronDown aria-hidden="true" />
                </Button>
              {/snippet}
            </DropdownMenu.Trigger>
            <DropdownMenu.Content align="end" class="w-52">
              {#each [null, ...countries] as c (c ?? 'all')}
                <DropdownMenu.Item onSelect={() => (seenParam.value = c)}>
                  <Check class={cn('size-4', seen !== c && 'opacity-0')} aria-hidden="true" />
                  {c ? countryName(c, 'en') : WAYS_WORDS.allCountries}
                </DropdownMenu.Item>
              {/each}
            </DropdownMenu.Content>
          </DropdownMenu.Root>
        {/if}
      </div>
      <WaysDiagram
        entries={diagramEntries}
        {countries}
        selected={selectedId}
        {seen}
        {node}
        onSelect={select}
        onSeen={(c) => (seenParam.value = c)}
      />
    </details>
  {:else if slug && listeners.length === 0}
    <p class="text-muted-foreground text-sm">{WAYS_WORDS.noTransport}</p>
  {/if}
{/snippet}
