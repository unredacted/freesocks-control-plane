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
   * - Ways in: the diagram (WaysDiagram), countries on top, every way in under
   *   them, the node at the bottom, a line coloured by what each country sees.
   *   "Seen from" in its head picks one country (`?seen=`). Its head also holds
   *   the node's one main step when there is one (Go live, Front again,
   *   Continue setup) and a ⋯ menu (Add an address, Bring in an address you
   *   already run (ImportFrontDialog), locations, Front again, Remove fronting).
   * - The open way in (`?address=`, AddressPanel): its facts, each country,
   *   and Replace / Check now / Retire (or what a spare or a retiring address
   *   offers). "All details" opens the address's full sheet (`?edge=`).
   * - Every address (AddressTable, Add an address in its head): one row and ONE state each, then the
   *   settings in a few rows: Replace automatically, Locations (Change opens
   *   adding, options and removing in one dialog), Trusted addresses.
   *
   * Above them, only while there is something to say: a run working on the
   * node, removing fronting (with Skip restoring direct when it is held there),
   * Paused for safety, what holds automatic replacement, and the test card
   * (`?test=<edgeId>`, or after Go live found untested addresses).
   *
   * A node that is not fronted draws its one direct path, with Front this node.
   * The node's status sentence is the page header's, never repeated here.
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
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { router } from '@client/stores/router.svelte';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { countryName } from '@client/lib/countries';
  import {
    ATTENTION_ACTION_LABELS,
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
  import { ATTENTION_ACTION_PLAN } from '../../edges/lib/attention';
  import { runAttentionCall } from '../../edges/lib/attentionCalls';
  import { attentionCallDeps } from '../../edges/lib/attentionCallDeps';
  import { edgeCountryLines } from '../../edges/lib/countryChecks';
  import { anyCountryCheckPending } from '../../edges/lib/countryCheckRequests';
  import { assertEdgeOk, edgeErrorMessage } from '../../edges/lib/edgeErrors';
  import { providerLabel, transportName } from '../../edges/lib/format';
  import { edgesPaths } from '../../edges/lib/routes';
  import { countryLine, oneAddressNote, statusOf } from '../../edges/lib/statusWords';
  import { DIALOG_FIT } from '../../edges/lib/dialogLayout';
  import EndpointTestCard from '../../edges/simple/EndpointTestCard.svelte';
  import NodeProvidersCard from '../../edges/simple/NodeProvidersCard.svelte';
  import LanesCard from '../../edges/simple/LanesCard.svelte';
  import PausedCard from '../../edges/simple/PausedCard.svelte';
  import SpareDialog from '../../edges/simple/SpareDialog.svelte';
  import MoreText from '../../edges/components/MoreText.svelte';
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
    stateForWords,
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
  const testParam = searchParam('test');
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
  const selectedId = $derived.by(() => {
    const want = addressParam.value;
    if (want && (want === directEntry?.id || shownEdges.some((e) => e.id === want))) return want;
    return (diagramEntries.find((x) => x.kind === 'address') ?? diagramEntries[0])?.id ?? null;
  });
  const select = (id: string) => (addressParam.value = id);

  // --- automatic replacement: held, paused for some countries, refused by the CDN
  const holds = $derived(relay?.autoReplaceHolds ?? []);
  const nameOfListener = (listenerId: string) => {
    const l = listeners.find((x) => x.id === listenerId);
    return l ? transportName(l) : 'A transport';
  };
  const wholeHolds = $derived(holds.filter((h) => h.countries === null));
  const freshLines = $derived(
    holds
      .filter((h) => h.countries !== null && h.code !== 'cdn_refused')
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
    !!putInUse &&
      (putInUse.code === 'pool_reserved' || slotOf(putInUse.edgeId!)?.takesSlot === false),
  );
  const PUBLISH = ATTENTION_ACTION_PLAN.publish.confirm;
  const publishDeps = attentionCallDeps(qc);
  let putInUseOpen = $state(false);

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
  let spareOpen = $state(false);
  let renewing = $state<{ edgeId: string; listenerId: string; listenerKey: string } | null>(null);
  let removeOpen = $state(false);
  let skipDirectOpen = $state(false);
  let againOpen = $state(false);
  let locationsOpen = $state(false);
  let importOpen = $state(false);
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
  let testEdgeIds = $state<string[]>([]);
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
      invalidateRelay(qc, relay.slug);
    } catch (e) {
      toast.error(edgeErrorMessage(e));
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
        given: direct.serves.length > 0 || !slug,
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
    const readySpare = spares.find((x) => testedWord(x, false)?.needsTest !== true);
    const spareLine = readySpare
      ? WAYS_WORDS.spareReady(addressText(readySpare))
      : spares[0]
        ? WAYS_WORDS.spareUntested(addressText(spares[0]))
        : null;
    return {
      kind: 'address',
      edge: e,
      title: entry.title,
      state,
      stateLine: stateForWords(state, sinceWords(state, e, now)),
      provider: place?.account ?? (e.provider ? providerLabel(e.provider) : null),
      serves: transportOf(e),
      tested: testedLine(e, retiring, now),
      appCheck: retiring ? null : clientCheckLine(e.clientCheck),
      only:
        e.audience.length > 0
          ? `Only to members in ${e.audience.map((c) => countryName(c, 'en')).join(', ')}`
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
            body: 'New members stop getting it at once. Members who have it keep working until their app refreshes, then FCP deletes it. If it is the last address in use, members on this node lose service until another is put in use.',
            label: 'Retire',
            danger: true,
            run: async () => {
              assertEdgeOk(await unpublishEdge(e.id, false));
              toast.success(`Retiring ${a}. FCP deletes it once members have moved.`);
              invalidateRelay(qc, relay.slug);
            },
          }),
        takeOut: () =>
          (confirm = {
            title: `Take ${a} out of use?`,
            body: 'New members stop getting it at once and it waits as a spare. Members who have it keep working until their app refreshes.',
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
        putInUse: putInUse?.edgeId === e.id && !busy ? () => (putInUseOpen = true) : undefined,
        test: t?.needsTest ? () => (testEdgeIds = [e.id]) : undefined,
        deleteNow: {
          label: 'Delete',
          run: () =>
            (confirm = {
              title: `Delete ${a}?`,
              body: 'FCP deletes it at your provider. Members are not given a spare, so nobody loses anything.',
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
        : 'Off. Every address in use is open.'
      : 'Members who share an address move together when it is replaced.',
  );
  const loading = $derived(
    !!slug && (relayQ.isPending || listenersQ.isPending || edgesQ.isPending),
  );
</script>

<div class="space-y-4" data-testid="node-ways">
  {#if slug && relayQ.error && !relay}
    <AdminListState error={relayQ.error} onRetry={() => void relayQ.refetch()} />
  {:else if loading}
    <Skeleton class="h-[360px] w-full rounded-xl" />
  {:else}
    {#if relay && (runId || failedRunId || relay.restore || wholeHolds.length > 0 || freshLines.length > 0 || refusedLines.length > 0)}
      <Card label="Action needed" level={3}>
        {#if runId}
          <ProblemRow
            severity="info"
            title="Something is running on this node"
            fact="Its progress opens in the run."
            href={runLink(runId)}
          />
        {:else if failedRunId}
          <ProblemRow
            severity="warning"
            title="The last run stopped"
            fact="Open it to see why and try again."
            href={runLink(failedRunId)}
          />
        {/if}
        {#if relay.restore}
          <ProblemRow
            severity={skipDirectOffered(relay.restore) ? 'warning' : 'info'}
            title="Removing fronting"
            fact={`${restorePhaseWords(relay.restore.phase)}.`}
            open={skipDirectOffered(relay.restore)}
            body={skipDirectOffered(relay.restore) ? skipBody : undefined}
          />
        {/if}
        {#if wholeHolds.length > 0}
          <ProblemRow
            severity="critical"
            title="Automatic replacement is held"
            subject={wholeHolds.map((h) => nameOfListener(h.listenerId)).join(', ') || null}
            body={heldBody}
          />
        {/if}
        {#if freshLines.length > 0}
          <ProblemRow
            severity="warning"
            title={codeLabel('fresh_name_blocked')}
            count={freshLines.length}
            fact={freshLines.length === 1 ? freshLines[0] : null}
            body={freshBody}
          />
        {/if}
        {#if refusedLines.length > 0}
          <ProblemRow
            severity="info"
            title={codeLabel('cdn_refused')}
            count={refusedLines.length}
            fact={refusedLines.length === 1 ? refusedLines[0] : null}
            body={refusedBody}
          />
        {/if}
      </Card>
    {/if}

    {#if relay?.quarantine}
      <PausedCard {relay} />
    {/if}

    {#if relay && testEdgeIds.length > 0}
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
          const run = testRunId;
          closeTest();
          invalidateRelay(qc, relay.slug);
          if (run)
            void retrySetupRun(run, {})
              .then(() => {
                toast.success('Going live.');
                router.navigate(runLink(run));
              })
              .catch((e) => toast.error(edgeErrorMessage(e)));
        }}
      />
    {/if}

    {#if slug && (listenersQ.isError || edgesQ.isError)}
      <AdminListState
        error={listenersQ.error ?? edgesQ.error}
        onRetry={() => void (listenersQ.isError ? listenersQ.refetch() : edgesQ.refetch())}
      />
    {:else}
      <div class="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(300px,360px)]">
        <Card label={WAYS_WORDS.head} count={diagramEntries.length} class="min-w-0">
          {#snippet right()}
            <div class="flex flex-wrap items-center justify-end gap-2">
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
              {#if !slug}
                {#if onFront}
                  <Button size="sm" class="h-7" onclick={onFront}>{WAYS_WORDS.frontThis}</Button>
                {/if}
              {:else if relay}
                {#if frontAgainFirst}
                  <Button size="sm" class="h-7" onclick={() => (againOpen = true)}>
                    Front again
                  </Button>
                {:else if relay.bindingDeferred && !runId && published.length > 0}
                  <Button size="sm" class="h-7" disabled={goLiveBusy} onclick={goLive}>
                    Go live
                  </Button>
                {:else if continueSetup}
                  <Button size="sm" class="h-7" onclick={() => router.navigate(continueSetup)}>
                    Continue setup
                  </Button>
                {/if}
                <DropdownMenu.Root>
                  <DropdownMenu.Trigger>
                    {#snippet child({ props })}
                      <Button
                        {...props}
                        size="icon"
                        variant="ghost"
                        class="size-7"
                        aria-label="More for the ways in"
                      >
                        <Ellipsis aria-hidden="true" />
                      </Button>
                    {/snippet}
                  </DropdownMenu.Trigger>
                  <DropdownMenu.Content align="end" class="w-60">
                    <DropdownMenu.Item disabled={busy} onSelect={() => (spareOpen = true)}>
                      {WAYS_WORDS.add}
                    </DropdownMenu.Item>
                    <DropdownMenu.Item
                      disabled={relay.deleting}
                      onSelect={() => (importOpen = true)}
                    >
                      {WAYS_WORDS.importExisting}
                    </DropdownMenu.Item>
                    {#if relay.origin.kind === 'panel-node'}
                      <DropdownMenu.Item onSelect={() => (locationsOpen = true)}>
                        Add or remove a location
                      </DropdownMenu.Item>
                    {/if}
                    {#if canFrontAgain && !frontAgainFirst}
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
              {/if}
            </div>
          {/snippet}
          {#if slug && listeners.length === 0}
            <p
              class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]"
            >
              {WAYS_WORDS.noTransport}
            </p>
          {:else if diagramEntries.length === 0}
            <p
              class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]"
            >
              {WAYS_WORDS.noAddress}
            </p>
          {:else}
            <div class="border-border/70 border-t pt-1">
              <WaysDiagram
                entries={diagramEntries}
                {countries}
                selected={selectedId}
                {seen}
                {node}
                onSelect={select}
                onSeen={(c) => (seenParam.value = c)}
              />
            </div>
          {/if}
        </Card>

        {#if panelWay}
          <AddressPanel way={panelWay} actions={panelActions} {busy} />
        {:else}
          <Card class="text-muted-foreground p-4 text-sm">{WAYS_WORDS.pickOne}</Card>
        {/if}
      </div>

      {#if relay}
        <AddressTable
          rows={tableRows}
          {countries}
          selected={selectedId}
          onSelect={select}
          right={addRight}
        >
          {#if config.data?.config.clientCheck.enabled && published.length === 1}
            <p
              class="text-muted-foreground border-border/70 m-0 border-t px-4 py-2.5 text-xs sm:px-[18px]"
            >
              <MoreText text={oneAddressNote(relay.wantedPublished)} />
            </p>
          {/if}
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
            <KvRow label={WAYS_WORDS.locations}>
              <span class="text-muted-foreground">
                {pickNames.length > 0 ? pickNames.join(', ') : 'Any trusted location'}
                {#if relay.poolFollowsLocations}· keeps {relay.wantedPublished} in use{/if}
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
          <KvRow label={WAYS_WORDS.trusted}>
            <span class="text-muted-foreground">{trustedLine}</span>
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
        </AddressTable>
      {/if}
    {/if}
  {/if}
</div>

{#snippet addRight()}
  <Button
    size="sm"
    variant="outline"
    class="h-7"
    disabled={busy}
    onclick={() => (spareOpen = true)}
  >
    {WAYS_WORDS.add}
  </Button>
{/snippet}
{#snippet skipBody()}
  {#if relay?.restore}
    <p class="m-0"><MoreText text={skipDirectHeldWords(relay.restore.lastError)} /></p>
    <div class="mt-2">
      <Button size="sm" variant="outline" onclick={() => (skipDirectOpen = true)}>
        {SKIP_DIRECT.button}
      </Button>
    </div>
  {/if}
{/snippet}
{#snippet heldBody()}
  <p class="m-0">{codeExplain('auto_replace_held')}</p>
  <div class="mt-2">
    <Button size="sm" disabled={resumeBusy} onclick={() => void resume()}>Resume</Button>
  </div>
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
{/snippet}
{#snippet refusedBody()}
  <p class="m-0">{codeExplain('cdn_refused')}</p>
  {#if refusedLines.length > 1}
    <ul class="list-disc ps-5">
      {#each refusedLines as line (line)}<li>{line}</li>{/each}
    </ul>
  {/if}
{/snippet}

{#if relay}
  {#if replacingDlg}
    <ReplaceDialog
      open={true}
      brief
      kind={replacingDlg.kind}
      spareEdgeId={replacingDlg.spareEdgeId ?? null}
      {relay}
      {edges}
      edge={replacingDlg.edge}
      onClose={() => (replacingDlg = null)}
      onStarted={() => {
        toast.success('Replacing the address. Members move over on their next refresh.');
        replacingDlg = null;
      }}
    />
  {/if}
  {#if choosing}
    {@const ch = choosing}
    <ActionConfirm
      open={true}
      title="Which address?"
      body="Several addresses of this transport are in use. Pick the one the spare replaces."
      confirmLabel="Choose"
      disabled
      run={async () => {}}
      onClose={() => (choosing = null)}
    >
      <div class="flex flex-col gap-2">
        {#each ch.candidates as e (e.id)}
          <Button
            variant="outline"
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
    </ActionConfirm>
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
    bind:open={spareOpen}
    {relay}
    listeners={listeners.map((l) => ({ id: l.id, listenerKey: l.listenerKey }))}
  />
  {#if putInUse && putInUseHeld}
    {@const spare = edges.find((x) => x.id === putInUse.edgeId)}
    <ActionConfirm
      bind:open={putInUseOpen}
      title={`${spare ? addressText(spare) : 'This address'} stays a spare`}
      body={heldSpareWords(slotOf(putInUse.edgeId!) ?? { missing: [] })}
      confirmLabel="Replace address"
      disabled={busy || !spare || !published.some((e) => e.listenerId === spare.listenerId)}
      run={async () => {
        if (spare) replaceFor(spare);
      }}
    />
  {:else if putInUse}
    {@const item = putInUse}
    <ActionConfirm
      bind:open={putInUseOpen}
      title={PUBLISH.title}
      body={PUBLISH.body}
      confirmLabel={ATTENTION_ACTION_LABELS.publish}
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
    bind:open={importOpen}
    {relay}
    {listeners}
    accounts={providersQ.data?.accounts ?? []}
    onImported={(edgeId) => {
      invalidateRelay(qc, relay.slug);
      select(edgeId);
    }}
  />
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
