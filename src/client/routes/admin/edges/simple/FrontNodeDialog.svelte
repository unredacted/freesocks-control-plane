<script lang="ts">
  /**
   * Front a node: a StepDialog in four steps (../../servers/lib/frontNodeWords.ts).
   *
   *   1. Node     a backend, then one of its nodes as cards (flag, name, people
   *               online; one pill: Fronted, Half set up or Offline, those greyed
   *               where they cannot be picked). Picking one fetches the plan and
   *               shows the transports that get an address. A node with more
   *               transports than one run fronts asks which ones (up to
   *               SETUP_RUN_MAX_LISTENERS) and plans those. A node FCP does not
   *               manage asks for its public IP address (the backend may list a
   *               private one, which no provider reaches, or a name, which no
   *               load balancer takes); the plan checks it and the run forwards
   *               there. Unsupported transports fold under "Not supported yet".
   *   2. Where    every place the plan judged, as one list of cards with the ones
   *               that fit first ("Fits best", "Fits", "Not trusted yet"); each
   *               with three hints: how each checked country sees that place (a
   *               flag and a dot each, and a short verdict), what one address
   *               there costs a month, and how full it is (a load meter). Picks
   *               are a set (several places give members a backup); each change
   *               plans again and a box says what the picks make and cost. Places
   *               that cannot be used fold under "Can't be used yet" with the
   *               fix; the regions a key reaches that are no location yet
   *               (`RegionPicks`) and "Add a location" (`LocationPicker`) fold
   *               under "More places". "Add a provider account" opens
   *               ProviderAccountDialog on top; with no account at all that is
   *               the step's only button. One usable place is picked for you.
   *   3. Review   the node, its transports, where, the cost and the apps it
   *               works for, then every warning; Front this node (or the hide
   *               consent, or keep those members on the direct address).
   *   4. Run      ProtectProgress as the step (`runId`, which the URL keeps):
   *               closing keeps it going; a stopped run offers Try again and
   *               Open the node, and a run that needs you says what and how.
   *
   * Done steps keep a one-line summary in the rail. The node list is read
   * again from the backend once each time the dialog opens, and on "Read the
   * nodes again". A link that names the node (`server` = the backend's slug
   * or id, `node` = its node uuid) picks it for you, and one that names an
   * `account` picks that account's place on Where; when the list does not
   * have it yet the list is read again once.
   *
   * Inside Add a node (`frame`, ../../servers/lib/frontNodeWords.ts FrontFrame)
   * the rail is that flow's, with this flow's place as the note on its Fronts
   * step. The node it names is read (the only one listed, on its backend
   * only) and, when it can be fronted, Where opens at once; Back from there returns to Add a node, and a run that ended well
   * continues to its Done.
   *
   * Props:
   *   open: boolean
   *   runId: string | null              show that run (the Run step) instead of the questions
   *   server?: string | null            preselect this backend (slug or id; read once)
   *   node?: string | null              preselect this node uuid on it (read once)
   *   frame?: FrontFrame                another flow's rail around it (Add a node)
   *   onRunCreated: (runId: string) => void
   *   onClose: () => void
   */
  import { untrack } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Server from '@lucide/svelte/icons/server';
  import Building from '@lucide/svelte/icons/building-2';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import { Button } from '@client/components/ui/button';
  import * as Select from '@client/components/ui/select';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import { countryName } from '@client/lib/countries';
  import { adminBackendServersQuery } from '@client/lib/queries';
  import {
    createSetupRun,
    edgeCountriesQuery,
    edgeKeys,
    nodeCandidatesQuery,
    planSetupRun,
    providersQuery,
    refreshNodeCandidates,
    refreshProviderCatalog,
    templatesQuery,
  } from '@client/lib/edgesApi';
  import { adminModeName } from '@client/lib/connectionModeCopy';
  import { SETUP_ACCOUNT_REASON_COPY, inboundUnsupportedCopy } from '@client/lib/edgeCodes';
  import type { EdgeLayer, SetupPlanResponse, SetupRunAdmin } from '@shared/contracts/edges';
  import { ListenerSpec } from '@shared/contracts/edges';
  import { SETUP_RUN_MAX_LISTENERS, type SetupAccountReason } from '@shared/contracts/edgeCodes';
  import { realityRefusalWords } from '@client/lib/realityClientWords';
  import { router } from '@client/stores/router.svelte';
  import AdminListState from '../../AdminListState.svelte';
  import { serversPaths } from '../../servers/lib/routes';
  import { countryLabel } from '../../servers/lib/words';
  import {
    FRONT_WORDS as W,
    UNTRUSTED_LINE,
    candidateRows,
    costHint,
    costSummary,
    countryHint,
    fitChip,
    frontNote,
    frontSteps,
    loadHint,
    nodeSummary,
    placeKind,
    whereSummary,
    type Candidate,
    type CountryGrade,
    type FrontFrame,
    type FrontStep,
    type PlanAccountLike,
  } from '../../servers/lib/frontNodeWords';
  import AdvancedFold from '../../servers/ui/AdvancedFold.svelte';
  import Chip from '../../servers/ui/Chip.svelte';
  import EmptyState from '../../servers/ui/EmptyState.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import LoadMeter from '../../servers/ui/LoadMeter.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import StepDialog from '../../servers/ui/StepDialog.svelte';
  import CodeNote from '../components/CodeNote.svelte';
  import LocationPicker from '../forms/LocationPicker.svelte';
  import ProviderAccountDialog from '../forms/ProviderAccountDialog.svelte';
  import RegionPicks from '../forms/RegionPicks.svelte';
  import { hasLocations } from '../forms/providerFields';
  import { locationGrades, locationGroupKey } from '../lib/countryChecks';
  import { edgeErrorIssue, edgeErrorMessage } from '../lib/edgeErrors';
  import { gradeWords } from '../lib/statusWords';
  import { transportName } from '../lib/format';
  import { edgesPaths } from '../lib/routes';
  import { overrides, pickBase } from '../lib/options';
  import type { Params } from '../templates/params';
  import { costWords, totalWords } from '../lib/planWords';
  import PickOptions from './PickOptions.svelte';
  import AddressTestReview from '../providers/AddressTestReview.svelte';
  import { testTargets } from '../providers/addressTest';
  import ProtectProgress from './ProtectProgress.svelte';
  import { accountNames, planWords, setWords } from './runWords';

  interface Props {
    open: boolean;
    runId: string | null;
    server?: string | null;
    node?: string | null;
    /** A provider account whose place the Where step picks for you (Providers' "Test it"). */
    account?: string | null;
    frame?: FrontFrame;
    onRunCreated: (runId: string) => void;
    onClose: () => void;
  }
  let {
    open,
    runId,
    server = null,
    node = null,
    account = null,
    frame,
    onRunCreated,
    onClose,
  }: Props = $props();
  const presetAccount = untrack(() => account);
  const qc = useQueryClient();

  let shown = $state(true);
  $effect(() => {
    shown = open;
  });
  let step = $state<Exclude<FrontStep, 'run'>>('node');
  const current = $derived<FrontStep>(runId ? 'run' : step);
  let addingAccount = $state(false);

  // 1. Which node?
  const servers = adminBackendServersQuery();
  const panels = $derived((servers.data ?? []).filter((s) => s.config.type === 'remnawave'));
  // The node a link names, read once (the URL keeps it while the dialog is open).
  const preset = untrack(() => {
    // Setup keeps its selected node in the reach step's URL across nested dialogs.
    const setupNode =
      router.pathname === serversPaths.setup() && router.searchParams.get('backend') === server
        ? router.searchParams.get('node')
        : null;
    return { server: server ?? '', node: node ?? setupNode ?? '' };
  });
  let serverId = $state('');
  $effect(() => {
    if (serverId !== '') return;
    const named = preset.server
      ? panels.find((p) => p.slug === preset.server || p.id === preset.server)
      : undefined;
    if (named) serverId = named.id;
    else if (panels.length === 1) serverId = panels[0]!.id;
  });
  const serverSlug = $derived(panels.find((p) => p.id === serverId)?.slug ?? '');
  const candidates = nodeCandidatesQuery(() => serverId || null);
  const nodes = $derived(
    [...(candidates.data?.nodes ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
  );
  let nodeUuid = $state('');
  let plan = $state<SetupPlanResponse | null>(null);
  const pickedNode = $derived(nodes.find((n) => n.nodeUuid === nodeUuid) ?? null);
  // Inside Add a node the node is the one it enrolled: no other backend or node can be
  // picked, or the run (and its Done page) would be for a node that flow is not about.
  const listed = $derived(frame ? nodes.filter((n) => n.nodeUuid === preset.node) : nodes);

  // The list is a cache: Read again asks the backend (throttled server-side).
  const refresh = createMutation(() => ({
    mutationFn: (v: { id: string; manual: boolean }) => refreshNodeCandidates(v.id),
    onSuccess: (_r, v) => qc.invalidateQueries({ queryKey: edgeKeys.nodeCandidates(v.id) }),
    onError: (e, v) => {
      if (v.manual) toast.error(edgeErrorMessage(e));
    },
  }));

  // The list lags the backend: a node enrolled minutes ago reads "Offline"
  // until it is read again, so every opening reads it once (throttled server-side).
  let refreshedFor = $state<string | null>(null);
  $effect(() => {
    if (!open) {
      refreshedFor = null;
      return;
    }
    if (!serverId || runId || refreshedFor === serverId) return;
    refreshedFor = serverId;
    untrack(() => refresh.mutate({ id: serverId, manual: false }));
  });

  // Resolving the preset node: pick it, or say it is fronted already, or (after one
  // read) that the list does not have it. Any choice by hand ends it.
  let presetPending = $state(preset.node !== '');
  let presetRefreshed = false;
  let presetTaken = $state<{ name: string; relaySlug: string } | null>(null);
  let presetMissing = $state(false);
  $effect(() => {
    if (!presetPending || !serverId || !candidates.data || refresh.isPending) return;
    const found = candidates.data.nodes.find((n) => n.nodeUuid === preset.node);
    if (found) {
      presetPending = false;
      if (found.relaySlug === null || found.leftover) untrack(() => pickNode(found.nodeUuid));
      else presetTaken = { name: found.name, relaySlug: found.relaySlug };
    } else if (!presetRefreshed) {
      presetRefreshed = true;
      untrack(() => refresh.mutate({ id: serverId, manual: false }));
    } else {
      presetPending = false;
      presetMissing = true;
    }
  });
  function endPreset() {
    presetPending = false;
    presetTaken = null;
    presetMissing = false;
  }

  // The transports chosen on a node with more than one run takes (null: the
  // plan's own set). The create sends the same choice.
  let chosenKeys = $state<string[] | null>(null);
  // The public address given for a node FCP does not manage (null: none given),
  // and what the field holds before it is used.
  let originGiven = $state<string | null>(null);
  let originDraft = $state('');
  const planM = createMutation(() => ({
    mutationFn: (v: {
      uuid: string;
      keys: string[] | null;
      picks: string[];
      options: Record<string, Params>;
      origin: string | null;
    }) => planSetupRun(serverId, v.uuid, v.keys ?? undefined, v.picks, v.options, v.origin),
    onSuccess: (p, v) => {
      // A slower answer for a node, a choice or a set since moved away from is
      // dropped: the review and the run must never use another plan.
      if (
        p.nodeUuid !== nodeUuid ||
        p.backendServerId !== serverId ||
        v.keys !== chosenKeys ||
        v.origin !== originGiven ||
        // By value: `picks` reads back as Svelte's proxy of the array sent.
        v.picks.join(',') !== picks.join(',') ||
        // What would be sent now (an emptied pick or one no longer chosen drops out).
        JSON.stringify(v.options) !== JSON.stringify(optionsSent())
      )
        return;
      plan = p;
      if (p.activeRunId) onRunCreated(p.activeRunId);
    },
  }));
  const replan = () =>
    planM.mutate({
      uuid: nodeUuid,
      keys: chosenKeys,
      picks,
      options: optionsSent(),
      origin: originGiven,
    });
  function pickNode(uuid: string) {
    nodeUuid = uuid;
    plan = null;
    chosenKeys = null;
    choosingTransports = false;
    picks = [];
    pickOptions = {};
    autoPicked = false;
    originGiven = null;
    originDraft = '';
    planM.mutate({ uuid, keys: null, picks: [], options: {}, origin: null });
  }
  // A node FCP does not manage: where its new addresses forward to is asked
  // (the backend lists its management address, often a private one).
  const asksOrigin = $derived(
    originGiven !== null ||
      (plan !== null && (plan.originSource === 'panel' || plan.originSource === 'given')),
  );
  const originChanged = $derived(asksOrigin && (originDraft.trim() || null) !== originGiven);
  function useOrigin() {
    const next = originDraft.trim() || null;
    if (next === originGiven && plan) return;
    originGiven = next;
    plan = null;
    picks = [];
    autoPicked = false;
    replan();
  }
  const planIssue = $derived(planM.error ? edgeErrorIssue(planM.error) : null);
  // A transport in words: never its internal key.
  const inboundLine = (i: SetupPlanResponse['inbounds'][number]): string => {
    const parsed = ListenerSpec.safeParse(i.listenerSpec);
    return parsed.success ? transportName(parsed.data) : i.sourceTag;
  };
  const required = $derived(
    plan ? plan.inbounds.filter((i) => plan!.requiredListeners.includes(i.listenerKey)) : [],
  );
  // REALITY transports that refuse sing-box or Mihomo apps (a warning in the review).
  const refusing = $derived(required.filter((i) => !!i.refusesClients));
  const frontable = $derived(plan?.inbounds.filter((i) => i.frontable) ?? []);
  const notChosen = $derived(
    chosenKeys ? frontable.filter((i) => !plan!.requiredListeners.includes(i.listenerKey)) : [],
  );
  const unsupported = $derived(plan?.inbounds.filter((i) => !i.frontable) ?? []);

  // Too many transports: up to the run's limit are picked, then planned again.
  let picking = $state<string[]>([]);
  let choosingTransports = $state(false);
  $effect(() => {
    if (plan?.tooManyInbounds && chosenKeys === null && !choosingTransports) {
      picking = untrack(() =>
        frontable.slice(0, SETUP_RUN_MAX_LISTENERS).map((i) => i.listenerKey),
      );
      choosingTransports = true;
    }
  });
  function togglePick(key: string, on: boolean) {
    picking = on ? [...picking, key] : picking.filter((k) => k !== key);
  }
  function useChoice() {
    // Plan order, so the run's lines follow the backend's.
    chosenKeys = frontable.map((i) => i.listenerKey).filter((k) => picking.includes(k));
    choosingTransports = false;
    plan = null;
    replan();
  }
  function changeChoice() {
    picking = [...(chosenKeys ?? [])];
    choosingTransports = true;
  }

  // 2. Where: a set of locations (picks), in the order they were picked. Each
  // change plans again: the plan says what the set makes and costs.
  let picks = $state<string[]>([]);
  let autoPicked = false;
  // The provider options chosen for each pick (only what differs from what the
  // location builds with anyway); the plan checks them where they build.
  let pickOptions = $state<Record<string, Params>>({});
  const optionsSent = (): Record<string, Params> =>
    Object.fromEntries(
      Object.entries($state.snapshot(pickOptions)).filter(
        ([id, v]) => picks.includes(id) && Object.keys(v).length > 0,
      ),
    );
  const providersQ = providersQuery();
  const templatesQ = templatesQuery();
  // A query result notifies only on the fields read so far, and the Node step reads
  // none of these: read them now, or the Where step keeps the first (pending) answer.
  void [providersQ.data, templatesQ.data];
  /** The pick's account and location rows (for what it builds with, its price, how full it is). */
  const pickRows = (locationId: string) => {
    for (const a of providersQ.data?.accounts ?? []) {
      const l = a.locations.find((x) => x.id === locationId);
      if (l) return { account: a, location: l };
    }
    return null;
  };
  function optionsOf(provider: string, locationId: string) {
    const schema = providersQ.data?.optionSchemas[provider];
    const rows = pickRows(locationId);
    if (!schema || !rows) return null;
    const base = pickBase(
      schema,
      templatesQ.data?.schemas[provider]?.defaults ?? {},
      templatesQ.data?.templates ?? [],
      rows.account,
      rows.location,
    );
    return { fields: schema.fields, base };
  }
  function setPickOptions(locationId: string, base: Params, values: Params) {
    const schema = providersQ.data?.optionSchemas[pickRows(locationId)?.account.provider ?? ''];
    pickOptions = { ...pickOptions, [locationId]: overrides(values, base, schema?.fields ?? []) };
    replan();
  }
  let addingLocationFor = $state<string | null>(null);
  // How each place fares from the checked countries (read live while open).
  const countriesQ = edgeCountriesQuery({ enabled: () => open && !runId });
  void countriesQ.data;
  let now = $state(Date.now());
  $effect(() => {
    if (!open) return;
    const t = setInterval(() => (now = Date.now()), 30_000);
    return () => clearInterval(t);
  });
  // With the checks off, a place still shows what is on record for it: a
  // grade, or a mark (marks never expire).
  const gradesOf = (a: PlanAccountLike, placeKey: string): CountryGrade[] => {
    const cells = locationGrades(
      countriesQ.data,
      locationGroupKey({ provider: a.provider, placeKey, layer: a.layer }),
    );
    const any = countriesQ.data?.enabled || cells.some((c) => c.grade || c.mark);
    return any ? cells.map((c) => gradeWords(c, now)) : [];
  };
  const accounts = $derived(plan?.accounts ?? []);
  // The run as the Run step last saw it (ProtectProgress reports it).
  let runView = $state<{ run: SetupRunAdmin | null; busy: boolean }>({ run: null, busy: false });
  const run = $derived(runView.run?.id === runId ? runView.run : null);
  /** The one name source for accounts on every step, the Run step included. */
  const accountNameOf = $derived(
    accountNames(accounts.length > 0 ? accounts : (run?.plan.accounts ?? [])),
  );
  const rows = $derived(
    candidateRows(
      accounts,
      (id) => {
        const r = pickRows(id);
        if (!r) return null;
        return {
          country: r.location.memberPlace.country,
          cost: r.location.pricing?.cost ?? null,
          live: r.location.liveEdges,
          max: r.location.maxLiveEdges ?? r.account.maxLiveEdges,
        };
      },
      gradesOf,
    ),
  );
  const usable = $derived(rows.filter((r) => r.fit !== 'no'));
  const testing = $derived(providersQ.data?.accounts.find((a) => a.id === presetAccount));
  const testName = $derived(
    testing?.name ?? accounts.find((a) => a.id === presetAccount)?.name ?? 'the selected account',
  );
  const testLocations = $derived(usable.filter((r) => r.accountId === presetAccount));
  const unusable = $derived(rows.filter((r) => r.fit === 'no'));
  /** Accounts the plan judged with no location to offer: they show with their reason. */
  const bareAccounts = $derived(accounts.filter((a) => a.locations.length === 0));
  const compatibleAccounts = $derived(accounts.filter((a) => a.compatible));
  // A zone where the account's own certificate cannot be had is offered, never
  // picked for you: it goes only with another certificate chosen under Options.
  const offered = $derived(usable.filter((r) => !r.certificateRefusal).map((r) => r.locationId));
  function setPicks(next: string[]) {
    picks = next;
    planM.mutate({
      uuid: nodeUuid,
      keys: chosenKeys,
      picks: next,
      options: optionsSent(),
      origin: originGiven,
    });
  }
  function toggleLocation(id: string, on: boolean) {
    setPicks(on ? [...picks.filter((x) => x !== id), id] : picks.filter((x) => x !== id));
  }
  // Exactly one place can carry the node: it is the answer, picked for you.
  // Opened for an account ("Test it" on Providers): its place is picked, the
  // default one first, so the run makes the account's test address.
  $effect(() => {
    if (step !== 'where' || picks.length > 0 || autoPicked || !plan) return;
    const mine = presetAccount
      ? rows
          .filter((r) => r.accountId === presetAccount && offered.includes(r.locationId))
          .sort((x, y) => Number(y.isDefault) - Number(x.isDefault))
      : [];
    if (mine.length > 0) {
      autoPicked = true;
      untrack(() => setPicks([mine[0]!.locationId]));
      return;
    }
    if (!presetAccount && offered.length === 1) {
      autoPicked = true;
      untrack(() => setPicks([offered[0]!]));
    }
  });
  // The layers that carry at least one chosen transport: a pick of a set need
  // not carry them all, so a new account of either layer can be one of them.
  // A transport whose node did not answer its probe would be a CDN's once it
  // does (a WebSocket node's has no other layer).
  const neededLayers = $derived.by((): EdgeLayer[] | undefined => {
    if (required.length === 0) return undefined;
    return (['l4', 'l7'] as const).filter((l) =>
      required.some((i) => i.layers.includes(l) || (l === 'l7' && !!i.probeFailed)),
    );
  });
  // No country (Remnawave's "XX" included) is null: countryLabel reads flags.ts realCountry.
  const nodeCountry = $derived(countryLabel(pickedNode?.countryCode));
  /** Where an account's reason is fixed: its provider page, or nowhere (the transport). */
  function reasonLink(reason: string, id: string): string | null {
    switch (reason as SetupAccountReason) {
      case 'account_untested':
      case 'account_disabled':
      case 'account_capacity_reached':
      case 'account_budget_exhausted':
      case 'dns_zone_missing':
      case 'location_disabled':
      case 'location_capacity_reached':
      case 'location_only_for_some_countries':
      case 'project_unresolved':
      case 'size_not_multicloud':
      case 'account_spend_cap_reached':
        return edgesPaths.provider(id);
      case 'provider_mismatch':
        return plan?.existingRelay
          ? edgesPaths.relay(plan.existingRelay.slug, { tab: 'listeners' })
          : null;
      default:
        return null;
    }
  }
  const reasonLabel = (r: string): string =>
    (SETUP_ACCOUNT_REASON_COPY as Record<string, { label: string }>)[r]?.label ?? r;
  async function onAccountCreated(id: string) {
    addingAccount = false;
    // What the new key reaches is listed after its test: listed now (once), so
    // the plan offers its regions the first time it judges the account.
    try {
      await refreshProviderCatalog(id);
    } catch {
      // The plan still offers the account; its list can be refreshed there.
    }
    replan();
  }
  function onLocationCreated(id: string) {
    addingLocationFor = null;
    setPicks([...picks.filter((x) => x !== id), id]);
  }
  /** A transport in words, by its key. */
  const nameOf = (key: string): string => {
    const i = plan?.inbounds.find((x) => x.listenerKey === key);
    return i ? inboundLine(i) : key;
  };
  /** What the current picks make: the plan's answer for exactly these picks. */
  const set = $derived(
    plan?.set &&
      plan.set.picks.length === picks.length &&
      plan.set.picks.every((p, i) => p.locationId === picks[i])
      ? plan.set
      : null,
  );
  const setW = $derived(set ? setWords(set, nameOf, accountNameOf) : null);
  const targetsAccount = $derived(!presetAccount || (!!set && testTargets(set, presetAccount) > 0));
  const setReady = $derived(
    !!set &&
      targetsAccount &&
      set.uncovered.length === 0 &&
      !set.tooLarge &&
      set.problems.length === 0,
  );
  // What the picks cost a month, before anything is made (per pick, and the total).
  const costLines = $derived(
    (set?.cost?.lines ?? [])
      .filter((c) => c.count > 0)
      .map((c) => {
        const label = set?.picks.find((p) => p.locationId === c.locationId)?.label ?? '';
        const what = `${c.count} address${c.count === 1 ? '' : 'es'}${c.label ? ` on ${c.label}` : ''}`;
        const asOf =
          c.source === 'catalog' && c.catalogAsOf ? ` (list price as of ${c.catalogAsOf})` : '';
        return { id: c.locationId, text: `${label}: ${what}, ${costWords(c.cost)}${asOf}.` };
      }),
  );
  const costTotal = $derived(
    set?.cost
      ? (totalWords(set.cost.total) ??
          (presetAccount &&
          set.cost.lines.some((l) => l.count > 0) &&
          set.cost.lines.every((l) => !l.count || l.cost.monthly === 0)
            ? '0 per month'
            : null))
      : null,
  );
  const pickedRows = $derived(
    picks.map((id) => rows.find((r) => r.locationId === id)).filter((r): r is Candidate => !!r),
  );

  // 3. Review
  const words = $derived(
    plan && setW && set ? planWords(plan, setW.where, set.targets.length) : null,
  );
  const create = createMutation(() => ({
    mutationFn: (keepDirect: boolean) =>
      createSetupRun({
        backendServerId: plan!.backendServerId,
        nodeUuid: plan!.nodeUuid,
        picks,
        ...(Object.keys(optionsSent()).length > 0 ? { pickOptions: optionsSent() } : {}),
        planHash: plan!.planHash,
        approvedHideUuids: keepDirect ? [] : (words?.uncovered?.uuids ?? []),
        ...(keepDirect ? { keepDirect: true } : {}),
        ...(chosenKeys ? { listenerKeys: chosenKeys } : {}),
        ...(originGiven ? { originAddress: originGiven } : {}),
      }),
    onSuccess: (r) => {
      toast.success('Fronting the node.');
      onRunCreated(r.runId);
    },
  }));

  // 4. Run: the progress tells the footer what it is.
  let progress = $state<ReturnType<typeof ProtectProgress> | null>(null);
  const runLive = $derived(
    !!run && !['done', 'done_unbound', 'failed', 'cancelled'].includes(run.state),
  );

  const canContinue = $derived(
    step === 'node'
      ? plan !== null &&
          !plan.tooManyInbounds &&
          !choosingTransports &&
          plan.requiredListeners.length > 0 &&
          !plan.originDeleting &&
          !plan.directMode &&
          !plan.originPrivate &&
          !planM.isError &&
          !originChanged
      : step === 'where'
        ? setReady && !planM.isPending && !planM.isError
        : false,
  );
  // Inside Add a node the node is already known: once its plan says it can be
  // fronted, Where opens. Anything the plan finds wrong stays on Node.
  let framedAdvance = $state(untrack(() => !!frame && preset.node !== ''));
  $effect(() => {
    if (!framedAdvance || step !== 'node') return;
    if (presetTaken || presetMissing) framedAdvance = false;
    else if (plan && canContinue) {
      framedAdvance = false;
      step = 'where';
    } else if (plan && !planM.isPending) framedAdvance = false;
  });
  function next() {
    if (step === 'node') step = 'where';
    else if (step === 'where') step = 'review';
  }
  function back() {
    addingLocationFor = null;
    create.reset();
    if (step === 'review') step = 'where';
    else if (frame) frame.onBackOut();
    else if (step === 'where') step = 'node';
  }
  const finished = $derived(run?.state === 'done' || run?.state === 'done_unbound');
  function close() {
    shown = false;
    onClose();
  }

  // --- the rail
  const nodeName = $derived(run?.nodeName ?? plan?.nodeName ?? pickedNode?.name ?? null);
  const steps = $derived(
    frontSteps(
      run
        ? {
            node: run.nodeName,
            where: whereSummary(
              run.picks.map((p) => ({
                accountName: accountNameOf(p.accountId, p.accountName),
                label: p.label ?? '',
              })),
            ),
          }
        : {
            node: nodeName ? nodeSummary(nodeName, required.map(inboundLine)) : null,
            where: whereSummary(
              pickedRows.map((r) => ({
                accountName: accountNameOf(r.accountId, r.accountName),
                label: r.label,
              })),
            ),
            review: set?.cost ? costSummary(set.cost.total) : null,
          },
    ),
  );
  const heading = $derived.by(() => {
    if (current === 'run') {
      const name = run?.nodeName ?? 'the node';
      if (run?.state === 'done') return W.run.headingDone(name);
      if (run?.state === 'done_unbound') return 'Addresses ready to go live';
      if (run?.state === 'needs_you') return 'Fronting paused';
      if (run?.state === 'failed' || run?.state === 'cancelled') return W.run.headingStopped(name);
      return W.run.heading(name);
    }
    if (presetAccount && current === 'review') return 'Review the address test';
    if (current === 'node') return W.node.heading;
    if (current === 'where') return accounts.length ? W.where.heading : 'Connect a provider';
    return W.review.heading;
  });
  const paused = $derived(run?.state === 'needs_you');
  const lead = $derived.by(() => {
    if (current === 'run') return runLive && !paused ? W.run.lead : null;
    if (presetAccount) {
      if (current === 'node')
        return `Choose a node to test ${testName}. You’ll review costs before creating a real provider address.`;
      if (current === 'where')
        return `Choose a location for ${testName}. Each additional address may cost extra.`;
      return 'Confirming starts a real fronting run. Billing can begin as soon as the provider creates an address, even if the test fails.';
    }
    if (current === 'node') return W.node.lead;
    if (current === 'where') return usable.length ? W.where.lead : null;
    return 'FCP creates the addresses now and checks them before go-live. Your provider may start billing immediately.';
  });
  const memberChange = $derived.by(() => {
    if (plan?.enrolled) return 'Members can use the new addresses after approval and go-live.';
    if (plan?.frontHosts.length) return W.review.builtByHand(plan.frontHosts.length);
    if (plan?.emptyNode) return 'The new addresses become available at go-live.';
    return 'Members keep the direct address until go-live. Their next refresh then picks up the new addresses.';
  });

  // A pending replan can disable the focused footer button on entry.
  function focusTestStep(el: HTMLElement) {
    if (!presetAccount) return;
    const body = el.closest('[data-step-body]');
    body?.scrollTo?.(0, 0);
    body?.querySelector<HTMLElement>('[tabindex="-1"]')?.focus({ preventScroll: true });
  }

  const DOT: Record<string, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
  const LINK = 'text-primary underline underline-offset-4';
  const nameOfCountry = (cc: string) => countryName(cc, 'en');
</script>

{#snippet countriesHint(c: Candidate)}
  {@const h = countryHint(c.grades, nameOfCountry)}
  <span class="inline-flex flex-wrap items-center gap-x-2 gap-y-1" aria-label={h.words}>
    {#each h.dots as d (d.country)}
      <span class="inline-flex items-center gap-1" title={d.title}>
        <Flag code={d.country} decorative />
        <span class={cn('size-1.5 rounded-full', DOT[d.tone])} aria-hidden="true"></span>
      </span>
    {/each}
    <span class={cn(h.tone === 'bad' && 'text-destructive', h.tone === 'warn' && 'text-warning')}>
      {h.words}
    </span>
  </span>
{/snippet}

{#snippet candidateCard(c: Candidate)}
  {@const chip = fitChip(c)}
  {@const load = loadHint(c.live, c.max)}
  {@const on = picks.includes(c.locationId)}
  <li>
    <label
      class={cn(
        'bg-card grid cursor-pointer grid-cols-[18px_minmax(0,1fr)] sm:grid-cols-[18px_minmax(0,1fr)_auto] items-start gap-x-3 rounded-xl border px-3 py-2.5',
        on ? 'border-primary bg-primary/5' : 'hover:border-foreground/30',
      )}
      data-slot="front-candidate"
      data-fit={c.fit}
    >
      <input
        type="checkbox"
        class="accent-primary mt-1 size-4"
        checked={on}
        disabled={planM.isPending && !on}
        onchange={(e) => toggleLocation(c.locationId, e.currentTarget.checked)}
      />
      <span class="min-w-0">
        <span class="flex min-w-0 items-center gap-2">
          {#if c.country}<Flag code={c.country} decorative />{/if}
          <b class="text-[14px] font-semibold [overflow-wrap:anywhere]">
            {placeKind(c.layer)} · {c.label}
          </b>
        </span>
        <span class="text-muted-foreground mt-0.5 block text-xs [overflow-wrap:anywhere]">
          {accountNameOf(c.accountId, c.accountName)} · {costHint(c.cost)}
          {#if c.fit === 'untrusted'}<span class="block">{UNTRUSTED_LINE}</span>{/if}
          {#if c.certificateRefusal}
            <span class="block">{W.where.certificate(reasonLabel(c.certificateRefusal))}</span>
          {/if}
        </span>
        <span class="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
          {@render countriesHint(c)}
          <span class="text-muted-foreground inline-flex items-center gap-1.5">
            <LoadMeter fraction={load.fraction} />
            {load.words}
          </span>
        </span>
      </span>
      <span class="col-start-2 mt-1 sm:col-start-auto sm:mt-0">
        <Chip label={chip.label} tone={chip.tone} />
      </span>
    </label>
    {#if on}
      {@const o = optionsOf(c.provider, c.locationId)}
      {#if o}
        <div class="ps-8 pt-1">
          {#if accounts.find((a) => a.id === c.accountId)?.originHost}
            <span class="text-muted-foreground block text-xs">{W.where.originHost}</span>
          {/if}
          <PickOptions
            accountId={c.accountId}
            locationId={c.locationId}
            fields={o.fields}
            base={o.base}
            values={pickOptions[c.locationId] ?? {}}
            onchange={(nextValues) => setPickOptions(c.locationId, o.base, nextValues)}
          />
        </div>
      {/if}
    {/if}
  </li>
{/snippet}

{#snippet reasonList(reasons: string[], a: PlanAccountLike & { regions?: unknown })}
  <ul class="space-y-0.5 text-xs">
    {#each reasons as r (r)}
      {@const href = reasonLink(r, a.id)}
      <li>
        {#if r === 'no_location' && hasLocations(a.provider as never)}
          <button type="button" class={LINK} onclick={() => (addingLocationFor = a.id)}>
            {a.layer === 'l7' ? W.where.addZone : W.where.addLocation}
          </button>
        {:else if r === 'origin_unreachable'}
          <!-- The node did not answer its probe: planning again asks again. -->
          <button type="button" class={LINK} disabled={planM.isPending} onclick={replan}>
            {reasonLabel(r)}
          </button>
        {:else if href}
          <Link {href} class={LINK}>{reasonLabel(r)}</Link>
        {:else}
          <span class="text-muted-foreground">
            {r === 'layer_mismatch' ? 'Cannot carry any chosen transport' : reasonLabel(r)}
          </span>
        {/if}
      </li>
    {/each}
  </ul>
{/snippet}

{#snippet footerActions()}
  {#if current === 'review' && words?.uncovered && !plan?.enrolled}
    <!-- An enrolled node goes live through its approval only: it has no direct address to keep. -->
    <Button
      variant="ghost"
      class="h-auto min-h-11 whitespace-normal sm:min-h-8"
      disabled={create.isPending}
      onclick={() => create.mutate(true)}
    >
      {W.review.keepDirect}
    </Button>
  {:else if current === 'run' && run && !runLive}
    <Button
      variant="outline"
      href={edgesPaths.node(run.relaySlug) + (run.state === 'done_unbound' ? '?tab=ways' : '')}
    >
      {run.state === 'done_unbound' ? 'Open Addresses' : W.run.openNode}
    </Button>
  {/if}
{/snippet}

<StepDialog
  bind:open={shown}
  title={frame?.title ??
    (nodeName && (current !== 'node' || preset.node !== '') ? W.titleFor(nodeName) : W.title)}
  steps={frame ? frame.steps(frontNote(current)) : steps}
  current={frame?.current ?? current}
  onStep={frame
    ? current === 'run' || create.isPending
      ? undefined
      : frame.onStep
    : current === 'run' || create.isPending
      ? undefined
      : (id) => {
          if (id === 'node' || id === 'where') {
            create.reset();
            addingLocationFor = null;
            step = id;
          }
        }}
  {heading}
  description={lead}
  railNote={current === 'node' || current === 'where' ? W.railNote : null}
  onBack={!create.isPending &&
  (current === 'where' || current === 'review' || (frame && current === 'node'))
    ? back
    : current === 'run' && runLive
      ? () => progress?.cancel()
      : undefined}
  backLabel={current === 'run'
    ? run?.kind === 'reprotect'
      ? W.run.cancelAgain
      : W.run.cancel
    : 'Back'}
  onContinue={current === 'where' && accounts.length === 0
    ? undefined
    : current === 'node' || current === 'where'
      ? next
      : current === 'review'
        ? words
          ? () => create.mutate(false)
          : undefined
        : run?.state === 'failed'
          ? () => progress?.tryAgain()
          : frame && finished
            ? frame.onFinish
            : close}
  continueLabel={current === 'where'
    ? 'Review costs'
    : current === 'review'
      ? create.isPending
        ? W.review.starting
        : (words?.button ?? 'Front this node')
      : current === 'run'
        ? run?.state === 'failed'
          ? W.run.tryAgain
          : frame && finished
            ? frame.finishLabel
            : runLive && !paused
              ? W.run.close
              : W.run.closeDone
        : 'Choose locations'}
  continueDisabled={current === 'node' || current === 'where'
    ? !canContinue
    : current === 'run'
      ? runView.busy
      : false}
  continueBusy={(current !== 'run' && planM.isPending) || create.isPending}
  {footerActions}
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  {#if current === 'run' && runId}
    {#key runId}
      <ProtectProgress
        bind:this={progress}
        {runId}
        layout="dialog"
        onClose={close}
        onState={(s) => (runView = s)}
        {accountNameOf}
      />
    {/key}
  {:else if current === 'node'}
    <div class="space-y-4">
      {#if servers.isPending}
        <Skeleton class="h-24 w-full" />
      {:else if servers.isError}
        <AdminListState error={servers.error} onRetry={() => void servers.refetch()} />
      {:else if panels.length === 0}
        <EmptyState
          icon={Server}
          title={W.node.noBackend.title}
          body={W.node.noBackend.body}
          action={{ label: W.node.noBackend.action, href: serversPaths.nodes({ add: 'backend' }) }}
        />
      {:else}
        {#if panels.length > 1 && !frame}
          <div class="space-y-1.5 sm:max-w-sm">
            <Label>{W.node.backend}</Label>
            <Select.Root
              type="single"
              value={serverId}
              onValueChange={(v) => {
                endPreset();
                serverId = v;
                nodeUuid = '';
                plan = null;
                chosenKeys = null;
                choosingTransports = false;
              }}
            >
              <Select.Trigger class="w-full">
                {panels.find((p) => p.id === serverId)?.name ?? W.node.pickBackend}
              </Select.Trigger>
              <Select.Content>
                {#each panels as p (p.id)}
                  <Select.Item value={p.id} label={p.name}>{p.name}</Select.Item>
                {/each}
              </Select.Content>
            </Select.Root>
          </div>
        {/if}
        {#if serverId}
          {#if presetTaken}
            <div class="bg-info-soft space-y-2 rounded-lg p-3 text-sm" role="status">
              <p>{W.node.taken(presetTaken.name)}</p>
              <Button
                size="sm"
                variant="outline"
                onclick={() =>
                  router.navigate(
                    presetAccount
                      ? edgesPaths.addLocation(presetTaken!.relaySlug, presetAccount)
                      : edgesPaths.node(presetTaken!.relaySlug),
                  )}
              >
                {presetAccount ? W.node.addLocation : W.node.openNode}
              </Button>
            </div>
          {:else if presetMissing}
            <p class="text-muted-foreground text-sm" role="status">
              {W.node.missing}
              <Link
                href={serversPaths.node(preset.node, { backend: serverSlug || undefined })}
                class={LINK}
              >
                {W.node.openNode}
              </Link>
            </p>
          {/if}
          {#if candidates.isPending || (presetPending && refresh.isPending)}
            <Skeleton class="h-40 w-full rounded-xl" />
          {:else if candidates.isError}
            <AdminListState error={candidates.error} onRetry={() => void candidates.refetch()} />
          {:else if nodes.length === 0}
            <EmptyState
              title={W.node.noNodes.title}
              body={W.node.noNodes.body}
              action={{
                label: W.node.noNodes.action,
                href: serversPaths.nodes({ backend: serverSlug || undefined }),
              }}
            />
          {:else}
            <fieldset class="space-y-2">
              <div class="flex items-center justify-between gap-2">
                <legend
                  class="text-muted-foreground text-[11px] font-semibold tracking-wider uppercase"
                >
                  Nodes
                </legend>
                <Button
                  variant="ghost"
                  size="sm"
                  class="h-8"
                  disabled={refresh.isPending}
                  onclick={() => refresh.mutate({ id: serverId, manual: true })}
                >
                  <RefreshCw
                    class={refresh.isPending ? 'animate-spin motion-reduce:animate-none' : ''}
                    aria-hidden="true"
                  />
                  {refresh.isPending ? W.node.reading : W.node.readAgain}
                </Button>
              </div>
              <ul class="grid gap-2 sm:grid-cols-2">
                {#each listed as n (n.nodeUuid)}
                  {@const taken = n.relaySlug !== null && !n.leftover}
                  {@const on = nodeUuid === n.nodeUuid}
                  <li>
                    <label
                      class={cn(
                        'bg-card grid cursor-pointer grid-cols-[16px_minmax(0,1fr)_auto] items-center gap-x-3 rounded-xl border px-3 py-2.5',
                        on ? 'border-primary bg-primary/5' : 'hover:border-foreground/30',
                        taken && 'cursor-not-allowed opacity-60 hover:border-border',
                      )}
                    >
                      <input
                        type="radio"
                        name="front-node"
                        class="accent-primary size-4"
                        value={n.nodeUuid}
                        checked={on}
                        disabled={taken}
                        onchange={() => {
                          endPreset();
                          pickNode(n.nodeUuid);
                        }}
                      />
                      <span class="flex min-w-0 items-center gap-2.5">
                        <Flag code={n.countryCode} size="md" />
                        <span class="min-w-0">
                          <b class="block truncate font-mono text-[13.5px] font-semibold">
                            {n.name}
                          </b>
                          <span class="text-muted-foreground block truncate text-xs">
                            {countryLabel(n.countryCode) ?? 'No country set'} · {n.usersOnline.toLocaleString(
                              'en-US',
                            )} online
                          </span>
                        </span>
                      </span>
                      {#if taken}
                        <StatusPill kind="info" label="Fronted" />
                      {:else if n.leftover}
                        <StatusPill kind="warn" label="Half set up" />
                      {:else if !n.online}
                        <StatusPill kind="muted" label="Offline" />
                      {/if}
                    </label>
                    {#if taken && presetAccount && n.relaySlug}
                      <!-- A fronted node takes this account from its page, as a new location. -->
                      <Link
                        href={edgesPaths.addLocation(n.relaySlug, presetAccount)}
                        class={cn(LINK, 'mt-1 inline-block px-1 text-xs')}
                      >
                        {W.node.addLocation}
                      </Link>
                    {/if}
                  </li>
                {/each}
              </ul>
            </fieldset>
          {/if}
        {/if}

        <div aria-live="polite">
          {#if planM.isPending && !plan}
            <p class="text-muted-foreground text-sm" role="status">{W.node.looking}</p>
          {:else if planIssue}
            <CodeNote issue={planIssue} />
          {:else if planM.isError}
            <AdminListState error={planM.error} onRetry={replan} />
          {:else if plan && choosingTransports}
            <fieldset class="bg-card space-y-3 rounded-xl border p-3 text-sm">
              <legend class="px-1 font-semibold">{W.node.chooseTransports}</legend>
              <p>{W.node.chooseLead(frontable.length, SETUP_RUN_MAX_LISTENERS)}</p>
              <ul class="space-y-1">
                {#each frontable as i (i.listenerKey)}
                  {@const on = picking.includes(i.listenerKey)}
                  <li>
                    <label class="flex min-h-11 cursor-pointer items-center gap-3 sm:min-h-8">
                      <input
                        type="checkbox"
                        class="accent-primary size-4"
                        checked={on}
                        disabled={!on && picking.length >= SETUP_RUN_MAX_LISTENERS}
                        onchange={(e) => togglePick(i.listenerKey, e.currentTarget.checked)}
                      />
                      <span class="min-w-0 font-medium">{inboundLine(i)}</span>
                    </label>
                  </li>
                {/each}
              </ul>
              <div class="flex flex-wrap items-center gap-3">
                <Button size="sm" disabled={picking.length === 0} onclick={useChoice}>
                  {W.node.useThese(picking.length)}
                </Button>
                <span class="text-muted-foreground text-xs" aria-live="polite">
                  {W.node.chosenOf(picking.length, SETUP_RUN_MAX_LISTENERS)}
                </span>
              </div>
            </fieldset>
          {:else if plan}
            <div class="bg-card rounded-xl border px-3 py-1" data-slot="front-transports">
              {#if required.length === 0}
                <p class="py-2 text-sm">{W.node.noneFrontable}</p>
              {:else}
                <p
                  class="text-muted-foreground pt-2 pb-1 text-[11px] font-semibold tracking-wider uppercase"
                >
                  {W.node.gets(required.length)}
                </p>
                <ul>
                  {#each required as i (i.listenerKey)}
                    <li class="border-t py-2 text-[13.5px] first:border-t-0">
                      <span class="font-medium">{inboundLine(i)}</span>
                      {#if i.refusesClients}
                        <!-- A warning, not a refusal: the review says why and the fix. -->
                        <span class="text-warning block text-xs">
                          {realityRefusalWords(i.refusesClients).title}
                        </span>
                      {/if}
                    </li>
                  {/each}
                </ul>
                <p class="text-muted-foreground border-t py-2 text-xs">
                  {planWords(plan, '').formats}
                  {#if chosenKeys}
                    {W.node.notChosen(notChosen.length)}
                    <button type="button" class={LINK} onclick={changeChoice}>
                      {W.node.changeChoice}
                    </button>
                  {/if}
                </p>
              {/if}
            </div>
            {#if unsupported.length > 0}
              <AdvancedFold label={W.node.notSupported(unsupported.length)} class="mt-3">
                <div class="space-y-2 text-sm">
                  <!-- Unsupported transports have no key (the plan sends ''), so the
                       name with its position is the key. -->
                  {#each unsupported as i, idx (`${i.sourceTag}#${idx}`)}
                    {@const copy = inboundUnsupportedCopy(i.reason ?? 'invalid')}
                    <p>
                      <span class="font-mono font-medium">{i.sourceTag}</span>: {copy.label}.
                      <span class="text-muted-foreground">{copy.explain}</span>
                      {#if i.detail}
                        <span class="text-muted-foreground mt-0.5 block font-mono text-xs">
                          {i.detail}
                        </span>
                      {/if}
                    </p>
                  {/each}
                  <p class="text-muted-foreground text-xs">
                    {W.node.notSupportedNote}
                    <Link
                      href={serversPaths.node(nodeUuid, { backend: serverSlug || undefined })}
                      class={LINK}
                    >
                      {W.node.openNode}
                    </Link>
                  </p>
                </div>
              </AdvancedFold>
            {/if}
          {/if}
        </div>
        {#if plan?.originDeleting}
          <p class="bg-warning-soft rounded-lg p-3 text-sm" role="status">{W.node.deleting}</p>
        {/if}
        {#if plan?.directMode}
          <p class="bg-warning-soft rounded-lg p-3 text-sm" role="status">
            This node serves {adminModeName({
              id: plan.directMode.slug,
              label: plan.directMode.label,
            })}, a mode members reach at the node's own address. A fronted node could never be
            approved to go live in it, so nothing is made. Give the node a fronted mode first.
          </p>
        {/if}
        {#if asksOrigin && !planM.isPending && !choosingTransports}
          <div class="bg-card space-y-2 rounded-xl border p-3 text-sm">
            <Label for="front-origin">{W.node.publicAddress}</Label>
            <p class="text-muted-foreground text-xs">
              {W.node.publicAddressLead}
              {#if plan?.originSource === 'panel'}
                The backend lists {plan.originAddress}{plan.originPrivate
                  ? ', a private address no provider can reach.'
                  : plan.originName
                    ? ', a name. A load balancer forwards only to an IP address.'
                    : '. Leave this empty to use it.'}
              {/if}
            </p>
            <div class="flex flex-wrap items-center gap-2">
              <Input
                id="front-origin"
                class="h-9 max-w-xs font-mono"
                bind:value={originDraft}
                autocomplete="off"
                spellcheck={false}
                onkeydown={(e) => {
                  if (e.key === 'Enter') useOrigin();
                }}
              />
              <Button variant="outline" class="min-h-11 sm:min-h-9" size="sm" onclick={useOrigin}>
                {W.node.useAddress}
              </Button>
              {#if originChanged}<span class="text-warning text-xs" role="status">
                  Apply the address or undo your edit to continue.
                </span>{/if}
            </div>
            {#if plan?.originSource === 'given'}
              <p class="text-muted-foreground text-xs">{W.node.forwardsTo(plan.originAddress)}</p>
            {/if}
          </div>
        {/if}
      {/if}
    </div>
  {:else if current === 'where'}
    <div class="space-y-4" use:focusTestStep>
      {#if presetAccount && !testLocations.length}
        <p class="bg-warning-soft rounded-lg p-3 text-sm" role="status">
          No eligible location for {testName}. Review the account’s locations or go back and choose
          another node.
        </p>
      {:else if presetAccount && set && !targetsAccount}
        <p role="status" class="bg-warning-soft rounded-lg p-3 text-sm">
          This plan creates no address for {testName}. Change the selection to test this account.
        </p>
      {/if}
      {#if accounts.length === 0}
        <EmptyState
          icon={Building}
          title={W.where.noAccount.title}
          body={W.where.noAccount.body}
          action={{ label: W.where.noAccount.action, onclick: () => (addingAccount = true) }}
        />
      {:else}
        {#if usable.length > 0}
          <ul class="space-y-2" aria-label="Places">
            {#each presetAccount ? [...testLocations, ...usable.filter((r) => r.accountId !== presetAccount)] : usable as c (c.locationId)}
              {@render candidateCard(c)}
            {/each}
          </ul>
        {:else}
          <p class="bg-warning-soft flex gap-2 rounded-lg p-3 text-sm">
            <TriangleAlert class="text-warning mt-0.5 size-4 shrink-0" aria-hidden="true" />
            {W.where.fitsNone}
          </p>
        {/if}

        <!-- What the picks make: addresses per place, coverage, backups elsewhere, cost. -->
        <div aria-live="polite" data-slot="front-set">
          {#if planM.isError}
            <div class="space-y-2" role="alert">
              {#if planIssue}<CodeNote issue={planIssue} />{:else}<p>
                  {edgeErrorMessage(planM.error)}
                </p>{/if}
              <Button variant="outline" onclick={replan}>Retry location check</Button>
            </div>
          {:else if picks.length && (planM.isPending || !setW)}
            <p class="text-muted-foreground text-sm" role="status">{W.where.working}</p>
          {:else if picks.length && setW}
            <div class="bg-muted/40 rounded-xl border px-3 py-1 text-sm" role="status">
              <KvRow keyWidth="28%" class="px-0 sm:px-0" label={W.where.makes}>
                <ul class="space-y-0.5">
                  {#each setW.lines as line (line.locationId)}<li>{line.text}</li>{/each}
                </ul>
              </KvRow>
              {#if costTotal}
                <KvRow keyWidth="28%" class="px-0 sm:px-0" label={W.where.cost} hint={null}>
                  <span class="font-medium">{costTotal}</span>
                </KvRow>
              {/if}
              {#if setW.uncovered || setW.tooLarge || (set?.problems.length ?? 0) > 0 || setW.reduced}
                <div class="space-y-1 border-t py-2">
                  {#if setW.uncovered}<p class="text-destructive">{setW.uncovered}</p>{/if}
                  {#if setW.tooLarge}<p class="text-destructive">{setW.tooLarge}</p>{/if}
                  {#each set?.problems ?? [] as pr (pr.locationId + pr.reason)}
                    <p class="text-destructive">
                      {set?.picks.find((x) => x.locationId === pr.locationId)?.label ?? ''}: {pr.detail ??
                        reasonLabel(pr.reason)}.
                    </p>
                  {/each}
                  {#if setW.reduced}<p class="text-muted-foreground">{setW.reduced}</p>{/if}
                </div>
              {/if}
            </div>
          {/if}
        </div>

        {#if unusable.length + bareAccounts.length > 0}
          <AdvancedFold label={W.where.cantUse(unusable.length + bareAccounts.length)}>
            <ul class="divide-y text-sm">
              {#each unusable as c (c.locationId)}
                {@const a = accounts.find((x) => x.id === c.accountId)!}
                <li class="py-2">
                  <span class="flex items-center gap-2">
                    {#if c.country}<Flag code={c.country} decorative />{/if}
                    <b class="font-medium">{placeKind(c.layer)} · {c.label}</b>
                    <span class="text-muted-foreground text-xs">
                      {accountNameOf(c.accountId, c.accountName)}
                    </span>
                  </span>
                  {@render reasonList(c.reasons, a)}
                </li>
              {/each}
              {#each bareAccounts as a (a.id)}
                <li class="py-2">
                  <span class="flex items-center gap-2">
                    <b class="font-medium">{a.name}</b>
                    <span class="text-muted-foreground text-xs">{placeKind(a.layer)}</span>
                  </span>
                  {@render reasonList(a.reasons, a)}
                  {#if a.layer === 'l4' && a.regions.length > 0}
                    <div class="pt-2">
                      <RegionPicks
                        accountId={a.id}
                        provider={a.provider}
                        regions={a.regions}
                        {nodeCountry}
                        disabled={planM.isPending}
                        onPicked={onLocationCreated}
                        onRefreshed={replan}
                      />
                    </div>
                  {/if}
                  {#if addingLocationFor === a.id}
                    <div class="mt-2 rounded-lg border p-3">
                      <LocationPicker
                        accountId={a.id}
                        provider={a.provider}
                        {nodeCountry}
                        nodeCountryCode={pickedNode?.countryCode ?? null}
                        onCreated={onLocationCreated}
                        onCancel={() => (addingLocationFor = null)}
                      />
                    </div>
                  {/if}
                </li>
              {/each}
            </ul>
          </AdvancedFold>
        {/if}

        {#if compatibleAccounts.some((a) => a.regions.length > 0 || hasLocations(a.provider))}
          <AdvancedFold label={W.where.morePlaces}>
            <div class="space-y-4">
              {#each compatibleAccounts as a (a.id)}
                {#if a.regions.length > 0 || hasLocations(a.provider)}
                  <section class="space-y-2">
                    <p class="text-sm font-semibold">
                      {a.name}
                      <span class="text-muted-foreground font-normal">· {placeKind(a.layer)}</span>
                    </p>
                    {#if a.regions.length > 0}
                      <RegionPicks
                        accountId={a.id}
                        provider={a.provider}
                        regions={a.regions}
                        {nodeCountry}
                        disabled={planM.isPending}
                        onPicked={onLocationCreated}
                        onRefreshed={replan}
                      />
                    {:else if addingLocationFor !== a.id}
                      <Button
                        variant="outline"
                        size="sm"
                        onclick={() => (addingLocationFor = a.id)}
                      >
                        <Plus aria-hidden="true" />
                        {a.layer === 'l7' ? W.where.addZone : W.where.addLocation}
                      </Button>
                    {/if}
                    {#if addingLocationFor === a.id}
                      <div class="rounded-lg border p-3">
                        <LocationPicker
                          accountId={a.id}
                          provider={a.provider}
                          {nodeCountry}
                          nodeCountryCode={pickedNode?.countryCode ?? null}
                          onCreated={onLocationCreated}
                          onCancel={() => (addingLocationFor = null)}
                        />
                      </div>
                    {/if}
                  </section>
                {/if}
              {/each}
            </div>
          </AdvancedFold>
        {/if}

        <Button variant="outline" size="sm" onclick={() => (addingAccount = true)}>
          <Plus aria-hidden="true" />
          {W.where.addAccount}
        </Button>
      {/if}
    </div>
  {:else if words && plan}
    <div class="space-y-3" use:focusTestStep>
      {#if create.isError}
        <div class="bg-warning-soft rounded-lg p-3 text-sm" role="alert">
          <p class="font-medium">Couldn’t confirm that fronting started.</p>
          <p>{edgeErrorMessage(create.error)}</p>
          <Button
            variant="outline"
            class="mt-2"
            onclick={() => {
              back();
              replan();
            }}
          >
            Check the plan again
          </Button>
        </div>
      {/if}
      {#if presetAccount && set}
        <AddressTestReview {set} accounts={providersQ.data?.accounts ?? []} />
      {/if}
      <div
        class="bg-card rounded-xl border px-3 py-1 text-sm [overflow-wrap:anywhere]"
        data-slot="front-review"
      >
        <KvRow keyWidth="28%" class="px-0 sm:px-0" label="Members">
          {memberChange}
          {#if plan.frontHosts.length}
            <span class="text-muted-foreground block font-mono text-xs">
              {plan.frontHosts.map((h) => h.remark).join(', ')}
            </span>
          {/if}
        </KvRow>
        <KvRow keyWidth="28%" class="px-0 sm:px-0" label={W.review.cost}>
          <span class="font-semibold">
            {costTotal ?? 'Price unknown. Check your provider’s rates before starting.'}
          </span>
          {#if costLines.length}
            <ul class="text-muted-foreground mt-1 space-y-1 text-xs">
              {#each costLines as c (c.id)}<li>{c.text}</li>{/each}
            </ul>
          {/if}
        </KvRow>
        <KvRow keyWidth="28%" class="px-0 sm:px-0" label={W.review.node}>
          <span class="flex items-center gap-2">
            {#if pickedNode?.countryCode}<Flag code={pickedNode.countryCode} />{/if}
            <span class="font-mono font-semibold">{plan.nodeName}</span>
          </span>
        </KvRow>
        {#if asksOrigin}
          <KvRow keyWidth="28%" class="px-0 sm:px-0" label="Forwards to">
            {plan.originAddress}
          </KvRow>
        {/if}
        <KvRow keyWidth="28%" class="px-0 sm:px-0" label={W.review.transports}>
          <ul class="space-y-0.5">
            {#each required as i (i.listenerKey)}<li>{inboundLine(i)}</li>{/each}
          </ul>
        </KvRow>
        <KvRow keyWidth="28%" class="px-0 sm:px-0" label={W.review.where}>
          <ul class="space-y-0.5">
            {#each setW?.lines ?? [] as line (line.locationId)}<li>{line.text}</li>{/each}
          </ul>
        </KvRow>

        <KvRow keyWidth="28%" class="px-0 sm:px-0" label={W.review.apps}>{words.formats}</KvRow>
      </div>

      {#if plan.modesOff.length > 0}
        <div class="bg-warning-soft rounded-lg p-3 text-sm" role="status">
          <p>
            {W.review.modesOff(
              plan.modesOff.map((m) => adminModeName({ id: m.slug, label: m.label })).join(', '),
              plan.modesOff.length,
            )}
          </p>
          <Link href="/admin/connection-modes" class={`${LINK} mt-1 inline-block`}>
            {W.review.openModes}
          </Link>
        </div>
      {/if}
      {#each refusing as i (i.listenerKey)}
        {@const r = realityRefusalWords(i.refusesClients!)}
        <!-- A REALITY transport that lets in Xray apps only: a test with one passes, so
             members on sing-box and Mihomo would break unseen. A warning; Front still works. -->
        <div class="bg-warning-soft rounded-lg p-3 text-sm">
          <p class="font-medium">{inboundLine(i)}: {r.title}</p>
          <p class="mt-1">{r.why}</p>
          <p class="mt-1">{r.fix}</p>
          <p class="text-muted-foreground mt-1 text-xs">{W.review.stillWorks}</p>
        </div>
      {/each}
      {#if words.uncovered}
        <div class="bg-warning-soft rounded-lg p-3 text-sm">
          <p>{words.uncovered.statement}</p>
          {#if !plan.enrolled}
            <p class="mt-1">
              To keep everyone on the direct address for now, create the addresses and go live
              later.
            </p>
          {/if}
          <p class="text-muted-foreground mt-1 font-mono text-xs">
            {words.uncovered.remarks.join(', ')}
          </p>
        </div>
      {/if}
      {#if words.renderGlobal}
        <p class="text-muted-foreground text-sm">{words.renderGlobal}</p>
      {/if}
      {#if plan.familiesDisabled.length > 0}
        <p class="text-muted-foreground text-sm">
          {W.review.appsOff(plan.familiesDisabled.join(', '))}
        </p>
      {/if}
      {#if plan.existingRelay}
        <p class="text-muted-foreground text-sm">{W.review.halfSetUp}</p>
      {/if}
    </div>
  {/if}
</StepDialog>

<ProviderAccountDialog
  bind:open={addingAccount}
  layers={neededLayers}
  nodeName={pickedNode?.name ?? null}
  nodeCountry={pickedNode?.countryCode ?? null}
  onCreated={(id) => void onAccountCreated(id)}
/>
