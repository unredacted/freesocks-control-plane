<script lang="ts" module>
  import type { ModeSetupView } from '../../../../../shared/contracts/servers';

  /** A backend a node can be added to: set up, changes from here on. */
  export interface AddNodeBackend {
    id: string;
    slug: string;
    name: string;
    modes: ModeSetupView[];
    /** Names the backend's nodes already have (enrolled or not). */
    takenNames: string[];
    adoptable?: boolean;
  }

  /**
   * Another flow's rail around these steps (Set up FCP, step 4): its title and
   * steps on the rail, this flow's own place as the note on its step.
   */
  export interface AddNodeFrame {
    title: string;
    /** The outer flow's steps, given the note for the step that holds this one. */
    steps: (note: string) => import('../ui/parts').StepDialogStep[];
    /** The outer step that holds this flow. */
    current: string;
    /** A done outer step picked on the rail. */
    onStep?: (id: string) => void;
    /** Back from this flow's first step. */
    onBackOut?: () => void;
    /** The last step's primary button: on to the outer flow's next step. */
    onFinish: () => void;
    /** Its label ("Continue"). */
    finishLabel: string;
    /** The outer flow is the whole page (StepDialog `page`). */
    page?: boolean;
  }
</script>

<script lang="ts">
  /**
   * "Add a node" (Nodes -> Add, docs/servers.md "Add a node"): a step dialog
   * (StepDialog) that takes a new machine from nothing to members.
   *
   *   1 Connection mode  the mode, and the backend when there are several
   *   2 Name             a DNS-label name (the node role's rule) and, behind
   *                      NAT, the machine's public IPv4
   *   3 Install          "With Ansible": a token for this node only
   *                      (`admin:edges:register` bound to this backend and
   *                      name, shown once; "Use my existing token" skips it),
   *                      the vars, an inventory line and the exact deploy run.
   *                      "On the machine": the one-line installer, a single-use
   *                      code good for 30 minutes (created on request; a
   *                      WebSocket node asks for its certificate email first),
   *                      the curl command with Copy, its expiry and "Make a new
   *                      code". Shown only while a node role release is pinned
   *                      (src/shared/nodeRoleRelease.ts). The code is never in
   *                      the URL; once the installer trades it the rail says
   *                      "code used HH:MM".
   *   4 Activation       the five stages (OnlineStages); a direct node is
   *                      proven by FCP's app check (DirectProof, the hand test
   *                      only as its fallback) and approved here (NodeApprovalCard);
   *                      a fronted one ends on "Front this node".
   *
   * Every step lives in the URL (`?add=node&step=&server=&mode=&name=`), so a
   * reload or a closed dialog resumes it; the token and the public address do
   * not. Closing never stops anything: the node page shows the same stages.
   * Nodes opens on NodeStartDialog. The first-run frame owns its entry step.
   *
   * Props: backends, onFront(slug, nodeUuid?), onByHand(slug), onAdopt(slug), onClose()
   *   stepKey?: string      the URL parameter of its step (default `step`; Set up
   *                         FCP holds its own `step`)
   *   frame?: AddNodeFrame  another flow's rail around it (Set up FCP)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { codeOf } from '../lib/run';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import { Button, buttonVariants } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import Link from '@client/components/Link.svelte';
  import { apiClient } from '@client/lib/api';
  import { apiErrorMessage } from '@client/lib/errors';
  import { queryKeys } from '@client/lib/queries';
  import { enrollCodeQuery, intentsQuery, mintEnrollCode } from '@client/lib/serversApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { cn } from '@client/lib/utils';
  import { CreateTokenResponse } from '../../../../../shared/contracts/tokens';
  import { NODE_ROLE_RELEASE } from '../../../../../shared/nodeRoleRelease';
  import CopyButton from '../../edges/components/CopyButton.svelte';
  import type { PausedEnrollment } from './NodeStartDialog.svelte';
  import StepDialog from '../ui/StepDialog.svelte';
  import type { StepDialogStep } from '../ui/parts';
  import {
    ADD_NODE_STEPS,
    acmeEmailProblem,
    codeHint,
    codeState,
    enrollCodeRequest,
    installCommand,
    installerAvailable,
    nodeNameProblem,
    nodeTokenHref,
    nodeTokenRequest,
    onlineStages,
    publicAddressProblem,
    stageProgress,
    type AddNodeStep,
  } from '../lib/addNodeFlow';
  import {
    TOKEN_VAULT_VAR,
    VAULT_COMMAND,
    newNodeCommand,
    newNodeInventoryLine,
    newNodeVars,
  } from '../lib/handToRole';
  import { serversPaths } from '../lib/routes';
  import { serverErrorWords, shapeWords } from '../lib/words';
  import DirectProof from './DirectProof.svelte';
  import NodeApprovalCard from './NodeApprovalCard.svelte';
  import OnlineStages from './OnlineStages.svelte';

  interface Props {
    backends: AddNodeBackend[];
    onFront: (slug: string, nodeUuid: string | null) => void;
    onByHand: (slug: string) => void;
    onAdopt: (slug: string) => void;
    onPause?: (value: PausedEnrollment | null) => void;
    onClose: () => void;
    stepKey?: string;
    frame?: AddNodeFrame;
  }
  let {
    backends,
    onFront,
    onByHand,
    onAdopt,
    onClose,
    stepKey = 'step',
    frame,
    onPause,
  }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  // --- where the flow is (the URL)
  // svelte-ignore state_referenced_locally
  const stepParam = searchParam(stepKey);
  const serverParam = searchParam('server');
  const modeParam = searchParam('mode');
  const nameParam = searchParam('name');
  const step = $derived<AddNodeStep>(
    (ADD_NODE_STEPS as readonly string[]).includes(stepParam.value)
      ? (stepParam.value as AddNodeStep)
      : 'serves',
  );

  // --- step 1: what it serves
  const serverSlug = $derived(
    serverParam.value || (backends.length === 1 ? backends[0]!.slug : ''),
  );
  const backend = $derived(backends.find((b) => b.slug === serverSlug) ?? null);
  // A mode the backend cannot place yet would never reach members.
  const servable = (m: ModeSetupView) => m.placement === 'bound';

  const available = $derived(backend?.modes.filter(servable) ?? []);
  const modeSlug = $derived(
    step === 'serves' && available.length === 1 ? available[0]!.slug : modeParam.value,
  );
  const mode = $derived(backend?.modes.find((m) => m.slug === modeSlug) ?? null);
  function choosePath() {
    setSearchParams({ step: null, mode: null, name: null });
  }

  // --- step 2: name
  let name = $derived(nameParam.value);
  let publicAddress = $state('');
  let tried = $state(false);
  const nameProblem = $derived(nodeNameProblem(name, backend?.takenNames ?? []));
  const addressProblem = $derived(publicAddressProblem(publicAddress));

  // --- step 3: run
  // "On the machine" only while FCP pins a node role release for its installer.
  const installer = installerAvailable(NODE_ROLE_RELEASE);
  let way = $state<'machine' | 'ansible'>(installer ? 'machine' : 'ansible');
  let token = $state<string | null>(null);
  let ownToken = $state(false);
  let minting = $state(false);
  let mintError = $state<string | null>(null);
  const tokenInput = $derived(
    backend
      ? { backendId: backend.id, backendName: backend.name, nodeName: nameParam.value }
      : null,
  );
  const runInput = $derived({
    fcpUrl: typeof window === 'undefined' ? '' : window.location.origin,
    backendSlug: backend?.slug ?? '',
    mode: mode?.slug ?? '',
    name: nameParam.value,
    publicAddress: publicAddress.trim(),
    frontServer: mode?.shape.transport === 'ws',
  });

  // "On the machine": the install code, shown once and never in the URL. It is
  // tied to the backend, mode, name and public address (and a WebSocket node's
  // certificate email): a change of any drops it, and a late answer is ignored.
  let acmeEmail = $state('');
  let emailTried = $state(false);
  const emailProblem = $derived(acmeEmailProblem(acmeEmail));
  let enroll = $state<{ id: string; code: string; expiresAt: string } | null>(null);
  let enrolling = $state(false);
  let enrollError = $state<string | null>(null);
  let now = $state(Date.now());
  const enrollKey = $derived(
    backend && mode
      ? [
          backend.id,
          mode.slug,
          nameParam.value,
          publicAddress.trim(),
          runInput.frontServer ? acmeEmail.trim() : '',
        ].join('|')
      : null,
  );
  // Invalidate even a pending response when leaving a selection and coming
  // back to it. A matching string alone cannot distinguish those requests.
  let selection = 0;
  $effect(() => {
    void enrollKey;
    selection++;
    enroll = null;
    token = null;
    ownToken = false;
    enrolling = false;
    minting = false;
    enrollError = null;
    mintError = null;
  });
  // Move focus before removing an action so the dialog does not move it
  // to the first completed step on the desktop rail.
  function focusInstaller() {
    document.getElementById(uid + '-install')?.focus({ preventScroll: true });
  }

  async function makeCode() {
    if (!backend || !mode || !servable(mode) || enrolling || nameProblem || addressProblem || lost)
      return;
    if (runInput.frontServer) {
      emailTried = true;
      if (emailProblem) return;
    }
    focusInstaller();
    const asked = selection;
    enrolling = true;
    enrollError = null;
    try {
      const res = await mintEnrollCode(
        backend.slug,
        enrollCodeRequest({
          mode: mode.slug,
          name: nameParam.value,
          acmeEmail: runInput.frontServer ? acmeEmail : '',
          publicAddress,
        }),
      );
      if (asked !== selection) return;
      enroll = res;
      now = Date.now();
    } catch (e) {
      if (asked === selection) {
        const code = codeOf(e);
        enrollError = code?.startsWith('servers.') ? serverErrorWords(code) : apiErrorMessage(e);
      }
    } finally {
      if (asked === selection) enrolling = false;
    }
  }
  // The expiry line follows the clock while a code is shown.
  $effect(() => {
    if (!enroll) return;
    const timer = setInterval(() => (now = Date.now()), 1_000);
    return () => clearInterval(timer);
  });
  const codeStatus = enrollCodeQuery(
    () => (enroll && (step === 'run' || step === 'online') ? serverSlug : null),
    () => enroll?.id ?? null,
  );
  const codeView = $derived(
    enroll
      ? {
          expiresAt: enroll.expiresAt,
          usedAt: codeStatus.data?.usedAt ?? null,
          state: codeStatus.data?.state ?? null,
        }
      : null,
  );
  const codeNow = $derived(codeView ? codeState(codeView, now) : null);
  const command = $derived(enroll ? installCommand(runInput.fcpUrl, enroll.code) : '');

  async function mint() {
    if (!tokenInput || minting) return;
    focusInstaller();
    const asked = selection;
    minting = true;
    mintError = null;
    try {
      const res = await apiClient.post(
        '/api/v1/admin/tokens',
        nodeTokenRequest(tokenInput),
        CreateTokenResponse,
      );
      void qc.invalidateQueries({ queryKey: queryKeys.adminTokens });
      if (asked !== selection) return;
      token = res.plaintext;
      ownToken = false;
    } catch (e) {
      if (asked === selection) mintError = apiErrorMessage(e);
    } finally {
      if (asked === selection) minting = false;
    }
  }

  // --- step 4: online (the node's own enrollment, found by its name)
  const intents = intentsQuery(
    () => (step === 'run' || step === 'online' ? serverSlug : null),
    () => true,
  );
  const intent = $derived(
    intents.data?.intents.find((i) => i.name === nameParam.value && !i.retirement) ?? null,
  );
  // A resumed URL may omit the mode. The enrollment knows which check to show.
  const activeMode = $derived(step === 'online' && intent ? intent.mode : mode);
  const fronted = $derived(!!activeMode && activeMode.shape.fronting !== 'direct');
  const stages = $derived(onlineStages(intent, { fronted }));
  const progress = $derived(stageProgress(stages));
  const lost = $derived(intents.isError || intents.isPaused);
  const accessHeld = $derived(
    intent?.stage === 'live' &&
      (!intent.modeEnabled ||
        intent.maintenance ||
        intent.disposition !== 'live' ||
        intent.state === 'blocked' ||
        intent.protection?.state === 'needs_you'),
  );
  const live = $derived(!lost && intent?.stage === 'live' && !accessHeld);
  const stopped = $derived(intent?.state === 'blocked');
  // The node called in while the Run step was open: on to Online.
  $effect(() => {
    if (step === 'run' && intent && !lost) go('online');
  });

  // --- moving between steps
  function go(to: AddNodeStep) {
    if (to === 'name' || to === 'serves') {
      enrollError = null;
      mintError = null;
    }
    stepParam.value = to === 'serves' && frame ? null : to;
  }
  function next() {
    if (step === 'serves') {
      if (!backend || !mode || !servable(mode)) return;
      setSearchParams({ server: backend.slug, mode: mode.slug, [stepKey]: 'name' });
    } else if (step === 'name') {
      tried = true;
      if (nameProblem || addressProblem) {
        document.getElementById(uid + (nameProblem ? '-name' : '-addr'))?.focus();
        return;
      }
      setSearchParams({ name: name.trim(), [stepKey]: 'run' });
    } else if (step === 'run') {
      go('online');
    } else if (frame) {
      token = null;
      frame.onFinish();
    } else close();
  }
  const back = $derived(
    step === 'name'
      ? () => go('serves')
      : step === 'run'
        ? () => go('name')
        : step === 'serves'
          ? frame
            ? frame.onBackOut
            : choosePath
          : undefined,
  );
  function close() {
    token = null;
    enroll = null;
    if ((step === 'run' || step === 'online') && nameParam.value) {
      onPause?.(live ? null : { step, server: serverSlug, mode: modeSlug, name: nameParam.value });
    }
    onClose();
  }

  const clock = (iso: string) => {
    const d = new Date(iso);
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  };
  const stepDone = (s: AddNodeStep) => ADD_NODE_STEPS.indexOf(s) < ADD_NODE_STEPS.indexOf(step);
  const steps = $derived<StepDialogStep[]>([
    {
      id: 'serves',
      title: 'Connection mode',
      ...(stepDone('serves') && mode
        ? { summary: backends.length > 1 && backend ? `${mode.name} · ${backend.name}` : mode.name }
        : {}),
    },
    {
      id: 'name',
      title: 'Name',
      ...(stepDone('name')
        ? {
            summary: publicAddress.trim()
              ? `${nameParam.value} · ${publicAddress.trim()}`
              : nameParam.value,
          }
        : {}),
    },
    {
      id: 'run',
      title: 'Install',
      ...(stepDone('run')
        ? {
            summary:
              way === 'machine' && codeNow === 'used' && codeView?.usedAt
                ? `code used ${clock(codeView.usedAt)}`
                : intent
                  ? `called in ${clock(intent.registeredAt)}`
                  : token
                    ? 'token made'
                    : way === 'ansible'
                      ? 'Ansible'
                      : 'Installer',
          }
        : {}),
    },
    {
      id: 'online',
      title: 'Activation',
      ...(step === 'online'
        ? { note: live ? 'members get it' : `stage ${Math.min(progress.at, 5)} of 5` }
        : {}),
    },
  ]);

  // Inside another flow: this flow's place, as the note on the step that holds it.
  const STEP_TITLES: Record<AddNodeStep, string> = {
    serves: 'Connection mode',
    name: 'Name',
    run: 'Install',
    online: 'Activation',
  };
  const frameNote = $derived(
    step === 'online'
      ? live
        ? 'members get it'
        : `stage ${Math.min(progress.at, 5)} of 5`
      : `${STEP_TITLES[step]}, ${ADD_NODE_STEPS.indexOf(step) + 1} of ${ADD_NODE_STEPS.length}`,
  );

  const needsFront = $derived(fronted && intent?.stage === 'machine_ready' && !intent.protection);
  const awaitingApproval = $derived(
    !fronted && (intent?.stage === 'candidates_verified' || intent?.stage === 'awaiting_approval'),
  );
  const heading = $derived.by(() => {
    if (step === 'serves') {
      if (!backends.length) return 'Set up a backend first';
      if (!backend) return 'Choose a backend';
      return available.length === 1 ? 'Add a new machine' : 'Choose a connection mode';
    }
    if (step === 'name') return 'Name the node';
    if (step === 'run')
      return way === 'ansible' ? 'Install with Ansible' : 'Install on the machine';
    if (lost) return 'Activation status unavailable';
    if (live) return 'Ready for members';
    if (accessHeld) return 'Member access on hold';
    if (stopped) return 'Activation stopped';
    if (!intent) return 'Waiting for the node';
    if (needsFront) return 'Set up fronting';
    if (awaitingApproval || intent.protection?.need === 'node_not_approved')
      return 'Approval needed';
    if (intent.stage === 'activating') return 'Checking member access';
    return 'Machine connected';
  });
  const description = $derived.by(() => {
    if (step === 'serves') {
      if (!backend)
        return backends.length > 1
          ? 'The backend manages this machine and issues keys to members.'
          : null;
      if (available.length <= 1) return null;
      return 'This node will serve one mode. Members choose the mode when they connect.';
    }
    if (step === 'name') return `${backend?.name ?? serverSlug} · ${mode?.name ?? modeSlug}`;
    if (step === 'run')
      return `${nameParam.value} · ${backend?.name ?? serverSlug} · ${mode?.name ?? modeSlug}`;
    return [nameParam.value, backend?.name ?? serverSlug, activeMode?.name ?? modeSlug]
      .filter(Boolean)
      .join(' · ');
  });
  const continueLabel = $derived(step === 'online' ? (frame?.finishLabel ?? 'Done') : 'Continue');
  const continueDisabled = $derived(
    step === 'serves'
      ? !backend || !mode || !servable(mode)
      : step === 'run'
        ? !backend ||
          !mode ||
          !servable(mode) ||
          !!nameProblem ||
          !!addressProblem ||
          (way === 'machine' &&
            (lost ||
              enrolling ||
              codeNow === 'expired' ||
              codeStatus.isError ||
              codeStatus.isPaused))
        : false,
  );
  const railNote = $derived(
    step === 'serves' && backends.length > 0
      ? 'Use a fresh Debian 12 or 13 server with a public address.'
      : null,
  );

  const installing = $derived(
    !!intent &&
      !stopped &&
      !intents.isError &&
      (['registered', 'bootstrap_available', 'machine_applied', 'activating'].includes(
        intent.stage,
      ) ||
        (intent.stage === 'machine_ready' && intent.appCheck?.state === 'running')),
  );

  const OPT =
    'grid w-full grid-cols-[18px_minmax(0,1fr)] items-start gap-2.5 rounded-[10px] border p-3 text-start outline-none focus-visible:ring-3 focus-visible:ring-ring/50';
</script>

{#snippet code(label: string, value: string, copyLabel: string)}
  <div class="space-y-1.5">
    <div class="flex items-center justify-between gap-2">
      <span class="text-[12.5px] font-semibold">{label}</span>
      <CopyButton {value} label={copyLabel} text="Copy" class="max-sm:min-h-11" />
    </div>
    <pre
      class="bg-muted/60 text-body overflow-x-auto rounded-lg border px-3 py-2.5 font-mono text-xs leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">{value}</pre>
  </div>
{/snippet}

{#snippet otherWays()}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger
      class={buttonVariants({ variant: 'ghost', size: 'sm', class: 'max-sm:min-h-11' })}
    >
      Other ways
      <ChevronDown class="size-4" aria-hidden="true" />
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="start" class="max-w-[calc(100vw-2rem)]">
      <DropdownMenu.Item
        disabled={!backend && backends.length !== 1}
        onSelect={() => onByHand(backend?.slug ?? backends[0]!.slug)}
      >
        <span>
          {frame ? 'Go to Nodes to add by hand' : 'Add by hand'}<small
            class="text-muted-foreground block"
          >
            For a machine you configure yourself
          </small>
        </span>
      </DropdownMenu.Item>
      <DropdownMenu.Item onSelect={() => onAdopt(serverSlug)}>
        <span>
          Adopt an existing node<small class="text-muted-foreground block">
            Choose a node already on the backend
          </small>
        </span>
      </DropdownMenu.Item>
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/snippet}

{#snippet footerActions()}
  {#if step === 'serves' && frame}
    {@render otherWays()}
  {:else if step === 'run'}
    {#if !continueDisabled}
      <Button variant="outline" class="max-sm:min-h-11" onclick={next}>Track activation</Button>
    {/if}
  {:else if step === 'online'}
    {#if intent?.nodeUuid}
      <Link
        href={serversPaths.node(intent.nodeUuid, { backend: serverSlug })}
        class={buttonVariants({ variant: 'outline', class: 'max-sm:min-h-11' })}
      >
        Open node
      </Link>
    {/if}
    {#if !frame && !live}
      <Button variant="ghost" class="max-sm:min-h-11" onclick={close}>Close</Button>
    {/if}
  {/if}
{/snippet}

<StepDialog
  onboarding
  open={true}
  page={frame?.page ?? false}
  title={frame?.title ?? 'New node'}
  steps={frame ? frame.steps(frameNote) : steps}
  current={frame?.current ?? step}
  onStep={frame
    ? frame.onStep
    : step === 'online' && intent
      ? undefined
      : (id) => go(id as AddNodeStep)}
  {heading}
  {description}
  {railNote}
  running={step === 'online' && installing}
  onBack={back}
  onContinue={step === 'run' ||
  (step === 'online' && !frame && !live) ||
  (step === 'serves' && (!backends.length || (backend && !available.length)))
    ? undefined
    : next}
  {continueLabel}
  {continueDisabled}
  footerActions={step !== 'name' ? footerActions : undefined}
  onOpenChange={(o) => {
    if (!o) close();
  }}
>
  {#if step === 'serves'}
    {#if backends.length === 0}
      <p class="text-muted-foreground text-sm">
        No backend is ready. Check that setup is complete and changes are enabled.
      </p>
      <Link
        href={serversPaths.backends()}
        class={buttonVariants({ variant: 'outline', class: 'mt-3 min-h-11 sm:min-h-9' })}
      >
        Check backends
      </Link>
    {:else}
      {#if backends.length > 1}
        <div class="mb-4 space-y-1.5">
          <Label for={`${uid}-backend`}>Backend</Label>
          <select
            id={`${uid}-backend`}
            class="bg-background border-input min-h-11 w-full rounded-md border px-3 py-2 text-sm sm:min-h-9"
            value={serverSlug}
            onchange={(e) => {
              setSearchParams({ server: e.currentTarget.value, mode: null });
            }}
          >
            <option value="">Pick a backend</option>
            {#each backends as b (b.slug)}
              <option value={b.slug}>{b.name}</option>
            {/each}
          </select>
        </div>
      {/if}
      {#if backend}
        {#if available.length === 0}
          <p class="text-sm" role="status">
            No mode can issue keys here yet. Check this backend’s setup and <Link
              class="underline"
              href={serversPaths.pools()}
            >
              mode pools
            </Link> in Settings.
          </p>
        {:else if available.length === 1 && mode}
          <div class="bg-card space-y-1 rounded-lg border p-3 text-sm [overflow-wrap:anywhere]">
            <b>{backend.name} · {mode.name}</b>
            <p class="text-muted-foreground">{shapeWords(mode.shape)}</p>
          </div>
        {:else}
          <fieldset class="flex flex-col gap-2">
            <legend class="sr-only">Mode</legend>
            {#each backend.modes as m (m.slug)}
              {@const on = m.slug === modeSlug}
              {@const ok = servable(m)}
              <label
                class={cn(
                  OPT,
                  on ? 'border-primary bg-primary/5' : 'bg-card',
                  ok
                    ? 'cursor-pointer focus-within:ring-2 focus-within:ring-ring'
                    : 'cursor-not-allowed',
                )}
              >
                <input
                  type="radio"
                  class="accent-primary mt-0.5 size-4"
                  name={`${uid}-mode`}
                  checked={on}
                  disabled={!ok}
                  onchange={() => (modeParam.value = m.slug)}
                />
                <span class="min-w-0 [overflow-wrap:anywhere]">
                  <b class="block text-sm font-semibold">{m.name}</b>
                  <small class="text-muted-foreground text-xs">
                    {ok ? shapeWords(m.shape) : 'Unavailable until its mode pool is set up'}
                  </small>
                </span>
              </label>
            {/each}
          </fieldset>
        {/if}
        {#if mode && fronted}
          <p class="text-muted-foreground mt-3 text-xs">
            After installation, set up provider addresses before you approve this node.
          </p>
        {/if}
      {/if}
    {/if}
  {:else if step === 'name'}
    <form
      class="space-y-4"
      novalidate
      onsubmit={(e) => {
        e.preventDefault();
        next();
      }}
    >
      <div class="space-y-1.5">
        <Label for={`${uid}-name`}>Node name</Label>
        <Input
          id={`${uid}-name`}
          class="min-h-11 font-mono sm:min-h-9"
          bind:value={name}
          autocomplete="off"
          spellcheck={false}
          placeholder="node-02"
          aria-invalid={tried && !!nameProblem}
          aria-describedby={`${uid}-name-hint`}
        />
        <p
          id={`${uid}-name-hint`}
          class={cn('text-xs', tried && nameProblem ? 'text-destructive' : 'text-muted-foreground')}
        >
          {tried && nameProblem
            ? nameProblem
            : 'Use 3 to 30 lowercase letters, digits or single hyphens. Only admins see this name.'}
        </p>
      </div>
      <div class="space-y-1.5">
        <Label for={`${uid}-addr`}>Public address (optional)</Label>
        <Input
          id={`${uid}-addr`}
          class="min-h-11 font-mono sm:min-h-9"
          bind:value={publicAddress}
          inputmode="decimal"
          autocomplete="off"
          spellcheck={false}
          placeholder="203.0.113.7"
          aria-invalid={tried && !!addressProblem}
          aria-describedby={`${uid}-addr-hint`}
        />
        <p
          id={`${uid}-addr-hint`}
          class={cn(
            'text-xs',
            tried && addressProblem ? 'text-destructive' : 'text-muted-foreground',
          )}
        >
          {tried && addressProblem
            ? addressProblem
            : 'Leave blank unless the machine is behind NAT. Then enter its public IPv4.'}
        </p>
      </div>
      <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
    </form>
  {:else if step === 'run'}
    {#if nameProblem || addressProblem}
      <div role="alert" class="space-y-3 text-sm">
        <p>{nameProblem ?? addressProblem}</p>
        <Button variant="outline" onclick={() => go('name')}>Review name and address</Button>
      </div>
    {:else if !backend || !mode || !servable(mode)}
      <div class="space-y-3 text-sm">
        <p role="alert">
          The backend or mode is unavailable. Check your selection before installing.
        </p>
        <Button variant="outline" onclick={() => go('serves')}>Review connection mode</Button>
      </div>
    {:else}
      {#if installer}
        <fieldset class="bg-muted mb-4 grid grid-cols-2 gap-1 rounded-lg p-1">
          <legend class="sr-only">Installation method</legend>
          {#each ['machine', 'ansible'] as method}
            <label
              class={cn(
                'relative flex min-h-11 cursor-pointer items-center justify-center rounded-md text-center text-sm font-medium has-focus-visible:ring-2 sm:min-h-9',
                way === method && 'bg-background shadow-sm',
              )}
            >
              <input
                type="radio"
                class="absolute inset-0 size-full cursor-pointer opacity-0"
                name={`${uid}-way`}
                bind:group={way}
                value={method}
              />
              {method === 'machine' ? 'On the machine' : 'With Ansible'}
            </label>
          {/each}
        </fieldset>
      {/if}
      {#if way === 'machine'}
        <div
          tabindex="-1"
          id={uid + '-install'}
          class="space-y-3 outline-none max-sm:[&_button]:min-h-11"
          data-slot="installer"
        >
          {#if lost || (enroll && (codeStatus.isError || codeStatus.isPaused))}
            <div class="space-y-2 rounded-lg border p-3 text-sm" role="alert">
              <b>Connection lost</b>
              <p>
                The installer may still be running. Check its status before running another command.
              </p>
              <Button
                variant="outline"
                onclick={() => {
                  if (enroll) void codeStatus.refetch();
                  void intents.refetch();
                }}
              >
                Check again
              </Button>
            </div>
          {:else if !enroll && !enrolling}
            <div class="bg-muted/50 space-y-1 rounded-xl border p-3 text-sm">
              <h3 class="font-semibold">Before you install</h3>
              <p>
                Run the command once on {nameParam.value}. It installs the node and connects it to {backend.name}.
                Members get access only after checks and approval.
              </p>
              {#if publicAddress.trim()}<p>Public IPv4 · {publicAddress.trim()}</p>{/if}
            </div>
            <form
              class="space-y-3"
              novalidate
              onsubmit={(e) => {
                e.preventDefault();
                void makeCode();
              }}
            >
              {#if runInput.frontServer}
                <div class="space-y-1.5">
                  <Label for={`${uid}-acme`}>Certificate email (optional)</Label>
                  <Input
                    id={`${uid}-acme`}
                    type="email"
                    class="min-h-11 sm:min-h-9"
                    bind:value={acmeEmail}
                    autocomplete="email"
                    spellcheck={false}
                    placeholder="you@example.org"
                    aria-invalid={emailTried && !!emailProblem}
                    aria-describedby={`${uid}-acme-hint`}
                  />
                  <p
                    id={`${uid}-acme-hint`}
                    class={cn(
                      'text-xs',
                      emailTried && emailProblem ? 'text-destructive' : 'text-muted-foreground',
                    )}
                  >
                    {emailTried && emailProblem
                      ? emailProblem
                      : 'Use the contact for the front server’s certificate account. Members never see it.'}
                  </p>
                </div>
              {/if}
              {#if !enrollError}
                <p class="text-muted-foreground text-sm">
                  The private code lasts 30 minutes. Creating it won’t start the installation.
                </p>
                <Button type="submit">Create code</Button>
                <p class="text-muted-foreground text-xs">
                  Already started? Track activation to check progress without a new code.
                </p>
              {/if}
            </form>
          {:else if enroll && codeView}
            {#if codeNow === 'waiting'}
              <p class="text-sm">
                Run this once on the new Debian 12 or 13 server. Omit <code>sudo</code> if you’re signed
                in as root.
              </p>
              <pre
                class="bg-muted/60 rounded-lg border p-3 text-xs leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]"
                data-state={codeNow}>{command}</pre>
              <div class="flex flex-wrap items-center gap-3">
                <CopyButton
                  value={command}
                  label="Copy the command"
                  text="Copy command"
                  class="min-h-11 border-primary bg-primary text-primary-foreground hover:bg-primary/90 hover:text-primary-foreground sm:min-h-9"
                />
                <span class="text-muted-foreground text-xs">
                  {codeHint(codeView, now)} · Keep this code private
                </span>
              </div>
              <p class="text-muted-foreground text-sm" role="status">
                Waiting for {nameParam.value} to connect. Activation opens automatically.
              </p>
              <button
                type="button"
                class="text-primary min-h-11 text-sm underline-offset-4 hover:underline sm:min-h-8"
                disabled={enrolling}
                onclick={() => void makeCode()}
              >
                Make a new code
              </button>
            {:else if codeNow === 'expired'}
              <div class="space-y-2 rounded-lg border p-3 text-sm" role="alert">
                <p class="font-medium">{codeHint(codeView, now)}</p>
                <p>This command no longer works. Make a new code and run the updated command.</p>
                <Button disabled={enrolling} onclick={() => void makeCode()}>
                  Make a new code
                </Button>
              </div>
            {:else}
              <p role="status" class="text-sm">
                {codeHint(codeView, now)}. Waiting for the installer to connect. No need to run it
                again.
              </p>
            {/if}
          {:else if enrolling}
            <p class="text-muted-foreground text-sm" aria-live="polite">Making a code…</p>
          {/if}
          {#if enrollError}
            <p class="text-destructive text-sm" role="alert">
              Could not create the code. {enrollError}
              <button
                type="button"
                class="min-h-11 underline underline-offset-4"
                onclick={() => {
                  enrollError = null;
                  void makeCode();
                }}
              >
                Try again
              </button>
            </p>
          {/if}
        </div>
      {:else}
        <div
          tabindex="-1"
          id={uid + '-install'}
          class="space-y-5 outline-none [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11"
        >
          <section class="space-y-2" aria-labelledby={`${uid}-tok`}>
            <h3 id={`${uid}-tok`} class="flex items-center gap-2 text-sm font-semibold">
              <KeyRound class="text-muted-foreground size-4" aria-hidden="true" />
              1. Choose a registration token
            </h3>
            {#if token}
              {@render code('Save this token now', token, 'Copy the token')}
              <p class="text-muted-foreground text-xs">
                It can enroll only {nameParam.value} on {backend?.name}. Put it in your vault as
                <code class="font-mono">{TOKEN_VAULT_VAR}</code>, then paste it when this asks:
              </p>
              {@render code('Store in Ansible Vault', VAULT_COMMAND, 'Copy the vault command')}
            {:else if ownToken}
              <p class="text-muted-foreground text-sm">
                The role reads it from <code class="font-mono">{TOKEN_VAULT_VAR}</code>. It needs
                the node registration scope for this backend, or the fleet token.
              </p>
              <div class="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" disabled={minting} onclick={mint}>
                  Create token
                </Button>
                {#if tokenInput}
                  <Link
                    href={nodeTokenHref(tokenInput)}
                    class={buttonVariants({ variant: 'ghost', size: 'sm' })}
                  >
                    Make one on the Tokens page
                  </Link>
                {/if}
              </div>
            {:else}
              <p class="text-muted-foreground text-sm">
                A new token only enrolls this node. It has no expiry and is shown once.
              </p>
              <div class="flex flex-wrap gap-2">
                <Button size="sm" disabled={minting || !tokenInput} onclick={mint}>
                  Create token
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onclick={() => {
                    focusInstaller();
                    ownToken = true;
                  }}
                >
                  Use my existing token
                </Button>
              </div>
            {/if}
            {#if mintError}
              <p class="text-destructive text-sm" role="alert">
                Could not create the token. {mintError}
                {#if tokenInput}
                  <Link
                    href={nodeTokenHref(tokenInput)}
                    class="min-h-11 underline underline-offset-4"
                  >
                    Make it on the Tokens page
                  </Link>
                {/if}
              </p>
            {/if}
          </section>
          <section class="space-y-3" aria-label="What to run">
            {@render code(
              '2. Add to your playbook variables',
              newNodeVars(runInput),
              'Copy the vars',
            )}
            {#if runInput.frontServer}
              <p class="text-muted-foreground -mt-1 text-xs">
                Put your own email in <code class="font-mono">remnawave_caddy_email</code>: the
                certificate account of its front server.
              </p>
            {/if}
            {@render code(
              '3. Add to your inventory',
              newNodeInventoryLine(runInput),
              'Copy the inventory line',
            )}
            {#if !runInput.publicAddress}
              <p class="text-muted-foreground text-xs">
                Replace SERVER_ADDRESS with the machine’s address.
              </p>
            {/if}
            {@render code(
              '4. Run on your Ansible host',
              newNodeCommand(runInput),
              'Copy the command',
            )}
          </section>
          <p class="text-muted-foreground text-xs">
            When the node connects, this page switches to activation.
          </p>
        </div>
      {/if}
    {/if}
  {:else}
    <div class="space-y-4 [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11">
      {#if lost}
        <div class="space-y-2 text-sm" role="alert">
          <p>
            Connection lost. The installation may still be running. Check again before repeating it.
          </p>
          <Button
            variant="outline"
            disabled={intents.isFetching}
            onclick={() => void intents.refetch()}
          >
            Try again
          </Button>
        </div>
      {:else}
        {#if live}
          <p class="bg-primary/5 rounded-xl border p-3 text-sm" role="status">
            Members can now use <b>{intent?.mode.name}</b> through <b>{nameParam.value}</b> on {backend?.name ??
              serverSlug}.
          </p>
        {:else if accessHeld}
          <p role="status" class="bg-muted rounded-xl p-3 text-sm">
            {intent?.maintenance
              ? 'Maintenance is still open.'
              : !intent?.modeEnabled
                ? 'This connection mode is off.'
                : 'Member access has not been released.'}
            Review the node before directing members here.
          </p>
        {:else if intent && !stopped}
          <p class="text-body text-sm" role="status">
            {intent.stage === 'activating'
              ? 'Approval received. Members get access once the final checks pass.'
              : awaitingApproval || intent.protection?.need === 'node_not_approved'
                ? 'The machine is connected. Review the addresses before releasing it to members.'
                : 'The machine has registered. Checks and approval still need to finish before members can connect.'}
          </p>
        {/if}
        {#if !accessHeld}<OnlineStages {intent} {fronted} />{/if}
        {#if intent && intent.state === 'blocked'}
          <p class="text-destructive text-sm" role="alert">
            {serverErrorWords(intent.code)} Review the installation output before retrying.
          </p>
        {:else if intent && !fronted && intent.stage === 'machine_ready'}
          <DirectProof slug={serverSlug} {intent} />
        {:else if intent && awaitingApproval}
          <NodeApprovalCard
            slug={serverSlug}
            intentId={intent.id}
            nodeName={intent.name}
            fronted={false}
            maintenance={intent.maintenance}
          />
        {:else if intent && needsFront}
          <div class="bg-card space-y-3 rounded-md border p-3 text-sm">
            <p>
              The machine is ready. Choose provider addresses, test them and approve the node in the
              fronting dialog.
            </p>
            <Button class="max-sm:min-h-11" onclick={() => onFront(serverSlug, intent.nodeUuid)}>
              Front this node
            </Button>
          </div>
        {:else if intent?.protection && fronted}
          <Link
            href={serversPaths.nodes({ run: intent.protection.runId })}
            class={buttonVariants({ variant: 'default', class: 'max-sm:min-h-11' })}
          >
            Open fronting progress
          </Link>
        {:else if !intent}
          <div class="space-y-2 text-sm" role="status">
            {#if way === 'machine' && codeNow === 'expired'}
              <p>The installation code expired. Return to the installer for a new command.</p>
            {:else if way === 'machine' && codeNow === 'used'}
              <p>The installer used the code. Allow 3 to 5 minutes for the node to connect.</p>
            {:else}
              <p>
                Allow 3 to 5 minutes after starting the installation. If the node doesn’t connect,
                check the installation output.
              </p>
            {/if}
            <Button variant="outline" onclick={() => go('run')}>View instructions</Button>
          </div>
        {/if}
      {/if}
    </div>
  {/if}
</StepDialog>
