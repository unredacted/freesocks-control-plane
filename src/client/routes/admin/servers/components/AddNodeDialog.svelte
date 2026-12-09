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
   *   1 What it serves   the mode, and the backend when there are several
   *   2 Name             a DNS-label name (the node role's rule) and, behind
   *                      NAT, the machine's public IPv4
   *   3 Run              "With Ansible": a token for this node only
   *                      (`admin:edges:register` bound to this backend and
   *                      name, shown once; "Use my existing token" skips it),
   *                      the vars, an inventory line and the exact deploy run.
   *                      "On the machine": the one-line installer, a single-use
   *                      code good for 30 minutes (made as the tab opens; a
   *                      WebSocket node asks for its certificate email first),
   *                      the curl command with Copy, its expiry and "Make a new
   *                      code". Shown only while a node role release is pinned
   *                      (src/shared/nodeRoleRelease.ts). The code is never in
   *                      the URL; once the installer trades it the rail says
   *                      "code used HH:MM".
   *   4 Online           the five stages (OnlineStages); a direct node is
   *                      proven by FCP's app check (DirectProof, the hand test
   *                      only as its fallback) and approved here (NodeApprovalCard);
   *                      a fronted one ends on "Front this node".
   *
   * Every step lives in the URL (`?add=node&step=&server=&mode=&name=`), so a
   * reload or a closed dialog resumes it; the token and the public address do
   * not. Closing never stops anything: the node page shows the same stages.
   * "Other ways" holds Add by hand and Adopt.
   *
   * Props: backends, onFront(slug, nodeUuid?), onByHand(slug), onAdopt(), onClose()
   *   stepKey?: string      the URL parameter of its step (default `step`; Set up
   *                         FCP holds its own `step`)
   *   frame?: AddNodeFrame  another flow's rail around it (Set up FCP)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Info from '@lucide/svelte/icons/info';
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
    onAdopt: () => void;
    onClose: () => void;
    stepKey?: string;
    frame?: AddNodeFrame;
  }
  let { backends, onFront, onByHand, onAdopt, onClose, stepKey = 'step', frame }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  // --- where the flow is (the URL)
  // svelte-ignore state_referenced_locally
  const stepParam = searchParam(stepKey, 'serves');
  const serverParam = searchParam('server');
  const modeParam = searchParam('mode');
  const nameParam = searchParam('name');
  const step = $derived<AddNodeStep>(
    (ADD_NODE_STEPS as readonly string[]).includes(stepParam.value)
      ? (stepParam.value as AddNodeStep)
      : 'serves',
  );

  // --- step 1: what it serves
  // Picked on step 1; the URL holds the pick once it is made.
  let pickedServer = $state(serverParam.value);
  let pickedMode = $state(modeParam.value);
  const serverSlug = $derived(
    (step === 'serves' ? pickedServer : serverParam.value || pickedServer) ||
      (backends.length === 1 ? backends[0]!.slug : ''),
  );
  const modeSlug = $derived(step === 'serves' ? pickedMode : modeParam.value || pickedMode);
  const backend = $derived(backends.find((b) => b.slug === serverSlug) ?? null);
  const mode = $derived(backend?.modes.find((m) => m.slug === modeSlug) ?? null);
  const fronted = $derived(!!mode && mode.shape.fronting !== 'direct');
  // A mode the backend cannot place yet would never reach members.
  const servable = (m: ModeSetupView) => m.placement === 'bound';

  // --- step 2: name
  let name = $state(nameParam.value);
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

  // The token is bound to one backend and one node name: a change of either
  // (Back, then a new name) makes it useless, so it is dropped, and a mint
  // that answers after the change is thrown away.
  const boundary = $derived(tokenInput ? `${tokenInput.backendId}|${tokenInput.nodeName}` : null);
  let tokenFor = $state<string | null>(null);
  $effect(() => {
    if (token !== null && tokenFor !== boundary) {
      token = null;
      tokenFor = null;
      mintError = null;
    }
  });

  // "On the machine": the install code, shown once and never in the URL. It is
  // tied to the backend, mode, name and public address (and a WebSocket node's
  // certificate email): a change of any drops it, and a late answer is ignored.
  let acmeEmail = $state('');
  let emailTried = $state(false);
  const emailProblem = $derived(acmeEmailProblem(acmeEmail));
  let enroll = $state<{ id: string; code: string; expiresAt: string } | null>(null);
  let enrollFor = $state<string | null>(null);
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
  $effect(() => {
    if (enroll !== null && enrollFor !== enrollKey) {
      enroll = null;
      enrollFor = null;
      enrollError = null;
    }
  });
  async function makeCode() {
    if (!backend || !mode || enrolling) return;
    if (runInput.frontServer) {
      emailTried = true;
      if (emailProblem) return;
    }
    const asked = enrollKey;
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
      if (asked !== enrollKey) return;
      enrollFor = asked;
      enroll = res;
      now = Date.now();
    } catch (e) {
      if (asked === enrollKey) enrollError = apiErrorMessage(e);
    } finally {
      enrolling = false;
    }
  }
  // A direct node's code is made as the tab opens; a WebSocket node asks for its email first.
  $effect(() => {
    if (
      installer &&
      step === 'run' &&
      way === 'machine' &&
      !runInput.frontServer &&
      enrollKey &&
      !enroll &&
      !enrolling &&
      !enrollError
    )
      void makeCode();
  });
  // The expiry line follows the clock while a code is shown.
  $effect(() => {
    if (!enroll) return;
    const timer = setInterval(() => (now = Date.now()), 15_000);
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
    const asked = boundary;
    minting = true;
    mintError = null;
    try {
      const res = await apiClient.post(
        '/api/v1/admin/tokens',
        nodeTokenRequest(tokenInput),
        CreateTokenResponse,
      );
      void qc.invalidateQueries({ queryKey: queryKeys.adminTokens });
      if (asked !== boundary) return;
      tokenFor = asked;
      token = res.plaintext;
      ownToken = false;
    } catch (e) {
      if (asked === boundary) mintError = apiErrorMessage(e);
    } finally {
      minting = false;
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
  const stages = $derived(onlineStages(intent, { fronted }));
  const progress = $derived(stageProgress(stages));
  const live = $derived(intent?.stage === 'live');
  const stopped = $derived(intent?.state === 'blocked');
  // The node called in while the Run step was open: on to Online.
  $effect(() => {
    if (step === 'run' && intent) go('online');
  });

  // --- moving between steps
  function go(to: AddNodeStep) {
    stepParam.value = to === 'serves' ? null : to;
  }
  function next() {
    if (step === 'serves') {
      if (!backend || !mode || !servable(mode)) return;
      setSearchParams({ server: backend.slug, mode: mode.slug, [stepKey]: 'name' });
    } else if (step === 'name') {
      tried = true;
      if (nameProblem || addressProblem) return;
      setSearchParams({ name: name.trim(), [stepKey]: 'run' });
    } else if (step === 'run') {
      go('online');
    } else if (frame) {
      token = null;
      tokenFor = null;
      frame.onFinish();
    } else close();
  }
  const back = $derived(
    step === 'name'
      ? () => go('serves')
      : step === 'run'
        ? () => go('name')
        : step === 'serves'
          ? frame?.onBackOut
          : undefined,
  );
  function close() {
    token = null;
    tokenFor = null;
    enroll = null;
    enrollFor = null;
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
      title: 'What it serves',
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
      title: 'Run',
      ...(stepDone('run')
        ? {
            summary:
              way === 'machine' && codeNow === 'used' && codeView?.usedAt
                ? `code used ${clock(codeView.usedAt)}`
                : intent
                  ? `called in ${clock(intent.registeredAt)}`
                  : token
                    ? 'token made'
                    : 'your own token',
          }
        : {}),
    },
    {
      id: 'online',
      title: 'Online',
      ...(step === 'online'
        ? { note: live ? 'members get it' : `stage ${Math.min(progress.at, 5)} of 5` }
        : {}),
    },
  ]);

  // Inside another flow: this flow's place, as the note on the step that holds it.
  const STEP_TITLES: Record<AddNodeStep, string> = {
    serves: 'What it serves',
    name: 'Name',
    run: 'Run',
    online: 'Online',
  };
  const frameNote = $derived(
    step === 'online'
      ? live
        ? 'members get it'
        : `stage ${Math.min(progress.at, 5)} of 5`
      : `${STEP_TITLES[step]}, ${ADD_NODE_STEPS.indexOf(step) + 1} of ${ADD_NODE_STEPS.length}`,
  );

  const heading = $derived(
    step === 'serves'
      ? 'What will this node serve?'
      : step === 'name'
        ? 'Name the node'
        : step === 'run'
          ? way === 'ansible'
            ? 'Run the node role'
            : 'Run this on the server'
          : live
            ? `${nameParam.value} is live`
            : `Bringing ${nameParam.value} online`,
  );
  const description = $derived(
    step === 'serves'
      ? 'Members pick a mode. The node serves one, on one backend.'
      : step === 'name'
        ? 'Members never see it. FCP finds the node by this name, so keep it.'
        : step === 'run'
          ? way === 'ansible'
            ? 'On your Ansible host, for a fresh Debian 12 or 13 server with a public address.'
            : 'A fresh Debian 12 or 13 server with a public address. The code works once and for 30 minutes.'
          : live
            ? 'Members can get it now.'
            : stopped
              ? 'It stopped on the way.'
              : fronted
                ? 'Usually 3 to 5 minutes, then you front it.'
                : 'Usually 3 to 5 minutes.',
  );
  const continueLabel = $derived(
    step === 'run'
      ? 'I ran it'
      : step === 'online' && frame
        ? frame.finishLabel
        : step === 'online'
          ? live
            ? 'Done'
            : stopped
              ? 'Close'
              : 'Close, keep running'
          : 'Continue',
  );
  const continueDisabled = $derived(
    step === 'serves'
      ? !backend || !mode || !servable(mode)
      : step === 'run'
        ? way === 'machine' && (!enroll || codeNow === 'expired')
        : false,
  );
  const railNote = $derived(
    step === 'online'
      ? null
      : step === 'run'
        ? 'Nothing changes until the command runs on your server.'
        : 'Nothing is made until you run it on the server.',
  );

  const OPT =
    'grid w-full grid-cols-[18px_minmax(0,1fr)_auto] items-start gap-2.5 rounded-[10px] border p-3 text-start outline-none focus-visible:ring-3 focus-visible:ring-ring/50';
</script>

{#snippet code(label: string, value: string, copyLabel: string)}
  <div class="space-y-1.5">
    <div class="flex items-center justify-between gap-2">
      <span class="text-[12.5px] font-semibold">{label}</span>
      <CopyButton {value} label={copyLabel} text="Copy" />
    </div>
    <pre
      class="bg-muted/60 text-body overflow-x-auto rounded-lg border px-3 py-2.5 font-mono text-xs leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">{value}</pre>
  </div>
{/snippet}

{#snippet otherWays()}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger class={buttonVariants({ variant: 'ghost', size: 'sm' })}>
      Other ways
      <ChevronDown class="size-4" aria-hidden="true" />
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="start">
      <DropdownMenu.Item
        disabled={!backend && backends.length !== 1}
        onSelect={() => onByHand(backend?.slug ?? backends[0]!.slug)}
      >
        Add by hand
      </DropdownMenu.Item>
      <DropdownMenu.Item onSelect={onAdopt}>Adopt a node the backend has</DropdownMenu.Item>
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/snippet}

{#snippet footerNote()}
  <!-- On a phone the footer has no room for it: the Online step says the same. -->
  <span class="max-sm:hidden">Waiting for the node…</span>
{/snippet}

{#snippet footerActions()}
  {#if step === 'serves'}
    {@render otherWays()}
  {:else if step === 'online' && intent?.nodeUuid}
    <Link
      href={serversPaths.node(intent.nodeUuid, { backend: serverSlug })}
      class={buttonVariants({ variant: 'outline' })}
    >
      Open the node
    </Link>
  {/if}
{/snippet}

<StepDialog
  open={true}
  page={frame?.page ?? false}
  title={frame?.title ?? 'New node'}
  steps={frame ? frame.steps(frameNote) : steps}
  current={frame?.current ?? step}
  onStep={frame ? frame.onStep : (id) => go(id as AddNodeStep)}
  mode={step === 'run' && installer
    ? {
        label: 'How to run it',
        options: [
          { id: 'machine', label: 'On the machine' },
          { id: 'ansible', label: 'With Ansible' },
        ],
        value: way,
        onChange: (id) => (way = id as 'machine' | 'ansible'),
      }
    : undefined}
  {heading}
  {description}
  {railNote}
  running={step === 'online' && !live && !stopped}
  onBack={back}
  onContinue={next}
  {continueLabel}
  {continueDisabled}
  footerNote={step === 'run' && (way === 'ansible' || !!enroll) ? footerNote : undefined}
  footerActions={step === 'serves' || (step === 'online' && intent?.nodeUuid)
    ? footerActions
    : undefined}
  onOpenChange={(o) => {
    if (!o) close();
  }}
>
  {#if step === 'serves'}
    {#if backends.length === 0}
      <p class="text-muted-foreground text-sm">
        No backend can take a node yet. Set one up and turn on changes from here first.
      </p>
    {:else}
      {#if backends.length > 1}
        <div class="mb-4 space-y-1.5">
          <Label for={`${uid}-backend`}>Backend</Label>
          <select
            id={`${uid}-backend`}
            class="bg-background border-input min-h-11 w-full rounded-md border px-3 py-2 text-sm sm:min-h-9"
            value={serverSlug}
            onchange={(e) => {
              pickedServer = e.currentTarget.value;
              pickedMode = '';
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
        <div class="flex flex-col gap-2" role="radiogroup" aria-label="Mode">
          {#each backend.modes as m (m.slug)}
            {@const on = m.slug === modeSlug}
            {@const ok = servable(m)}
            <button
              type="button"
              role="radio"
              aria-checked={on}
              disabled={!ok}
              class={cn(
                OPT,
                on ? 'border-primary bg-primary/5' : 'bg-card',
                !ok && 'cursor-not-allowed opacity-60',
              )}
              onclick={() => (pickedMode = m.slug)}
            >
              <span
                class={cn(
                  'mt-0.5 size-4 rounded-full border-[1.5px]',
                  on ? 'border-primary border-[5px]' : 'border-border',
                )}
                aria-hidden="true"
              ></span>
              <span class="min-w-0">
                <b class="block text-[13.5px] font-semibold">{m.name}</b>
                <small class="text-muted-foreground text-xs">
                  {ok ? shapeWords(m.shape) : 'Not set up on this backend yet'}
                </small>
              </span>
              <span
                class={cn(
                  'rounded-md border px-2 py-0.5 text-[11.5px]',
                  m.shape.fronting === 'direct' ? 'text-muted-foreground' : 'text-info',
                )}
              >
                {m.shape.fronting === 'direct' ? 'Direct' : 'Fronted'}
              </span>
            </button>
          {/each}
        </div>
        {#if mode && fronted}
          <p class="text-muted-foreground mt-3 text-xs">
            Members reach a fronted node through provider addresses. You front it once it is online.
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
          placeholder="sin-direct-2"
          aria-invalid={tried && !!nameProblem}
          aria-describedby={`${uid}-name-hint`}
        />
        <p
          id={`${uid}-name-hint`}
          class={cn('text-xs', tried && nameProblem ? 'text-destructive' : 'text-muted-foreground')}
        >
          {tried && nameProblem
            ? nameProblem
            : 'Lowercase letters, digits and single hyphens, 3 to 30 characters.'}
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
            : 'Only for a server behind NAT, where its own address is not the public one.'}
        </p>
      </div>
      <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
    </form>
  {:else if step === 'run'}
    {#if way === 'machine'}
      <div class="space-y-3" data-slot="installer">
        {#if runInput.frontServer && !enroll}
          <form
            class="space-y-3"
            novalidate
            onsubmit={(e) => {
              e.preventDefault();
              void makeCode();
            }}
          >
            <div class="space-y-1.5">
              <Label for={`${uid}-acme`}>Email for its certificate (optional)</Label>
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
                  : 'The certificate account of its front server. Members never see it.'}
              </p>
            </div>
            <Button size="sm" type="submit" disabled={enrolling}>Make the code</Button>
          </form>
        {:else if enroll && codeView}
          <pre
            class={cn(
              'bg-muted/60 text-body overflow-x-auto rounded-lg border px-3 py-2.5 font-mono text-xs leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]',
              codeNow === 'expired' && 'text-muted-foreground line-through',
            )}
            data-state={codeNow}>{command.slice(0, -enroll.code.length)}<span
              class="whitespace-nowrap">{enroll.code}</span
            ></pre>
          {#if codeNow !== 'expired'}
            <p class="text-muted-foreground -mt-1 text-xs">Logged in as root? Leave out sudo.</p>
          {/if}
          <div class="flex flex-wrap items-center gap-x-3 gap-y-2">
            {#if codeNow !== 'expired'}
              <CopyButton value={command} label="Copy the command" text="Copy" />
            {/if}
            <span
              class={cn(
                'text-xs',
                codeNow === 'expired' ? 'text-destructive' : 'text-muted-foreground',
              )}
              role={codeNow === 'expired' ? 'alert' : undefined}
            >
              {codeHint(codeView, now)}
              {#if codeNow !== 'used'}
                <span aria-hidden="true">·</span>
                <button
                  type="button"
                  class="text-primary font-medium underline-offset-4 hover:underline disabled:opacity-60"
                  disabled={enrolling}
                  onclick={() => void makeCode()}
                >
                  Make a new code
                </button>
              {/if}
            </span>
          </div>
          <p class="bg-muted/40 flex items-start gap-2 rounded-lg border p-3 text-[13px]">
            <Info class="text-info mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <span>
              It installs the node, connects it to <b class="font-semibold">{backend?.name}</b> and reports
              back here. You can close this window.
            </span>
          </p>
        {:else if enrolling}
          <p class="text-muted-foreground text-sm" aria-live="polite">Making a code…</p>
        {/if}
        {#if enrollError}
          <p class="text-destructive text-sm" role="alert">
            The code was not made: {enrollError}
            <button
              type="button"
              class="underline underline-offset-4"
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
      <div class="space-y-5">
        <section class="space-y-2" aria-labelledby={`${uid}-tok`}>
          <h3 id={`${uid}-tok`} class="flex items-center gap-2 text-sm font-semibold">
            <KeyRound class="text-muted-foreground size-4" aria-hidden="true" />
            1. A token for this node
          </h3>
          {#if token}
            {@render code('Its token, shown once', token, 'Copy the token')}
            <p class="text-muted-foreground text-xs">
              It can enroll only {nameParam.value} on {backend?.name}. Put it in your vault as
              <code class="font-mono">{TOKEN_VAULT_VAR}</code>, then paste it when this asks:
            </p>
            {@render code('Vault it', VAULT_COMMAND, 'Copy the vault command')}
          {:else if ownToken}
            <p class="text-muted-foreground text-sm">
              The role reads it from <code class="font-mono">{TOKEN_VAULT_VAR}</code>. It needs the
              node registration scope for this backend, or the fleet token.
            </p>
            <div class="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" disabled={minting} onclick={mint}>
                Make one here instead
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
              It can enroll only {nameParam.value} on {backend?.name}, nothing else. FCP shows it
              once.
            </p>
            <div class="flex flex-wrap gap-2">
              <Button size="sm" disabled={minting || !tokenInput} onclick={mint}>
                Make the token
              </Button>
              <Button size="sm" variant="ghost" onclick={() => (ownToken = true)}>
                Use my existing token
              </Button>
            </div>
          {/if}
          {#if mintError}
            <p class="text-destructive text-sm" role="alert">
              The token was not made: {mintError}
              {#if tokenInput}
                <Link href={nodeTokenHref(tokenInput)} class="underline underline-offset-4">
                  Make it on the Tokens page
                </Link>
              {/if}
            </p>
          {/if}
        </section>
        <section class="space-y-3" aria-label="What to run">
          {@render code('2. Playbook vars', newNodeVars(runInput), 'Copy the vars')}
          {#if runInput.frontServer}
            <p class="text-muted-foreground -mt-1 text-xs">
              Put your own email in <code class="font-mono">remnawave_caddy_email</code>: the
              certificate account of its front server.
            </p>
          {/if}
          {@render code(
            '3. Inventory line',
            newNodeInventoryLine(runInput),
            'Copy the inventory line',
          )}
          {@render code('4. Run it', newNodeCommand(runInput), 'Copy the command')}
        </section>
        <p class="text-muted-foreground text-xs">
          The role sets the machine up, connects it to {backend?.name} and reports back here. You can
          close this window.
        </p>
      </div>
    {/if}
  {:else}
    <div class="space-y-4">
      <OnlineStages {intent} {fronted} />
      {#if intent && intent.state === 'blocked'}
        <p class="text-destructive text-sm" role="alert">
          {serverErrorWords(intent.code)} Fix it, then run the role again.
        </p>
      {:else if intent && !fronted && intent.stage === 'machine_ready'}
        <DirectProof slug={serverSlug} {intent} />
      {:else if intent && !fronted && (intent.stage === 'candidates_verified' || intent.stage === 'awaiting_approval')}
        <NodeApprovalCard
          slug={serverSlug}
          intentId={intent.id}
          nodeName={intent.name}
          fronted={false}
          maintenance={intent.maintenance}
        />
      {:else if intent && fronted && intent.stage === 'machine_ready' && !intent.protection}
        <div class="bg-card space-y-3 rounded-md border p-3 text-sm">
          <p>
            The machine is ready. Members reach it through provider addresses: front it next, then
            approve it there.
          </p>
          <Button size="sm" onclick={() => onFront(serverSlug, intent.nodeUuid)}>
            Front this node
          </Button>
        </div>
      {:else if !intent && way === 'machine' && codeNow === 'used'}
        <p class="text-muted-foreground text-sm">
          The installer used its code{codeView?.usedAt ? ` at ${clock(codeView.usedAt)}` : ''}.
          Waiting for {nameParam.value} to call in.
        </p>
      {:else if !intent}
        <p class="text-muted-foreground text-sm">
          Waiting for {nameParam.value} to call in. It does as soon as the role reaches FCP.
        </p>
      {/if}
    </div>
  {/if}
</StepDialog>
