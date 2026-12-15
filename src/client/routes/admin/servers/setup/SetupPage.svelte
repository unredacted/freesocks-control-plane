<script lang="ts">
  /**
   * Set up FCP (`/admin/setup`, docs/servers.md "Set up FCP"): the first-run
   * flow as one step dialog that is the whole page (no admin chrome behind
   * it). Five steps on the rail, one primary button each (setupModel.ts):
   *
   *   1 Connect your backend      ./ConnectStep.svelte
   *   2 How members connect       ./MembersStep.svelte
   *   3 Review and set up         ./RunStep.svelte
   *   4 Add your first node       ../components/AddNodeDialog.svelte inside this rail
   *   5 Provider addresses        ./ReachStep.svelte (optional, "Skip for now")
   *     Done                      ./DoneStep.svelte
   *
   * It opens on its own after sign-in while no backend exists
   * (./setupAutoOpen.svelte.ts), the Overview's Getting started resumes it, and
   * it can be run again. A closed tab keeps its place: the step and what step 2
   * picked are in the URL (`?step=&backend=&modes=&list=&dns=&zone=&adopt=`; Add a node
   * keeps its own under `?nodeStep=&server=&mode=&name=`), and with no step in
   * the URL it opens on the first one not done (`resumeStep`). Closing it goes
   * to the Overview; nothing it started stops.
   */
  import { untrack } from 'svelte';
  import { Button } from '@client/components/ui/button';
  import { attentionQuery, edgeSummaryQuery } from '@client/lib/edgesApi';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import {
    intentsQuery,
    serverSummaryQuery,
    serverTreeQuery,
    setupQuery,
  } from '@client/lib/serversApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { router } from '../../../../stores/router.svelte';
  import AddNodeDialog, { type AddNodeBackend } from '../components/AddNodeDialog.svelte';
  import ChangesConsent from '../components/ChangesConsent.svelte';
  import { frontedCount } from '../overview/overviewModel';
  import { serversPaths } from '../lib/routes';
  import StepDialog from '../ui/StepDialog.svelte';
  import ConnectStep from './ConnectStep.svelte';
  import DoneStep from './DoneStep.svelte';
  import MembersStep from './MembersStep.svelte';
  import ReachStep from './ReachStep.svelte';
  import RunStep from './RunStep.svelte';
  import {
    SETUP_BACKEND_SLUG,
    SETUP_RAIL,
    STEP_TITLES,
    isSetupStep,
    originDnsFor,
    parseModes,
    resumeStep,
    setupModesFor,
    setupRail,
    setupReady,
    supportsSetup,
    type SetupStep,
  } from './setupModel';
  import { markSetupSeen } from './setupAutoOpen.svelte';
  import { setupModeName } from './setupNames';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';
  import { SETUP_WORDS as W } from './setupWords';

  // Seen once: it does not open on its own again in this tab.
  markSetupSeen();

  // --- the URL
  const stepParam = searchParam('step');
  const backendParam = searchParam('backend');
  const modesParam = searchParam('modes');
  const listParam = searchParam('list');
  const adoptParam = searchParam('adopt');
  const dnsParam = searchParam('dns');
  const zoneParam = searchParam('zone');

  // --- what is there
  const summary = serverSummaryQuery();
  const instances = $derived(summary.data?.instances ?? []);
  const backend = $derived(
    backendParam.value
      ? (instances.find((i) => i.slug === backendParam.value) ?? null)
      : (instances.find((i) => i.slug === SETUP_BACKEND_SLUG && supportsSetup(i)) ??
          instances.find(supportsSetup) ??
          instances.find((i) => i.backend === 'remnawave') ??
          instances[0] ??
          null),
  );
  const remnawave = $derived(backend?.backend === 'remnawave');
  const panelSlug = $derived(backend && supportsSetup(backend) ? backend.slug : null);
  const setup = setupQuery(() => panelSlug);
  const tree = serverTreeQuery(() => panelSlug);
  const intents = intentsQuery(() => panelSlug);
  const attention = attentionQuery();
  const liveIntents = $derived((intents.data?.intents ?? []).filter((i) => !i.retirement));
  const nodeCount = $derived(
    tree.data || intents.data ? Math.max(tree.data?.nodes.length ?? 0, liveIntents.length) : null,
  );
  const setUp = $derived(setupReady(setup.data));
  const blocked = $derived(backend && remnawave && !supportsSetup(backend));
  let choosingOutline = $state(false);
  const outline = $derived(backend?.backend === 'outline');
  const manageOn = $derived(summary.data?.config['manage.enabled'] ?? false);

  // --- where the flow is
  const loaded = $derived(
    !!summary.data && (!panelSlug || (!!setup.data && (!!tree.data || tree.isError))),
  );
  const step = $derived.by((): SetupStep | null => {
    if (blocked) return 'connect';
    if (summary.data && stepParam.value === 'connect') return 'connect';
    if (!loaded) return null;
    if (outline) return stepParam.value === 'done' ? 'done' : 'connect';
    if (!backend) return 'connect';
    if (isSetupStep(stepParam.value)) return stepParam.value;
    return resumeStep({
      backend: backend ? { slug: backend.slug } : null,
      setup: setup.data ?? null,
      nodes: nodeCount,
      adoptPending:
        !!backend &&
        !setup.data?.exists &&
        adoptParam.value !== '1' &&
        (tree.data?.nodes.length ?? 0) > 0,
    });
  });
  // Where it resumed is written into the URL once, so the step stays put while
  // it makes what the next one looks for (a backend added in step 1).
  $effect(() => {
    if (step && !isSetupStep(untrack(() => stepParam.value))) stepParam.value = step;
  });
  function go(to: SetupStep, extra: Record<string, string | null> = {}) {
    setSearchParams({ step: to, ...extra });
  }

  // A bare resume must retry the saved setup, including custom modes and
  // per-mode lists. Only a new selection in Members replaces that request.
  let useSaved = $state(untrack(() => !modesParam.value));
  // --- step 2's picks, kept in the URL
  let modes = $state<string[]>(
    untrack(() => (modesParam.value ? parseModes(modesParam.value) : ['privacy-reality'])),
  );
  let listSlug = $state<string | null>(untrack(() => listParam.value || null));
  // The zone for WebSocket node hostnames (step 2 asks for it when WebSocket is picked).
  let origin = $state(
    untrack(() => ({ accountId: dnsParam.value || '', zoneId: zoneParam.value || '' })),
  );
  $effect(() => {
    const { accountId, zoneId } = origin;
    if (untrack(() => dnsParam.value) !== accountId) dnsParam.value = accountId;
    if (untrack(() => zoneParam.value) !== zoneId) zoneParam.value = zoneId;
  });
  // Back from a resumed run restores the original picks for the editable
  // wizard fields. The retry itself keeps the complete stored request.
  let restored = false;
  $effect(() => {
    const view = setup.data;
    if (restored || !useSaved || !view?.exists || step !== 'setup') return;
    restored = true;
    modes = parseModes(view.modes.map((m) => m.slug).join(','));
    listSlug = view.modes.find((m) => m.familySlug)?.familySlug ?? null;
    if (view.originDns)
      origin = { accountId: view.originDns.accountId, zoneId: view.originDns.zoneId };
  });
  // Written once step 2 has been seen, so step 1's address stays clean.
  $effect(() => {
    const v = modes.join(',');
    if (step !== 'members' && (step !== 'setup' || useSaved)) return;
    if (untrack(() => modesParam.value) !== v) modesParam.value = v;
  });
  $effect(() => {
    const v = listSlug ?? '';
    if (untrack(() => listParam.value) !== v) listParam.value = v;
  });
  // Named as Connection modes names them (setupNames.ts).
  const catalog = adminConnectionModesQuery();
  const modeTitles = $derived(
    ((setUp || (step === 'setup' && useSaved && setup.data?.exists)) && setup.data
      ? setup.data.modes.map((m) => m.slug)
      : modes
    ).map((m) => setupModeName(m, catalog.data)),
  );

  // --- step 4: Add a node, in this rail
  const nodeBackends = $derived<AddNodeBackend[]>(
    backend && !blocked && setup.data && setUp && manageOn
      ? [
          {
            id: backend.id,
            slug: backend.slug,
            name: backend.name,
            modes: setup.data.modes,
            takenNames: [
              ...(tree.data?.nodes.map((n) => n.name) ?? []),
              ...liveIntents.map((i) => i.name),
            ],
          },
        ]
      : [],
  );
  const firstNode = $derived(liveIntents[0]?.name ?? tree.data?.nodes[0]?.name ?? null);

  // --- the rail
  // A provider address on a different backend cannot complete step five.
  const edges = edgeSummaryQuery();
  const reached = $derived.by(() => {
    const ids = new Set(
      (edges.data?.relays ?? []).flatMap(({ relay }) =>
        relay.origin.kind !== 'manual' && relay.origin.backendServerId === backend?.id
          ? [relay.id]
          : [],
      ),
    );
    return frontedCount((attention.data?.origins ?? []).filter((row) => ids.has(row.relayId))) > 0;
  });
  const rail = $derived(
    setupRail(step ?? 'connect', {
      backendName: backend?.name ?? null,
      modeTitles,
      setUp,
      nodeName: firstNode,
      reached,
    }),
  );
  const railFor = (note: string) => rail.map((s) => (s.id === 'node' ? { ...s, note } : s));
  const back = (to: SetupStep) => () => go(to);
  // A done step on the rail opens again (each shows what it did).
  const onStep = (id: string) => {
    if (isSetupStep(id)) go(id, id === 'members' ? { part: 'choose' } : {});
  };

  // --- the current step's footer and heading (each step fills them)
  let footer = $state<StepFooter>(EMPTY_FOOTER);
  let head = $state({ heading: '', description: '' });

  function close() {
    router.navigate(serversPaths.overview());
  }

  const backOf = $derived<Record<SetupStep, (() => void) | undefined>>({
    connect: undefined,
    members: back('connect'),
    setup: back('members'),
    node: back('setup'),
    reach: back('node'),
    done: undefined,
  });
  // Steps 2 to 4 need a Remnawave panel, step 4 a panel that is set up with
  // changes on: opened before that (a link, the rail), the step says what is
  // missing and goes back to where it is made.
  const missing = $derived.by((): 'connect' | 'setup' | 'done' | null => {
    if (step !== 'setup' && step !== 'node' && step !== 'members') return null;
    if (!backend) return 'connect';
    if (!remnawave) return 'done';
    if (step === 'node' && nodeBackends.length === 0) return 'setup';
    return null;
  });
  $effect(() => {
    if (blocked) {
      head = { heading: 'Backend unavailable for setup', description: backend?.name ?? '' };
      footer = {
        ...EMPTY_FOOTER,
        primary: {
          label: 'Review backend settings',
          run: () => router.navigate(serversPaths.backends({ backend: backend?.slug })),
        },
      };
      return;
    }
    if (!missing) return;
    const to = missing;
    head = { heading: STEP_TITLES[step!], description: '' };
    footer =
      to === 'setup' && setUp && !manageOn
        ? EMPTY_FOOTER
        : { ...EMPTY_FOOTER, primary: { label: STEP_TITLES[to], run: () => go(to) } };
  });
  const leftButton = $derived(
    footer.back ??
      (step && !blocked && !missing ? backOf[step] && { label: 'Back', run: backOf[step]! } : null),
  );
</script>

<!-- The dialog is the page: no admin header or menu behind it, only "Loading…" until the step is known. -->
{#if !step}
  <div class="mx-auto max-w-md space-y-4 p-8 text-center text-sm">
    {#if summary.isError || setup.isError}
      <p role="alert">Could not load backend setup. Check your connection and try again.</p>
      <Button onclick={() => (summary.isError ? summary.refetch() : setup.refetch())}>
        Try again
      </Button>
      <Button variant="outline" onclick={close}>Open Overview</Button>
    {:else}<p role="status">Loading…</p>{/if}
  </div>
{/if}

{#snippet extras()}
  {#each footer.extras as x (x.label)}
    <Button
      variant={x.variant ?? 'outline'}
      onclick={x.run}
      disabled={x.disabled || x.busy}
      aria-busy={x.busy || undefined}
    >
      {x.label}
    </Button>
  {/each}
{/snippet}
{#snippet note()}<span class="max-sm:hidden">{footer.note}</span>{/snippet}

{#if step === 'node' && nodeBackends.length > 0}
  <AddNodeDialog
    backends={nodeBackends}
    stepKey="nodeStep"
    frame={{
      title: W.title,
      steps: railFor,
      current: 'node',
      onStep,
      onBackOut: back('setup'),
      onFinish: () => go('reach'),
      finishLabel: W.node.finish,
      page: true,
    }}
    onFront={(slug, node) => setSearchParams({ step: 'reach', front: '1', backend: slug, node })}
    onByHand={() => router.navigate(serversPaths.nodes({ backend: backend?.slug }))}
    onAdopt={() => router.navigate(serversPaths.nodes({ backend: backend?.slug, add: 'node' }))}
    onClose={close}
  />
{:else if step}
  <StepDialog
    open={true}
    page
    onboarding
    title={W.title}
    steps={outline || (step === 'connect' && choosingOutline) ? rail.slice(0, 1) : rail}
    current={step}
    done={step === 'done' ? [...SETUP_RAIL] : []}
    onStep={step === 'connect' || blocked || footer.primary?.busy ? undefined : onStep}
    heading={head.heading || STEP_TITLES[step]}
    description={head.description || null}
    railNote={step === 'connect' && !backend && !choosingOutline ? W.railNote : null}
    onBack={footer.primary?.busy ? undefined : leftButton?.run}
    backLabel={leftButton?.label}
    onContinue={footer.primary?.run}
    continueLabel={footer.primary?.label}
    continueDisabled={!!footer.primary?.disabled}
    continueBusy={!!footer.primary?.busy}
    footerNote={footer.note ? note : undefined}
    footerActions={footer.extras.length > 0 ? extras : undefined}
    onOpenChange={(o) => {
      if (!o) close();
    }}
  >
    {#key step}
      {#if blocked}
        <p>
          {backend?.isActive
            ? 'This backend is read only. FCP cannot set up its modes or add a node.'
            : 'This backend is switched off. Enable it in Settings to continue.'}
        </p>
      {:else if step === 'connect'}
        <ConnectStep
          bind:choosingOutline
          existing={backend
            ? { slug: backend.slug, name: backend.name, backend: backend.backend }
            : null}
          adopted={adoptParam.value === '1'}
          established={!!setup.data?.established}
          onConnected={(r) =>
            go(r.backend === 'remnawave' ? 'members' : 'done', {
              backend: r.slug,
              adopt: r.adopt ? '1' : null,
            })}
          bind:footer
          bind:head
        />
      {:else if step === 'members' && !missing}
        <MembersStep
          bind:modes
          bind:listSlug
          bind:origin
          {setUp}
          configured={setup.data?.modes.map((m) => m.slug) ?? []}
          onNext={() => {
            useSaved = false;
            go('setup');
          }}
          bind:footer
          bind:head
        />
      {:else if step === 'setup' && panelSlug}
        <RunStep
          slug={panelSlug}
          {useSaved}
          modes={setupModesFor(modes, listSlug)}
          originDns={originDnsFor(modes, origin)}
          adopt={adoptParam.value === '1'}
          onNext={() => go('node')}
          bind:footer
          bind:head
        />
      {:else if step === 'reach'}
        <ReachStep
          {reached}
          backendSlug={panelSlug}
          onNext={() => go('done')}
          bind:footer
          bind:head
        />
      {:else if step === 'done'}
        <DoneStep {outline} onOverview={close} bind:footer bind:head />
      {:else if missing}
        <!-- A step that needs what an earlier one makes: say so, and go back to it. -->
        <div class="space-y-3">
          <p class="text-muted-foreground text-sm">
            {setUp && !manageOn
              ? 'Allow changes to add a node to this backend.'
              : W.missing[missing]}
          </p>
          {#if setUp && !manageOn}<ChangesConsent />{/if}
        </div>
      {/if}
    {/key}
  </StepDialog>
{/if}
