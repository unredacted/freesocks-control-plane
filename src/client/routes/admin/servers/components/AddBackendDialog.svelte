<script lang="ts">
  /**
   * Add a backend, from Nodes ("+ Backend", `?add=backend`): a StepDialog in
   * three steps (../lib/addBackendWords.ts).
   *
   *   Connect        the type on the rail's toggle, then ./BackendConnectFields.svelte
   *                  (shared with Set up FCP): a name, the address and its
   *                  secret; the slug, the place members see, the map, priority,
   *                  the key cap, tiers, Prometheus and Active under Advanced
   *                  (the same logic as the editor under Settings, Backends:
   *                  ../lib/backendForm.ts)
   *   Check          tests the connection, then "Add backend" saves it and
   *                  reads its nodes once (../lib/backendConnector.svelte.ts,
   *                  shared with Set up FCP)
   *   Set up modes   a Remnawave panel only: the setup form (./SetupForm.svelte),
   *                  which turns changes from here on after one line when they
   *                  are off; "Skip for now" leaves it for its card's Set up
   *
   * Closing never undoes anything: a backend once added stays, and a setup
   * run keeps going.
   *
   * Props:
   *   open: boolean (bindable)
   *   accounts: OriginAccount[]               DNS accounts for node hostnames (the setup form)
   *   onDone?: (slug: string | null) => void  closed; the slug of what was added, if anything
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import Circle from '@lucide/svelte/icons/circle';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Button } from '@client/components/ui/button';
  import { setupQuery } from '@client/lib/serversApi';
  import { cn } from '@client/lib/utils';
  import type { BackendId } from '../../../../../shared/contracts/backends';
  import StepDialog from '../ui/StepDialog.svelte';
  import {
    ADD_BACKEND_WORDS as W,
    TYPE_WORDS,
    addBackendSteps,
    checkLines,
    type AddBackendState,
    type AddBackendStep,
  } from '../lib/addBackendWords';
  import {
    NEW_BACKEND,
    backendPayload,
    newBackendProblem,
    slugOf,
    type BackendFormValues,
  } from '../lib/backendForm';
  import { BackendConnector } from '../lib/backendConnector.svelte';
  import type { OriginAccount } from '../lib/setupChange';
  import { shapeWords } from '../lib/words';
  import BackendConnectFields from './BackendConnectFields.svelte';
  import SetupForm from './SetupForm.svelte';

  interface Props {
    open: boolean;
    accounts: OriginAccount[];
    onDone?: (slug: string | null) => void;
  }
  let { open = $bindable(false), accounts, onDone }: Props = $props();
  const qc = useQueryClient();
  const connector = new BackendConnector(qc);

  let v = $state<BackendFormValues>({ ...NEW_BACKEND });
  // The slug follows the name until it is typed under Advanced.
  let slugTyped = $state(false);
  const slug = $derived(slugTyped ? v.slug : slugOf(v.name));
  let advancedOpen = $state(false);
  let step = $state<AddBackendStep>('connect');
  let formProblem = $state<string | null>(null);
  const problem = $derived(formProblem ?? connector.problem);
  let setupState = $state<AddBackendState['setup']>('idle');
  const added = $derived(connector.saved);
  const s = $derived<AddBackendState>({
    name: v.name,
    test: connector.test,
    added: connector.added,
    read: connector.read,
    setup: setupState,
  });

  // Opened again after a close: a blank form (the connector starts a new
  // session, so a request still in flight from the last opening writes nowhere).
  let wasOpen = false;
  $effect(() => {
    if (open && !wasOpen) {
      connector.reset();
      v = { ...NEW_BACKEND };
      slugTyped = false;
      advancedOpen = false;
      step = 'connect';
      formProblem = null;
      setupState = 'idle';
    }
    wasOpen = open;
  });

  const values = (): BackendFormValues => ({ ...v, slug });
  const steps = $derived(addBackendSteps(v.backend, s));

  // --- Check: reach, add, read (../lib/backendConnector.svelte.ts)
  const runTest = () => connector.runTest(values());
  const add = () => connector.add(values());

  function toCheck() {
    formProblem = newBackendProblem(values());
    if (formProblem) return;
    // Back from a failed add: the next press of Add backend tries again.
    if (connector.added === 'failed') {
      connector.added = 'no';
      connector.problem = null;
    }
    try {
      backendPayload(values());
    } catch (e) {
      formProblem = (e as Error).message;
      advancedOpen = true;
      return;
    }
    step = 'check';
    if (connector.test.phase !== 'ok') void runTest();
  }

  // --- Set up modes
  const setup = setupQuery(() => (step === 'setup' && added ? added.slug : null));
  let form = $state<ReturnType<typeof SetupForm> | null>(null);
  let formReady = $state(false);
  let formBusy = $state(false);
  const setupRunning = $derived(setup.data?.running ?? false);
  const setupDone = $derived(!!setup.data?.exists && setup.data.state === 'ready' && !setupRunning);
  $effect(() => {
    setupState = setupDone ? 'done' : setupRunning || formBusy ? 'running' : 'idle';
  });

  function close() {
    open = false;
  }
  function onOpenChange(next: boolean) {
    if (!next) onDone?.(added?.slug ?? null);
  }

  // --- the footer of each step
  const heading = $derived(
    step === 'connect'
      ? W.connect[v.backend].heading
      : step === 'check'
        ? W.check.heading
        : W.setup.heading,
  );
  const description = $derived(
    step === 'connect'
      ? W.connect[v.backend].description
      : step === 'check'
        ? W.check.description
        : W.setup.description,
  );
  const lines = $derived(checkLines(v.backend, s));
  const checkDone = $derived(
    s.added === 'yes' &&
      (v.backend !== 'remnawave' || s.read.phase === 'done' || s.read.phase === 'failed'),
  );

  const primary = $derived.by(
    (): { label: string; run: () => void; disabled: boolean; busy: boolean } => {
      if (step === 'connect')
        return { label: 'Continue', run: toCheck, disabled: false, busy: false };
      if (step === 'check') {
        if (s.added !== 'yes')
          return {
            label: 'Add backend',
            run: () => void add(),
            disabled: s.test.phase !== 'ok',
            busy: s.added === 'running',
          };
        if (v.backend !== 'remnawave')
          return { label: 'Done', run: close, disabled: false, busy: false };
        return {
          label: 'Continue',
          run: () => (step = 'setup'),
          disabled: !checkDone,
          busy: s.read.phase === 'running',
        };
      }
      if (setupDone) return { label: 'See its nodes', run: close, disabled: false, busy: false };
      return {
        label: 'Set up',
        run: () => form?.request(),
        disabled: !formReady,
        busy: formBusy || setupRunning,
      };
    },
  );

  // Back to Connect until the backend is added (a failed add included: on a
  // phone the step rail is not clickable, so Back is the only way to fix a field).
  const back = $derived(
    step === 'check' && (s.added === 'no' || s.added === 'failed')
      ? () => (step = 'connect')
      : undefined,
  );
  const typeMode = $derived(
    step === 'connect' && !added
      ? {
          label: 'Backend type',
          options: (['remnawave', 'outline'] as BackendId[]).map((id) => ({
            id,
            label: TYPE_WORDS[id],
          })),
          value: v.backend,
          onChange: (id: string) => {
            v.backend = id as BackendId;
            connector.untest();
            formProblem = null;
          },
        }
      : undefined,
  );

  // Anything typed in Connect invalidates the last test.
  $effect(() => {
    void v.backend;
    void v.baseUrl;
    void v.apiToken;
    void v.apiUrl;
    void v.websocketEnabled;
    void v.websocketDomain;
    connector.untest();
  });

  const LINE_ICON = {
    done: CircleCheck,
    bad: CircleX,
    running: LoaderCircle,
    todo: Circle,
  } as const;
  const LINE_LOOK = {
    done: 'text-success',
    bad: 'text-destructive',
    running: 'text-info animate-spin',
    todo: 'text-muted-foreground/60',
  } as const;
</script>

<StepDialog
  bind:open
  {onOpenChange}
  title={W.title}
  {steps}
  current={step}
  done={s.setup === 'done' ? ['setup'] : []}
  onStep={added ? undefined : (id) => (step = id as AddBackendStep)}
  mode={typeMode}
  {heading}
  {description}
  railNote={added ? W.addedNote : W.railNote}
  running={setupRunning}
  onBack={back}
  onContinue={primary.run}
  continueLabel={primary.label}
  continueDisabled={primary.disabled}
  continueBusy={primary.busy}
>
  {#snippet footerActions()}
    {#if step === 'check' && s.test.phase === 'failed' && s.added === 'no'}
      <Button variant="outline" onclick={() => void runTest()}>Test again</Button>
    {:else if step === 'setup' && !setupDone && !setupRunning}
      <Button variant="ghost" onclick={close}>Skip for now</Button>
    {/if}
  {/snippet}

  {#if step === 'connect'}
    <form
      class="space-y-4"
      onsubmit={(e) => {
        e.preventDefault();
        toCheck();
      }}
    >
      <BackendConnectFields
        bind:values={v}
        {slug}
        onSlug={(typed) => {
          slugTyped = true;
          v.slug = typed;
        }}
        bind:advancedOpen
        advancedHint={W.advancedHint}
      />
      {#if problem}<p class="text-destructive text-sm" role="alert">{problem}</p>{/if}
      <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
    </form>
  {:else if step === 'check'}
    <ol class="divide-y rounded-lg border" aria-live="polite">
      {#each lines as line (line.id)}
        {@const Icon = LINE_ICON[line.state]}
        <li class="flex items-start gap-3 px-3.5 py-3 text-sm" data-state={line.state}>
          <Icon class={cn('mt-0.5 size-4 shrink-0', LINE_LOOK[line.state])} aria-hidden="true" />
          <span class={cn('min-w-0 flex-1', line.state === 'todo' && 'text-muted-foreground')}>
            {line.label}
            {#if line.state === 'bad' && line.fact}
              <span class="text-destructive mt-0.5 block text-xs">{line.fact}</span>
            {/if}
          </span>
          {#if line.state !== 'bad' && line.fact}
            <span class="text-muted-foreground shrink-0 font-mono text-xs">{line.fact}</span>
          {/if}
        </li>
      {/each}
    </ol>
    {#if problem}<p class="text-destructive mt-3 text-sm" role="alert">{problem}</p>{/if}
  {:else if added && setupDone && setup.data}
    <ol class="divide-y rounded-lg border" data-slot="setup-done">
      <li class="flex items-start gap-3 px-3.5 py-3 text-sm">
        <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <span class="min-w-0 flex-1">
          {setup.data.adopted ? W.setupDone.adopted : W.setupDone.made}
        </span>
        {#if setup.data.profile}
          <span class="text-muted-foreground shrink-0 font-mono text-xs">
            {setup.data.profile.name}
          </span>
        {/if}
      </li>
      {#each setup.data.modes as m (m.slug)}
        <li class="flex items-start gap-3 px-3.5 py-3 text-sm">
          <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <span class="min-w-0 flex-1">{m.name}</span>
          <span class="text-muted-foreground shrink-0 text-xs">{shapeWords(m.shape)}</span>
        </li>
      {/each}
    </ol>
    <p class="text-muted-foreground mt-3 text-sm">{W.setupDone.next}</p>
  {:else if added}
    <SetupForm
      bind:this={form}
      bind:ready={formReady}
      bind:busy={formBusy}
      slug={added.slug}
      setup={setup.data ?? null}
      {accounts}
      active={step === 'setup' && !!setup.data}
      actions={false}
    />
  {/if}
</StepDialog>
