<script lang="ts">
  /** Nodes and Settings use the same connection review as first-run setup.
   * Closing leaves a saved backend and any setup run in place. */
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import { Button } from '@client/components/ui/button';
  import { setupQuery } from '@client/lib/serversApi';
  import StepDialog from '../ui/StepDialog.svelte';
  import { setupReady } from '../setup/setupModel';
  import ConnectStep from '../setup/ConnectStep.svelte';
  import { EMPTY_FOOTER, type StepFooter } from '../setup/stepFooter';
  import {
    ADD_BACKEND_WORDS as W,
    addBackendSteps,
    type ConnectionProgress,
  } from '../lib/addBackendWords';
  import type { OriginAccount } from '../lib/setupChange';
  import { shapeWords } from '../lib/words';
  import SetupForm from './SetupForm.svelte';

  interface Props {
    open: boolean;
    accounts: OriginAccount[];
    onDone?: (slug: string | null) => void;
  }
  let { open = $bindable(false), accounts, onDone }: Props = $props();
  let progress = $state<ConnectionProgress>();
  let head = $state({ heading: '', description: '' });
  let footer = $state<StepFooter>(EMPTY_FOOTER);
  let slug = $state<string | null>(null);
  const setup = setupQuery(() => (open ? slug : null));
  const setupRunning = $derived(!!setup.data?.running);
  const setupDone = $derived(setupReady(setup.data));
  let form = $state<ReturnType<typeof SetupForm> | null>(null);
  let formReady = $state(false);
  let formBusy = $state(false);
  const steps = $derived(
    progress
      ? addBackendSteps(progress.type, {
          ...progress.status,
          setup: setupDone ? 'done' : setupRunning || formBusy ? 'running' : 'idle',
        })
      : [],
  );
  const step = $derived(slug ? 'setup' : progress?.reviewing ? 'check' : 'connect');
  const setupHeading = $derived(
    setupDone
      ? 'Backend ready'
      : setupRunning
        ? 'Setting up backend'
        : setup.data?.exists
          ? 'Setup stopped'
          : W.setup.heading,
  );
  const back = $derived(!slug ? footer.back?.run : undefined);
  function close() {
    onDone?.(progress?.slug ?? null);
    open = false;
  }
  const primary = $derived.by(() => {
    if (!slug) return footer.primary;
    if (setupDone) return { label: 'Done', run: close };
    if (!setup.data && setup.isError)
      return { label: 'Try again', run: () => void setup.refetch() };
    if (!setup.data || setupRunning) return null;
    return {
      label: setup.data.established ? 'Change setup' : 'Review setup',
      run: () => form?.request(),
      disabled: !formReady,
      busy: formBusy,
    };
  });
  $effect(() => {
    if (!open) {
      slug = null;
      progress = undefined;
      footer = EMPTY_FOOTER;
      head = { heading: '', description: '' };
    }
  });
</script>

<StepDialog
  bind:open
  onboarding
  onOpenChange={(next) => {
    if (!next) onDone?.(progress?.slug ?? null);
  }}
  title={W.title}
  {steps}
  current={step}
  done={setupDone ? ['setup'] : []}
  onStep={back}
  heading={slug ? setupHeading : head.heading}
  description={slug ? (setup.data?.exists ? null : W.setup.description) : head.description}
  railNote={slug && !setupRunning && !setupDone ? W.addedNote : null}
  onBack={back}
  onContinue={primary?.run}
  continueLabel={primary?.label}
  continueDisabled={!!primary?.disabled}
  continueBusy={!!primary?.busy}
>
  {#snippet footerActions()}
    {#if slug && !setupDone && !setupRunning}
      <Button variant="ghost" onclick={close}>Skip for now</Button>
    {/if}
  {/snippet}
  {#if open && !slug}
    <ConnectStep
      firstRun={false}
      bind:head
      bind:footer
      bind:progress
      onConnected={(r) => {
        if (r.backend === 'outline') close();
        else slug = r.slug;
      }}
    />
  {:else if open && setupDone && setup.data}
    <ol class="divide-y rounded-lg border" data-slot="setup-done">
      <li class="flex items-start gap-3 px-3.5 py-3 text-sm">
        <CircleCheck class="text-success mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <span class="min-w-0 flex-1">
          {setup.data.adopted ? W.setupDone.adopted : W.setupDone.made}
        </span>
        {#if setup.data.profile}
          <span class="text-muted-foreground max-w-1/2 text-end font-mono text-xs">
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
  {:else if open && setup.isError && !setup.data}
    <p role="alert" class="text-destructive text-sm">Could not load setup. The backend is saved.</p>
  {:else if open && !setup.data}
    <p role="status">Loading setup…</p>
  {:else if slug}
    <SetupForm
      bind:this={form}
      bind:ready={formReady}
      bind:busy={formBusy}
      {slug}
      setup={setup.data ?? null}
      {accounts}
      active={open}
      actions={false}
    />
  {/if}
</StepDialog>
