<script lang="ts">
  import { useQueryClient } from '@tanstack/svelte-query';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import {
    invalidateServers,
    serverKeys,
    serverSummaryQuery,
    setupQuery,
    startSetup,
  } from '@client/lib/serversApi';
  import type { BackendSetupInput } from '@shared/contracts/servers';
  import ConfirmDialog from '../../edges/components/ConfirmDialog.svelte';
  import ChangesConsent from '../components/ChangesConsent.svelte';
  import { ADD_BACKEND_WORDS } from '../lib/addBackendWords';
  import { codeOf } from '../lib/run';
  import { serverErrorWords, shapeWords } from '../lib/words';
  import { setupInputOf } from '../lib/setupChange';
  import { membersProblem, setupReady } from './setupModel';
  import { setupModeName } from './setupNames';
  import SetupProgress from './SetupProgress.svelte';
  import { EMPTY_FOOTER, type StepFooter } from './stepFooter';

  interface Props {
    slug: string;
    modes: BackendSetupInput['modes'];
    originDns: BackendSetupInput['originDns'];
    adopt: boolean;
    useSaved: boolean;
    onNext: () => void;
    footer?: StepFooter;
    head?: { heading: string; description: string };
  }
  let {
    slug,
    modes,
    originDns,
    adopt,
    useSaved,
    onNext,
    footer = $bindable(EMPTY_FOOTER),
    head = $bindable({ heading: '', description: '' }),
  }: Props = $props();
  const qc = useQueryClient();
  const catalog = adminConnectionModesQuery();
  const summary = serverSummaryQuery();
  const manageOn = $derived(summary.data?.config['manage.enabled'] ?? false);
  const setup = setupQuery(() => slug);
  const view = $derived(setup.data ?? null);
  const ready = $derived(setupReady(view));
  const stopped = $derived(!!view?.exists && !view.running && !ready);
  const saved = $derived(view && (useSaved || ready || view.running) ? setupInputOf(view) : null);
  const plan = $derived(saved ?? { profileName: 'FreeSocks-Config', modes, originDns });
  // A fresh review link still needs the selections from step two. Retry
  // an existing request intact, including custom transports and per-mode lists.
  const missing = $derived(
    saved
      ? null
      : membersProblem(
          modes.map((m) => m.slug),
          modes.some((m) => !!m.familySlug),
          !!originDns,
        ),
  );
  const adopting = $derived(adopt || !!view?.adopted);
  let sending = $state(false);
  let refused = $state<string | null>(null);
  let confirmAdopt = $state(false);

  async function start(confirmed = false) {
    if (sending || !view || view.running || ready || !manageOn || missing) return;
    sending = true;
    refused = null;
    try {
      const result = await startSetup(slug, { ...plan, adopt: confirmed || adopting });
      qc.setQueryData(serverKeys.setup(slug), result);
    } catch (e) {
      const code = codeOf(e);
      if (code === 'servers.adopt_required' && !confirmed) confirmAdopt = true;
      else refused = serverErrorWords(code);
    } finally {
      sending = false;
      invalidateServers(qc);
    }
  }

  $effect(() => {
    head = {
      heading: ready
        ? 'Ready to add a node'
        : view?.running
          ? 'Setting up backend'
          : stopped
            ? 'Setup stopped'
            : 'Review setup',
      description: ready
        ? 'Connect a machine to start serving members.'
        : view?.exists
          ? ''
          : adopting
            ? 'FCP will manage the existing profile and set up the selected modes.'
            : 'FCP will create a profile, a transport and group for each mode, and install app templates.',
    };
    footer = {
      ...EMPTY_FOOTER,
      primary: ready
        ? { label: 'Add a node', run: onNext }
        : !manageOn || view?.running || !view
          ? null
          : {
              label: sending ? 'Starting…' : stopped ? 'Try again' : 'Set up',
              run: () => void start(),
              busy: sending,
              disabled: !!missing || !plan.modes.length,
            },
    };
  });
</script>

<div class="space-y-4 text-sm [overflow-wrap:anywhere]">
  {#if view?.exists}<SetupProgress {view} />{/if}
  {#if missing && modes.length}
    <p role="alert" class="text-warning">Go back to finish the requirements. {missing}</p>
  {/if}
  {#if refused}<p class="text-destructive" role="alert">{refused}</p>{/if}
  {#if !ready && !view?.running}
    {#if adopting}
      <div class="bg-warning/10 space-y-1 rounded-xl border p-4">
        <b>Adopt {slug}</b>
        <p>{ADD_BACKEND_WORDS.adoption}</p>
      </div>
    {/if}
    <ChangesConsent />
  {/if}
  <div class="bg-card divide-y rounded-xl border">
    <dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-2 p-4">
      <dt class="text-muted-foreground">Backend</dt>
      <dd class="font-medium">{slug}</dd>
      <dt class="text-muted-foreground">Profile</dt>
      <dd>{plan.profileName}</dd>
      {#if plan.originDns}
        <dt class="text-muted-foreground">DNS zone</dt>
        <dd>
          {view?.originDns?.zoneId === plan.originDns.zoneId
            ? view?.originDns?.zoneName
            : plan.originDns.zoneId}
        </dd>
      {/if}
    </dl>
    {#each plan.modes as mode}
      <div class="space-y-1 p-4">
        <b>{setupModeName(mode.slug, catalog.data)}</b>
        <p class="text-muted-foreground">
          {shapeWords(mode.shape)}{mode.familySlug ? ' · SNI list ' + mode.familySlug : ''}
        </p>
      </div>
    {:else}
      <p class="p-4">Go back and choose at least one mode.</p>
    {/each}
  </div>
</div>

<ConfirmDialog
  bind:open={confirmAdopt}
  title="Adopt this backend?"
  body={ADD_BACKEND_WORDS.adoption}
  typed={slug}
  confirmLabel="Adopt"
  danger
  onConfirm={() => {
    confirmAdopt = false;
    void start(true);
  }}
/>
