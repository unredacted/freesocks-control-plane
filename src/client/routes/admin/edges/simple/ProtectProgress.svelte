<script lang="ts">
  /**
   * A guided run's progress: four plain stages, the elapsed time, one live line
   * from the latest event, and the interruption card (one sentence, one button,
   * at most one secondary) when the run needs you. Polls the run every 3 s.
   *
   * The two cards the outside check stops on (`address_unreachable`,
   * `blocked_in`) also offer a quiet third way on: "Check again" (`retry
   * {checkAgain}`) checks the same address afresh and the run carries on if it
   * now passes; "Go live anyway" where checking again is the first choice.
   *
   * An enrolled node's run parks at publish (`node_not_approved`) until its
   * go-live is approved: the card then holds the node's approval card
   * (NodeApprovalCard, the same one the Servers node page shows), and the run
   * carries on by itself once the approval lands.
   *
   * At `try_it` each tick is saved on its own (`continue` with that one
   * confirmation) and "Doesn't work", once confirmed, replaces that one address
   * (`retry {tryAnotherAddress, edgeId}`; refused, nothing removed, when no
   * new address could be created now); the run moves on once every line works. A
   * paused (quarantined) node shows the plain PausedCard; the Live card offers
   * automatic protection while it is off.
   *
   * A new address whose outside check passed while one of its address
   * families could not be tested from anywhere (FCP's own server has no IPv6,
   * say) says so in one quiet line ("not checked from outside over IPv6").
   *
   * With the checks from each country on, a small table (RunCountryTable, one
   * row per transport, one flag column per checked country) says how the new
   * addresses fare as their first round comes back ("checking", then works or
   * blocked); the checks read every 4 s while the run is live.
   *
   * Drawn as the Run step of Front a node (FrontNodeDialog, `layout="dialog"`):
   * action first, then the four stages and country evidence. There the dialog's footer carries
   * Close, Cancel fronting, Try again and Open the node (`onState` tells it
   * the run, and `cancel()` / `tryAgain()` are exported for it); inline (the
   * node page) the same buttons sit under the progress.
   *
   * Props: runId; onClose(); layout?: 'inline' | 'dialog';
   *   onState?: ({ run, busy }) => void   the run as last read, and whether a button's call is under way
   */
  import { untrack } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Check from '@lucide/svelte/icons/check';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import * as Select from '@client/components/ui/select';
  import { router } from '@client/stores/router.svelte';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import {
    automationState,
    hideButton,
    moreDirectWords,
    needButtons,
    runTestLines,
    runNotCheckedLines,
    runPickLines,
    runCountryTable,
    accountNames,
    type AccountNameOf,
    runListenerName,
    type NeedAction,
    type TestItem,
  } from './runWords';
  import {
    cancelSetupRun,
    continueSetupRun,
    edgeConfigQuery,
    edgeCountriesQuery,
    invalidateConfig,
    invalidateOverview,
    patchEdgeConfig,
    relayLookupQuery,
    retrySetupRun,
    setEdgeAutomation,
    setupRunQuery,
    testProviderCredentials,
    thawMaintenance,
    updateRelay,
  } from '@client/lib/edgesApi';
  import { codeLabel, setupRunNeedCopy } from '@client/lib/edgeCodes';
  import type { SetupRunContinueBody, SetupRunRetryBody } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import NodeApprovalCard from '../../servers/components/NodeApprovalCard.svelte';
  import { serversPaths } from '../../servers/lib/routes';
  import CodeNote from '../components/CodeNote.svelte';
  import ProviderAnswer from '../components/ProviderAnswer.svelte';
  import { edgeCountryLines } from '../lib/countryChecks';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { edgesPaths } from '../lib/routes';
  import { countryChip } from '../lib/statusWords';
  import { durationLabel } from '../lib/time';
  import { cn } from '@client/lib/utils';
  import PausedCard from './PausedCard.svelte';
  import { toneOfBadge } from '../../servers/ui/parts';
  import type { SetupRunAdmin } from '@shared/contracts/edges';
  import TestCard from './TestCard.svelte';
  import RunCountryTable from './RunCountryTable.svelte';
  import { PLAIN_STAGES, plainStage, runIsLive } from './runStages';

  interface Props {
    runId: string;
    onClose: () => void;
    layout?: 'inline' | 'dialog';
    onState?: (s: { run: SetupRunAdmin | null; busy: boolean }) => void;
    /** What the steps before this one call each account (Front a node); else the run's own plan. */
    accountNameOf?: AccountNameOf;
  }
  let { runId, onClose, layout = 'inline', onState, accountNameOf }: Props = $props();

  const qc = useQueryClient();
  // Both callers key this component by run ID. The URL clears before the closing
  // dialog unmounts, so a pending refetch must retain the ID it started with.
  const mountedRunId = untrack(() => runId);
  const runQ = setupRunQuery(() => mountedRunId);
  const run = $derived(runQ.data ?? null);
  const live = $derived(run ? runIsLive(run) : false);
  const step = $derived(run ? plainStage(run.stage) : 1);
  const need = $derived(run?.state === 'needs_you' && run.need ? run.need : null);
  const needCopy = $derived(need ? setupRunNeedCopy(need.code) : null);
  const buttons = $derived(need ? needButtons(need.code) : null);
  const latest = $derived(run?.events.at(-1) ?? null);
  const nameOfAccount = $derived(accountNameOf ?? accountNames(run?.plan.accounts ?? []));

  // Elapsed in the current attempt (a retry starts the clock again), ticking while live.
  let now = $state(Date.now());
  $effect(() => {
    if (!live) return;
    const t = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(t);
  });
  const elapsed = $derived(
    run
      ? durationLabel(
          (run.finishedAt ? new Date(run.finishedAt).getTime() : now) -
            new Date(run.attemptStartedAt).getTime(),
        )
      : '',
  );

  // The new addresses from each checked country, as their first round comes back.
  const countriesQ = edgeCountriesQuery({ busy: () => live });
  const countryTable = $derived.by(() => {
    const data = countriesQ.data;
    if (!run || !data?.enabled || data.countries.length === 0) return null;
    const table = runCountryTable(run, (edgeId) =>
      edgeCountryLines(data, edgeId).map((line) => {
        const c = countryChip(line, now, live);
        return { ...c, tone: toneOfBadge(c.tone) };
      }),
    );
    return table.rows.length > 0 ? table : null;
  });

  const refresh = () => {
    void runQ.refetch();
    invalidateOverview(qc);
  };
  const act = createMutation(() => ({
    mutationFn: (job: () => Promise<unknown>) => job(),
    onSuccess: refresh,
  }));
  const retry = (body: SetupRunRetryBody = {}) => act.mutate(() => retrySetupRun(runId, body));
  const cont = (body: SetupRunContinueBody = {}) => act.mutate(() => continueSetupRun(runId, body));

  // try_it: every tick is saved on its own; the run rebuilds the card and moves
  // on once every line works. Between a tick and the rebuilt card (the run is
  // briefly `running` at try_it) the card stays up with its answers locked.
  const lines = $derived(run ? runTestLines(run) : { items: [], done: new Set<string>() });
  const pickLines = $derived(run ? runPickLines(run, nameOfAccount) : []);
  const notChecked = $derived(run ? runNotCheckedLines(run) : []);
  const testing = $derived(
    !!run &&
      run.stage === 'try_it' &&
      lines.items.length > 0 &&
      (need?.code === 'try_it' || run.state === 'running' || run.state === 'waiting'),
  );
  let answerError = $state<string | null>(null);
  let busyLine = $state<string | null>(null);
  async function answer(item: TestItem, job: () => Promise<unknown>): Promise<void> {
    answerError = null;
    busyLine = item.edgeId;
    try {
      await job();
      refresh();
    } catch (e) {
      answerError = edgeErrorMessage(e);
      // A stale binding: the run rebuilds the link, never stamped as shown.
      void runQ.refetch();
    } finally {
      busyLine = null;
    }
  }
  const works = (item: TestItem) =>
    answer(item, () =>
      continueSetupRun(runId, {
        confirmations: [
          {
            edgeId: item.edgeId,
            endpoint: item.endpoint,
            listenerRevision: item.listenerRevision,
            configHash: item.configHash,
          },
        ],
      }).then((r) => {
        if (r.accountTrusted) toast.success('Address tested. Its location is now trusted.');
      }),
    );
  const fails = (item: TestItem) =>
    answer(item, () =>
      retrySetupRun(runId, { tryAnotherAddress: true, edgeId: item.edgeId }).then(() =>
        toast.message('Replacing that address. Test the new one here.'),
      ),
    );

  // A paused node: its relay row for the plain resolver card.
  const pausedRelay = relayLookupQuery(() =>
    need?.code === 'quarantined' && run ? run.relaySlug : null,
  );

  // Live: offer automatic protection while it is off (`config` is read below).
  const turnOnAutomation = () =>
    act.mutate(async () => {
      await setEdgeAutomation(true);
      invalidateConfig(qc);
      toast.success('Automatic replacement is on.');
    });

  // Secondary pickers.
  let choosingAccount = $state(false);
  let choosingMode = $state(false);
  let modeSlug = $state('');
  const modes = adminConnectionModesQuery();
  const config = edgeConfigQuery();
  const family = $derived(need?.detail ?? run?.plan.familiesDisabled[0] ?? null);
  // Replacement on its own (the master switch and automatic rotation); spares kept by hand do not count against it.
  const automation = $derived(config.data ? automationState(config.data.config).replaces : null);

  function perform(action: NeedAction) {
    switch (action) {
      case 'retry':
        return retry();
      case 'retry_another_address':
        return retry({ tryAnotherAddress: true });
      case 'check_again':
        return retry({ checkAgain: true });
      case 'accept_partial':
        return retry({ acceptPartial: true });
      case 'choose_account':
        choosingAccount = true;
        return;
      case 'test_account':
        return act.mutate(async () => {
          const t = await testProviderCredentials(run!.accountId);
          if (!t.ok) throw new Error(t.code ? codeLabel(t.code) : 'The credential test failed.');
          await retrySetupRun(runId, {});
        });
      case 'thaw':
        return act.mutate(async () => {
          await thawMaintenance();
          invalidateConfig(qc);
          await retrySetupRun(runId, {});
        });
      case 'manual_setup':
        // Its origin's page: the first-edge card does it by hand.
        router.navigate(run?.relaySlug ? edgesPaths.relay(run.relaySlug) : edgesPaths.overview());
        return;
      case 'choose_mode':
        choosingMode = true;
        return;
      case 'continue':
        // The test card saves each tick itself.
        return;
      case 'review':
        // The review re-opens below (the delta); nothing to call yet.
        return;
      case 'family':
        return act.mutate(async () => {
          const fam = family;
          const rule = fam ? config.data?.config.render.clients[fam] : undefined;
          if (!fam || !rule) throw new Error('Which client family is off is not known yet.');
          await patchEdgeConfig({ [`render.clients.${fam}`]: { ...rule, enabled: true } });
          invalidateConfig(qc);
          await continueSetupRun(runId, {});
        });
      case 'quarantine':
        if (run?.relaySlug) router.navigate(edgesPaths.relay(run.relaySlug, { tab: 'rotations' }));
        return;
      case 'approve':
        // Reached only without an enrolled node to approve here (an older server
        // answers no `enrolled`): the Servers page has the node's approval.
        router.navigate(serversPaths.nodes());
        return;
    }
  }
  $effect(() => {
    onState?.({ run, busy: act.isPending });
  });
  /** The dialog's Try again (a stopped run). */
  export const tryAgain = () => retry();
  export const cancel = () =>
    act.mutate(async () => {
      const r = await cancelSetupRun(runId);
      toast.message(
        r.disposition === 'deleted'
          ? 'Cancelled. Nothing was changed for members.'
          : r.disposition === 'restore'
            ? 'Cancelled. The direct address is being put back.'
            : r.disposition === 'candidates'
              ? 'Cancelled. The new addresses are dropped. Members keep what they have.'
              : 'Cancelled.',
      );
    });
</script>

{#if runQ.isPending}
  <Skeleton class="h-40 w-full" />
{:else if runQ.isError || !run}
  <AdminListState error={runQ.error} onRetry={() => void runQ.refetch()} />
{:else}
  {@const doneAll = run.state === 'done' || run.state === 'done_unbound'}
  {@const shown = doneAll ? PLAIN_STAGES.length : Math.max(0, step - 1)}
  <div class="space-y-3 [overflow-wrap:anywhere]">
    {#if act.isError || answerError}
      <p role="alert" class="bg-destructive/10 text-destructive rounded-lg p-3 text-sm">
        {answerError ?? edgeErrorMessage(act.error)}
      </p>
    {/if}
    {#if run.state === 'done_unbound'}
      <p class="bg-info-soft rounded-lg p-3 text-sm" role="status">
        Members still use the direct address. Open Addresses and choose Go live to switch them to
        the new addresses.
      </p>
    {:else if need}
      <p class="text-muted-foreground text-sm" role="status">
        {run.nodeName} needs your input. Closing this leaves the run paused.
      </p>
    {:else if run.state === 'cancelled'}
      <p role="status" class="text-sm">
        Cancelled after {elapsed}. Open the node to check its current addresses.
      </p>
    {:else if run.state === 'failed'}
      <p role="status" class="text-sm">
        Stopped after {elapsed}. Check the problem below before trying again.
      </p>
    {:else if live && latest && !testing}
      <p class="text-muted-foreground text-sm" role="status">{codeLabel(latest.code)}.</p>
    {/if}
    {#if run.kind === 'reprotect' && live}
      <p class="text-sm">
        Fronting {run.nodeName} again with new addresses. Members keep the addresses they have until the
        new ones go live.
      </p>
    {/if}

    {#if run.state === 'done'}
      <div class="bg-success-soft space-y-3 rounded-lg p-3 text-sm">
        <p>
          Live after {elapsed}. New subscription downloads use the fronted address. Members who
          copied a configuration by hand need to import it again.
        </p>
        {#if automation === false}
          <div class="border-success/30 space-y-2 border-t pt-3">
            <p class="font-medium">Turn on automatic replacement?</p>
            <p class="text-muted-foreground">
              When an address on a fronted node looks blocked, FCP moves members to a tested spare.
              It keeps one spare per transport, billed by your provider.
            </p>
            <Button class="h-11 sm:h-8" disabled={act.isPending} onclick={turnOnAutomation}>
              Turn on
            </Button>
          </div>
        {/if}
      </div>
    {:else if run.state === 'failed'}
      {#if run.need}
        <CodeNote issue={{ code: run.need.code }} />
      {:else}
        <p class="text-muted-foreground text-sm">
          No reason was reported. Open the node to check its activity.
        </p>
      {/if}
      {#if run.need?.detail}
        <CodeNote compact tone="warning" issue={{ code: run.need.detail }} />
      {/if}
      <ProviderAnswer detail={run.need?.providerAnswer} names />
      {#if layout === 'inline'}
        <div class="flex gap-2">
          <Button disabled={act.isPending} onclick={() => retry()}>Try again</Button>
        </div>
      {/if}
    {:else if testing && need?.code !== 'try_it'}
      <!-- The tick just saved: the run is rebuilding the card. -->
      <div class="bg-warning-soft space-y-3 rounded-lg p-2 text-sm sm:p-3">
        <p class="font-medium">{setupRunNeedCopy('try_it').label}</p>
        <TestCard items={lines.items} done={lines.done} locked onWorks={() => {}} />
      </div>
    {:else if need && needCopy && buttons}
      <div class="bg-warning-soft space-y-3 rounded-lg p-2 text-sm sm:p-3">
        <p class="font-medium">{needCopy.label}</p>
        <!-- The test card carries its own instruction line. -->
        {#if need.code !== 'try_it'}<p>{needCopy.explain}</p>{/if}
        {#if need.code === 'provider_failed' && need.detail}
          <CodeNote compact tone="warning" issue={{ code: need.detail }} />
        {/if}
        {#if need.code === 'provider_failed'}
          <ProviderAnswer detail={need.providerAnswer} names />
        {/if}

        {#if need.code === 'try_it'}
          {#if need.detail === 'reality_key_changed'}
            <CodeNote compact tone="warning" issue={{ code: 'reality_key_changed' }} />
          {/if}
          <TestCard
            items={lines.items}
            done={lines.done}
            busyId={busyLine}
            locked={act.isPending}
            onWorks={(item) => void works(item)}
            onFails={(item) => void fails(item)}
            confirmFails
          />
          {#if buttons.hint}<p class="text-muted-foreground text-xs">{buttons.hint}</p>{/if}
        {:else if need.code === 'review_changed'}
          <p>
            {moreDirectWords(run.reviewDelta.length)}
            <span class="text-muted-foreground">
              {run.reviewDelta.map((d) => d.remark).join(', ')}
            </span>
          </p>
        {:else if need.code === 'quarantined' && pausedRelay.data?.quarantine}
          <!-- Resolving the pause does not wake the run: it carries on through a retry. -->
          <PausedCard relay={pausedRelay.data} onResolved={() => retry()} />
        {/if}

        {#if choosingAccount && run.picks.length > 1}
          <!-- A set: replace one pick (before its addresses are published). -->
          <div class="space-y-3">
            {#each run.picks as from (from.locationId)}
              {@const moving = run.listeners.filter((l) => l.locationId === from.locationId)}
              {@const others = run.plan.accounts
                .filter((a) => a.compatible)
                .flatMap((a) =>
                  a.locations
                    .filter((l) => l.compatible && !run.picks.some((p) => p.locationId === l.id))
                    .filter(() =>
                      moving.every((m) => !a.carries || a.carries.includes(m.listenerKey)),
                    )
                    .map((l) => ({ account: a, location: l })),
                )}
              {#if from.locationId && others.length > 0 && !moving.some((m) => m.published)}
                <fieldset class="space-y-1.5">
                  <legend class="text-xs font-medium">
                    Instead of {from.label ?? 'this location'}
                  </legend>
                  <div class="flex flex-wrap gap-2">
                    {#each others as o (o.location.id)}
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={act.isPending}
                        onclick={() => {
                          choosingAccount = false;
                          retry({ replacePick: { from: from.locationId!, to: o.location.id } });
                        }}
                      >
                        {nameOfAccount(o.account.id, o.account.name)}, {o.location.label}
                      </Button>
                    {/each}
                  </div>
                </fieldset>
              {/if}
            {/each}
          </div>
        {:else if choosingAccount}
          <fieldset class="space-y-2">
            <legend class="text-xs font-medium">Another account or location</legend>
            {#each run.plan.accounts.filter((a) => a.compatible) as a (a.id)}
              {@const where = a.locations.filter((l) => l.compatible)}
              {#if where.length <= 1}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={act.isPending ||
                    (a.id === run.accountId && (where[0]?.id ?? null) === run.locationId)}
                  onclick={() => {
                    choosingAccount = false;
                    retry({ accountId: a.id, ...(where[0] ? { locationId: where[0].id } : {}) });
                  }}
                >
                  {nameOfAccount(a.id, a.name)}
                </Button>
              {:else}
                {#each where as l (l.id)}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={act.isPending || l.id === run.locationId}
                    onclick={() => {
                      choosingAccount = false;
                      retry({ accountId: a.id, locationId: l.id });
                    }}
                  >
                    {nameOfAccount(a.id, a.name)}, {l.label}
                  </Button>
                {/each}
              {/if}
            {/each}
          </fieldset>
        {:else if choosingMode}
          <div class="space-y-2">
            <Select.Root type="single" value={modeSlug} onValueChange={(v) => (modeSlug = v)}>
              <Select.Trigger class="w-full">
                {(modes.data?.modes ?? []).find((m) => m.id === modeSlug)?.label ??
                  'Choose a connection mode'}
              </Select.Trigger>
              <Select.Content>
                {#each modes.data?.modes ?? [] as m (m.id)}
                  <Select.Item value={m.id} label={m.label ?? m.id}>{m.label ?? m.id}</Select.Item>
                {/each}
              </Select.Content>
            </Select.Root>
            <Button
              size="sm"
              disabled={!modeSlug || !run.relayId || act.isPending}
              onclick={() =>
                act.mutate(async () => {
                  await updateRelay(run.relayId!, { qualificationModeSlug: modeSlug });
                  choosingMode = false;
                  await retrySetupRun(runId, {});
                })}
            >
              Use this mode
            </Button>
          </div>
        {:else if need.code === 'review_changed'}
          <div class="flex flex-wrap gap-2">
            <Button
              size="sm"
              disabled={act.isPending}
              onclick={() =>
                cont({
                  approvedHideUuids: [
                    ...run.approvedHideUuids,
                    ...run.reviewDelta.map((d) => d.uuid),
                  ],
                })}
            >
              {hideButton(run.reviewDelta.length)}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              class="h-auto min-h-11 whitespace-normal"
              disabled={act.isPending}
              onclick={() => cont({ keepDirect: true })}
            >
              Keep members on the direct address
            </Button>
          </div>
        {:else if need.code === 'try_it' || (need.code === 'quarantined' && pausedRelay.data?.quarantine)}
          <!-- The card above carries its own answers. -->
        {:else if need.code === 'node_not_approved' && run.enrolled}
          {#if run.enrolled.stage === 'activating'}
            <!-- Approved: the run wakes in a moment and the card would only show a stage blocker. -->
            <p class="text-muted-foreground" role="status">
              Approved. The run carries on in a moment.
            </p>
          {:else}
            <NodeApprovalCard
              slug={run.enrolled.slug}
              intentId={run.enrolled.intentId}
              nodeName={run.nodeName}
              fronted
              onApproved={refresh}
            />
          {/if}
        {:else}
          <div class="flex flex-wrap gap-2">
            <Button
              size="sm"
              class="h-11 sm:h-7"
              disabled={act.isPending}
              onclick={() => perform(buttons.primary.action)}
            >
              {need.code === 'family_disabled' && family
                ? `Turn on for ${family}`
                : need.code === 'node_not_approved'
                  ? 'Open Servers'
                  : buttons.primary.label}
            </Button>
            {#if buttons.secondary}
              <Button
                size="sm"
                variant="ghost"
                disabled={act.isPending}
                onclick={() => perform(buttons.secondary!.action)}
              >
                {buttons.secondary.label}
              </Button>
            {/if}
            {#if buttons.more}
              <Button
                size="sm"
                variant="link"
                class="h-11 px-1 sm:h-7"
                disabled={act.isPending}
                onclick={() => perform(buttons.more!.action)}
              >
                {buttons.more.label}
              </Button>
            {/if}
          </div>
          {#if buttons.hint}<p class="text-muted-foreground text-xs">{buttons.hint}</p>{/if}
        {/if}
      </div>
    {/if}

    {#if run.state !== 'done_unbound'}
      <div
        class="bg-muted h-1.5 overflow-hidden rounded-full"
        role="progressbar"
        aria-label="Progress"
        aria-valuemin={0}
        aria-valuemax={PLAIN_STAGES.length}
        aria-valuenow={shown}
      >
        <div
          class={cn(
            'h-full rounded-full transition-[width] duration-500',
            run.state === 'failed' || run.state === 'cancelled'
              ? 'bg-destructive/70'
              : 'bg-primary',
          )}
          style:width={`${Math.max(6, (shown / PLAIN_STAGES.length) * 100)}%`}
        ></div>
      </div>
      <ol class="divide-y" aria-label="Stages">
        {#each PLAIN_STAGES as label, i (label)}
          {@const n = i + 1}
          {@const state =
            n < step || doneAll
              ? 'done'
              : n === step && live
                ? 'now'
                : n === step && !live && run.state !== 'cancelled'
                  ? 'stopped'
                  : 'todo'}
          <li
            class="grid grid-cols-[22px_minmax(0,1fr)_auto] items-center gap-2 py-1.5 text-[13px]"
          >
            <span class="grid size-[22px] place-items-center" aria-hidden="true">
              {#if state === 'done'}
                <Check class="text-success size-4" />
              {:else if state === 'now' && need}
                <span class="bg-warning size-2 rounded-full"></span>
              {:else if state === 'now'}
                <LoaderCircle class="text-info size-4 animate-spin motion-reduce:animate-none" />
              {:else if state === 'stopped'}
                <span class="bg-destructive size-2 rounded-full"></span>
              {:else}
                <span class="text-muted-foreground">·</span>
              {/if}
            </span>
            <span
              class={cn(
                state === 'now' && 'font-semibold',
                state === 'todo' && 'text-muted-foreground',
              )}
            >
              {label}
              {#if state === 'now'}<span class="sr-only"> (now)</span>{/if}
              {#if state === 'stopped'}<span class="sr-only"> (stopped here)</span>{/if}
            </span>
            <span class="text-muted-foreground font-mono text-xs">
              {#if state === 'now'}{need
                  ? 'Paused'
                  : elapsed}{:else if state === 'stopped'}stopped{/if}
            </span>
          </li>
        {/each}
      </ol>
    {/if}
    {#if pickLines.length > 0}
      <ul class="space-y-0.5 text-sm" aria-label="Locations">
        {#each pickLines as line (line.locationId)}
          <li>{line.text}</li>
        {/each}
      </ul>
    {/if}
    {#if countryTable}
      <RunCountryTable table={countryTable} />
    {/if}
    {#if notChecked.length > 0}
      <ul class="text-muted-foreground space-y-0.5 text-sm" aria-label="Outside check">
        {#each notChecked as line (line.key)}
          <li>{line.text}</li>
        {/each}
      </ul>
    {/if}
    {#if run.reduced.length > 0}
      <p class="text-muted-foreground text-sm">
        Members on {[
          ...new Set(run.reduced.map((r) => runListenerName(run, r.listenerKey) ?? r.listenerKey)),
        ].join(', ')}
        have no backup at another provider.
      </p>
    {/if}
  </div>

  {#if layout === 'inline'}<div class="flex flex-wrap gap-2 pt-2">
      {#if live}
        <Button variant="outline" size="sm" onclick={onClose}>Close</Button>
        <Button variant="ghost" size="sm" disabled={act.isPending} onclick={cancel}>
          {run.kind === 'reprotect' ? 'Cancel, drop the new addresses' : 'Cancel fronting'}
        </Button>
      {:else}
        <Button
          size="sm"
          href={edgesPaths.node(run.relaySlug) + (run.state === 'done_unbound' ? '?tab=ways' : '')}
        >
          {run.state === 'done_unbound' ? 'Open Addresses' : 'Open the node'}
        </Button>
        <Button variant="ghost" size="sm" onclick={onClose}>Close</Button>
      {/if}
    </div>{/if}
{/if}
