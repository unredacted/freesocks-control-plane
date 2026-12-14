<script lang="ts">
  /**
   * Add a location to a node, one step at a time (StepDialog; words and the
   * pure choices in ./addLocationWords.ts):
   *
   *   1. Account    the accounts that can front this node as cards, the ones
   *                 that cannot (a load balancer on a WebSocket node, failed
   *                 credentials) greyed with why; "Add a provider account"
   *                 opens ProviderAccountDialog on top.
   *   2. Location   that account's places: its locations that carry one of the
   *                 node's transports (one is picked for you when it is the
   *                 only one), the regions its key reaches (`RegionPicks`:
   *                 picking one makes the location) and "New location in this
   *                 account" (`LocationPicker`).
   *   3. Review     what is made, what happens next, the trust state and the
   *                 price of one address; "Add location" posts the node's set
   *                 change (`POST relays/{id}/providers {add}`).
   *   4. Progress   the run it started (ProtectProgress), and which countries
   *                 the location is meant for (MeantForDialog, the same dialog
   *                 as the account's Locations tab).
   *
   * `account` (and `location`) start the flow on that account's places (or
   * straight on Review): the account page's "Use on a node" links here.
   *
   * Props:
   *   open: boolean                  (bindable)
   *   relay: { id, slug, name }      the node (its origin)
   *   busy: boolean                  a run or a rotation holds the node: nothing can be added
   *   nameOf?: (listenerKey) => string
   *   account?: string | null        start on this account's places
   *   location?: string | null       ...and with this location picked
   *   onClose?: () => void           the dialog closed (the caller clears its URL keys)
   */
  import { untrack } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Plus from '@lucide/svelte/icons/plus';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { countryName } from '@client/lib/countries';
  import { cn } from '@client/lib/utils';
  import {
    changeProviderSet,
    invalidateProviders,
    invalidateRelay,
    providersQuery,
    relayProvidersQuery,
  } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import StepDialog from '../../servers/ui/StepDialog.svelte';
  import CodeNote from '../components/CodeNote.svelte';
  import EdgeCostLine from '../components/EdgeCostLine.svelte';
  import LocationPicker from '../forms/LocationPicker.svelte';
  import ProviderAccountDialog from '../forms/ProviderAccountDialog.svelte';
  import RegionPicks from '../forms/RegionPicks.svelte';
  import { edgeErrorIssue, edgeErrorMessage } from '../lib/edgeErrors';
  import { providerLabel } from '../lib/format';
  import MeantForDialog from '../providers/MeantForDialog.svelte';
  import ProtectProgress from './ProtectProgress.svelte';
  import {
    ADD_LOCATION_WORDS as W,
    accountChoices,
    addLocationSteps,
    onlyPlace,
    placeChoices,
    reviewWords,
    type AddLocationStep,
  } from './addLocationWords';

  interface Props {
    open: boolean;
    relay: { id: string; slug: string; name: string };
    busy: boolean;
    nameOf?: (listenerKey: string) => string;
    account?: string | null;
    location?: string | null;
    onClose?: () => void;
  }
  let {
    open = $bindable(false),
    relay,
    busy,
    nameOf,
    account: presetAccount = null,
    location: presetLocation = null,
    onClose,
  }: Props = $props();

  const uid = $props.id();
  const qc = useQueryClient();
  const setQ = relayProvidersQuery({
    slug: () => (open ? relay.slug : null),
    id: () => (open ? relay.id : null),
    rotating: () => busy,
  });
  const providers = providersQuery();
  const view = $derived(setQ.data ?? null);
  const accounts = $derived(providers.data?.accounts ?? []);

  let step = $state<AddLocationStep>('account');
  let accountId = $state<string | null>(null);
  let chosen = $state<string | null>(null);
  /** The location form is open on step 2. */
  let making = $state(false);
  let addingAccount = $state(false);
  let runId = $state<string | null>(null);
  let meantOpen = $state(false);

  const choices = $derived(view ? accountChoices(view, accounts) : []);
  const account = $derived(accounts.find((a) => a.id === accountId) ?? null);
  const accountChoice = $derived(choices.find((c) => c.id === accountId) ?? null);
  const places = $derived(
    view && accountId ? placeChoices(view, accountId) : { locations: [], regions: [] },
  );
  /** The picked location as the account list has it (a location just made is there first). */
  const location = $derived(account?.locations.find((l) => l.id === chosen) ?? null);
  const available = $derived(view?.available.find((x) => x.locationId === chosen) ?? null);
  const review = $derived(
    chosen && (location || available)
      ? reviewWords(
          {
            label: location?.label ?? available?.label ?? '',
            accountName: account?.name ?? available?.accountName ?? '',
            provider: account?.provider ?? available?.provider ?? '',
            qualified: location?.qualified ?? available?.qualified ?? false,
            carries: available?.carries ?? [],
          },
          nameOf,
        )
      : null,
  );

  const change = createMutation(() => ({
    mutationFn: (locationId: string) => changeProviderSet(relay.id, { add: [locationId] }),
    onSuccess: (r) => {
      invalidateRelay(qc, relay.slug);
      runId = r.runId ?? null;
      if (!r.runId) toast.success(W.run.saved);
      step = 'run';
    },
  }));
  const issue = $derived(change.error ? edgeErrorIssue(change.error) : null);

  // Opening starts afresh, on the preset account (and location) when there is one.
  $effect(() => {
    if (!open) return;
    untrack(() => {
      step = 'account';
      accountId = null;
      chosen = null;
      making = false;
      runId = null;
      created = null;
      createdRefused = null;
      change.reset();
    });
  });
  let presetDone = $state(false);
  $effect(() => {
    if (!open) {
      presetDone = false;
      return;
    }
    if (presetDone || !presetAccount || !view || providers.isPending) return;
    presetDone = true;
    untrack(() => {
      const c = choices.find((x) => x.id === presetAccount);
      if (!c?.pickable) return;
      pickAccount(c.id);
      const found = placeChoices(view, c.id).locations.find((l) => l.locationId === presetLocation);
      if (found) {
        chosen = found.locationId;
        step = 'review';
      }
    });
  });

  // One account that can front the node is chosen for you.
  $effect(() => {
    if (!open || step !== 'account' || accountId) return;
    const pickable = choices.filter((c) => c.pickable);
    if (pickable.length === 1) untrack(() => (accountId = pickable[0]!.id));
  });

  /** The account radio: another account drops the location picked in the one before. */
  function selectAccount(id: string) {
    if (accountId !== id) {
      chosen = null;
      making = false;
    }
    accountId = id;
  }
  function pickAccount(id: string) {
    selectAccount(id);
    if (view) {
      const p = placeChoices(view, id);
      // A location is only ever one of this account's own (never one left from another account).
      const own = accounts.find((a) => a.id === id)?.locations ?? [];
      if (chosen && !own.some((l) => l.id === chosen)) chosen = null;
      chosen ??= onlyPlace(p);
      // Nothing to pick: the form is the step.
      making = p.locations.length === 0 && p.regions.length === 0;
    }
    step = 'place';
  }
  function onPlaceMade(id: string) {
    invalidateRelay(qc, relay.slug);
    invalidateProviders(qc);
    making = false;
    chosen = id;
    step = 'review';
  }
  /**
   * An account made from step 1: picked once the refreshed list has it, and only when it can
   * front this node (the Account step's own checks); otherwise step 1 says why.
   */
  let created = $state<string | null>(null);
  let createdRefused = $state<string | null>(null);
  function onAccountCreated(id: string) {
    invalidateProviders(qc);
    invalidateRelay(qc, relay.slug);
    createdRefused = null;
    created = id;
  }
  $effect(() => {
    if (!created || !view || !accounts.some((a) => a.id === created)) return;
    const id = created;
    untrack(() => {
      created = null;
      const c = choices.find((x) => x.id === id);
      if (c?.pickable) pickAccount(id);
      else createdRefused = c ? c.line : W.account.notFronting;
    });
  });

  function close() {
    open = false;
    onClose?.();
  }
  function back() {
    change.reset();
    if (step === 'review') step = 'place';
    else if (step === 'place') step = 'account';
  }

  const steps = $derived(
    addLocationSteps({
      account: step !== 'account' ? accountChoice?.name : null,
      place: step === 'review' || step === 'run' ? (location?.label ?? available?.label) : null,
    }),
  );
  const heading = $derived(
    step === 'account'
      ? W.account.heading
      : step === 'place'
        ? W.place.heading
        : step === 'review'
          ? W.review.heading
          : W.run.heading,
  );
  const lead = $derived(
    step === 'account'
      ? W.account.lead
      : step === 'place'
        ? W.place.lead(account?.name ?? 'this account')
        : null,
  );
</script>

<StepDialog
  bind:open={() => open, (v) => (v ? (open = true) : close())}
  title={W.titleFor(relay.name)}
  {steps}
  current={step}
  onStep={step === 'run' || change.isPending
    ? undefined
    : (id) => {
        if (id === 'account' || (id === 'place' && accountId)) {
          change.reset();
          step = id;
        }
      }}
  {heading}
  description={lead}
  railNote={step === 'run' ? null : W.railNote}
  running={step === 'run' && runId !== null}
  onBack={step === 'place' || (step === 'review' && !change.isPending) ? back : undefined}
  onContinue={step === 'account'
    ? accountId && accountChoice?.pickable
      ? () => pickAccount(accountId!)
      : undefined
    : step === 'place'
      ? chosen
        ? () => (step = 'review')
        : undefined
      : step === 'review'
        ? () => chosen && change.mutate(chosen)
        : close}
  continueLabel={step === 'review'
    ? change.isPending
      ? W.review.adding
      : W.review.add
    : step === 'run'
      ? 'Done'
      : 'Continue'}
  continueDisabled={(step === 'review' && (busy || !review)) ||
    (step === 'place' && making && !chosen)}
  continueBusy={change.isPending}
>
  {#if setQ.isPending || providers.isPending}
    <Skeleton class="h-32 w-full" />
  {:else if setQ.isError || !view}
    <AdminListState error={setQ.error} onRetry={() => void setQ.refetch()} />
  {:else if step === 'account'}
    <div class="space-y-3">
      {#if createdRefused}
        <p class="text-sm" role="status">{W.account.cannotUse} {createdRefused}</p>
      {/if}
      {#if choices.length === 0}
        <p class="text-muted-foreground text-sm">{W.account.none}</p>
      {:else}
        <fieldset>
          <legend class="sr-only">{W.account.heading}</legend>
          <ul class="space-y-2">
            {#each choices as c (c.id)}
              <li>
                <label
                  class={cn(
                    'bg-card grid cursor-pointer grid-cols-[16px_minmax(0,1fr)_auto] items-center gap-x-3 rounded-xl border px-3 py-2.5',
                    accountId === c.id
                      ? 'border-primary bg-primary/5'
                      : 'hover:border-foreground/30',
                    !c.pickable && 'hover:border-border cursor-not-allowed opacity-60',
                  )}
                >
                  <input
                    type="radio"
                    name={`${uid}-account`}
                    class="accent-primary size-4"
                    value={c.id}
                    checked={accountId === c.id}
                    disabled={!c.pickable}
                    onchange={() => selectAccount(c.id)}
                  />
                  <span class="min-w-0">
                    <b class="block truncate text-sm font-semibold">{c.name}</b>
                    <span class="text-muted-foreground block text-xs">
                      {providerLabel(c.provider)} · {c.kind}
                    </span>
                    <span class="text-muted-foreground block text-xs">{c.line}</span>
                  </span>
                  <StatusPill kind={c.pill.kind} label={c.pill.label} />
                </label>
              </li>
            {/each}
          </ul>
        </fieldset>
      {/if}
      <Button
        variant="outline"
        size="sm"
        class="h-11 sm:h-8"
        onclick={() => (addingAccount = true)}
      >
        <Plus aria-hidden="true" />{W.account.addAccount}
      </Button>
    </div>
  {:else if step === 'place' && account}
    <div class="space-y-4">
      {#if places.locations.length > 0}
        <fieldset class="space-y-2">
          <legend class="mb-1 text-sm font-medium">{W.place.locations}</legend>
          {#each places.locations as l (l.locationId)}
            <label
              class={cn(
                'bg-card flex cursor-pointer items-start gap-3 rounded-xl border px-3 py-2.5',
                chosen === l.locationId
                  ? 'border-primary bg-primary/5'
                  : 'hover:border-foreground/30',
              )}
            >
              <input
                type="radio"
                name={`${uid}-place`}
                class="accent-primary mt-1 size-4"
                checked={chosen === l.locationId}
                onchange={() => (chosen = l.locationId)}
              />
              <span class="min-w-0 flex-1">
                <span class="flex flex-wrap items-center gap-2">
                  <b class="text-sm font-semibold">{l.label}</b>
                  {#if !l.qualified}<StatusPill kind="warn" label="Not trusted yet" />{/if}
                </span>
                {#if l.carries.length > 0}
                  <span class="text-muted-foreground block text-xs">
                    Carries {l.carries.map((k) => nameOf?.(k) ?? k).join(', ')}
                  </span>
                {/if}
                <EdgeCostLine accountId={l.accountId} locationId={l.locationId} each />
              </span>
            </label>
          {/each}
        </fieldset>
      {:else if !making}
        <p class="text-muted-foreground text-sm">{W.place.noneYet}</p>
      {/if}
      {#if places.regions.length > 0}
        <div class="space-y-1">
          <p class="text-sm font-medium">{W.place.regions}</p>
          <p class="text-muted-foreground text-xs">{W.place.regionsLead}</p>
          <RegionPicks
            accountId={account.id}
            provider={account.provider}
            regions={places.regions.map((r) => ({
              id: r.regionId,
              label: r.label,
              project: r.project,
            }))}
            onPicked={onPlaceMade}
            onRefreshed={() => invalidateRelay(qc, relay.slug)}
          />
        </div>
      {/if}
      <div class="border-t pt-3">
        {#if making}
          {#key account.id}
            <LocationPicker
              accountId={account.id}
              provider={account.provider}
              onCreated={onPlaceMade}
              onCancel={places.locations.length + places.regions.length > 0
                ? () => (making = false)
                : undefined}
            />
          {/key}
        {:else}
          <Button variant="outline" size="sm" class="h-11 sm:h-8" onclick={() => (making = true)}>
            <Plus aria-hidden="true" />{W.place.newLocation}
          </Button>
        {/if}
      </div>
    </div>
  {:else if step === 'review' && review}
    <div class="space-y-3 text-sm">
      <p>{review.makes}</p>
      <p class="text-muted-foreground">{review.next}</p>
      <div class="flex flex-wrap items-start gap-2 rounded-lg border px-3 py-2.5">
        <StatusPill kind={review.trust.kind} label={review.trust.label} />
        <span class="min-w-0 flex-1">{review.trust.line}</span>
      </div>
      <EdgeCostLine {accountId} locationId={chosen} each />
      <p class="text-muted-foreground">{review.options}</p>
      {#if busy}
        <p class="text-muted-foreground" role="status">
          A run or a replacement is under way on this node. Add the location once it ends.
        </p>
      {/if}
      {#if issue}<CodeNote {issue} />{:else if change.error}<p class="text-destructive">
          {edgeErrorMessage(change.error)}
        </p>{/if}
    </div>
  {:else if step === 'review'}
    <Skeleton class="h-24 w-full" />
  {:else if step === 'run'}
    <div class="space-y-5">
      {#if runId}
        {#key runId}
          <ProtectProgress {runId} onClose={close} />
        {/key}
      {:else}
        <p class="text-sm">{W.run.saved}</p>
      {/if}
      {#if account && location}
        <div class="space-y-1.5 rounded-lg border px-3 py-2.5">
          <p class="text-sm font-medium">{W.run.countriesTitle}</p>
          <p class="text-muted-foreground text-sm">
            {W.run.countriesLine(location.meantFor.map((c) => countryName(c, 'en')))}
          </p>
          <Button
            variant="outline"
            size="sm"
            class="h-11 sm:h-8"
            onclick={() => (meantOpen = true)}
          >
            {W.run.countriesButton}
          </Button>
        </div>
      {/if}
    </div>
  {/if}
</StepDialog>

<ProviderAccountDialog
  bind:open={addingAccount}
  layers={view?.websocketNode ? ['l7'] : undefined}
  nodeName={relay.name}
  onCreated={onAccountCreated}
/>

{#if account}
  <MeantForDialog bind:open={meantOpen} {account} {location} />
{/if}
