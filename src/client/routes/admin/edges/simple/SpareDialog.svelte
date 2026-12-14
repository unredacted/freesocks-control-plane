<script lang="ts">
  /**
   * "Add a spare address" on the node page: one confirm. FCP picks the
   * transport and the account (the provision preflight's own choice); the
   * spare waits unused until someone ticks it on the test card, and only a
   * tested spare is ever put in use. Both the dry run and the provision ask
   * for an unpublished spare (`publish: false`), so an existing standby is
   * never put in use instead. The dry run shows only what blocks it.
   *
   * With `renew` the spare is a replacement for one that does not work: that
   * one is destroyed first (always allowed), then the dry run is asked again
   * and the new spare is created only when nothing blocks it. A destroyed edge
   * still counts against its account until the provider confirms it gone, so
   * an account at its limit gets the new spare later ("Add a spare" again).
   *
   * Whether it would go in use once tested: the dry run says whether the new
   * address would get a pool slot (`wouldSelect.takesSlot`); one that would not
   * (the free slot is held for a location the node still lacks) is said to stay
   * a spare, naming that location and the two ways on (`spareInUseWords`).
   *
   * Where: Automatic (the dry run's own choice, said in words), or one location
   * of the node's set for the transport Automatic would pick. A named location
   * offers "Options for this address" (prefilled with the node's options there);
   * an address built with other options is never taken by automatic work. An
   * option out of its bounds says so beside the field; Add a spare then sends
   * nothing and focuses that field (ConfirmDialog), its words in the error.
   *
   * The dialog never grows past the window: its body scrolls, the buttons stay
   * in view (components/ConfirmDialog.svelte).
   *
   * Props:
   *   open (bindable); relay; renew?: { edgeId, listenerId, listenerKey } | null
   *   listeners?: { id, listenerKey }[]   the node's transports (for a named location)
   *   onStarted?()                 after the create was accepted
   *   onClose?()                   whenever the dialog closes (for a caller that mounts it per use)
   */
  import { createQuery, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import type { OriginAdmin } from '@shared/contracts/edges';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Label } from '@client/components/ui/label';
  import * as Select from '@client/components/ui/select';
  import { codeLabel } from '@client/lib/edgeCodes';
  import {
    deleteEdge,
    edgeConfigQuery,
    edgeKeys,
    invalidateRelay,
    preflightRelay,
    providersQuery,
    provisionRelay,
    relayProvidersQuery,
    templatesQuery,
  } from '@client/lib/edgesApi';
  import { frontsNode } from '@client/lib/edgeProviderMeta';
  import PickOptions from './PickOptions.svelte';
  import { optionProblems, overrides, pickBase, problemLine } from '../lib/options';
  import { asParams, deepEqual, type Params } from '../templates/params';
  import CodeNote from '../components/CodeNote.svelte';
  import AddressReview from '../components/AddressReview.svelte';
  import EdgeCostLine from '../components/EdgeCostLine.svelte';
  import AdminListState from '../../AdminListState.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { assertEdgeOk, InputProblemError } from '../lib/edgeErrors';
  import { spareInUseWords } from './runWords';

  interface Props {
    open: boolean;
    relay: OriginAdmin;
    renew?: { edgeId: string; listenerId: string; listenerKey: string } | null;
    listeners?: Array<{ id: string; listenerKey: string }>;
    onStarted?: () => void;
    onClose?: () => void;
  }
  let {
    open = $bindable(false),
    relay,
    renew = null,
    listeners = [],
    onStarted,
    onClose,
  }: Props = $props();

  const qc = useQueryClient();
  const uid = $props.id();
  const config = edgeConfigQuery();
  /** '' = Automatic; else a location of the node's set. */
  let where = $state('');
  const setQ = relayProvidersQuery({
    slug: () => relay.slug,
    id: () => relay.id,
    poll: false,
  });
  // A WebSocket node's load balancer (one from before) gets no new address.
  const picks = $derived(
    (setQ.data?.picks ?? []).filter(
      (p) => p.usable && frontsNode(p.provider, setQ.data?.websocketNode ?? false),
    ),
  );
  // Options for this one address, at a named location: the node's there to start with.
  const providersQ = providersQuery();
  const templatesQ = templatesQuery();
  const whereOptions = $derived.by(() => {
    const p = picks.find((x) => x.locationId === where);
    const schema = p ? providersQ.data?.optionSchemas[p.provider] : undefined;
    const account = p ? providersQ.data?.accounts.find((a) => a.id === p.accountId) : undefined;
    if (!p || !schema || !account) return null;
    const base = pickBase(
      schema,
      templatesQ.data?.schemas[p.provider]?.defaults ?? {},
      templatesQ.data?.templates ?? [],
      account,
      account.locations.find((l) => l.id === p.locationId) ?? null,
    );
    return {
      pick: p,
      fields: schema.fields,
      base,
      chosen: overrides(asParams(p.options), base, schema.fields),
    };
  });
  let oneOff = $state<Params | null>(null);
  $effect(() => {
    void where;
    oneOff = null;
  });
  const spareCheck = (listenerKey?: string, locationId?: string) =>
    preflightRelay(relay.id, {
      kind: 'provision',
      trigger: 'manual',
      publish: false,
      ...(listenerKey ? { listenerKey } : {}),
      ...(locationId ? { locationId } : {}),
    });
  // A new spare is checked before the confirm; a renewal after the old one is gone.
  const preflight = createQuery(() => ({
    queryKey: [...edgeKeys.relay(relay.slug), 'preflight', 'spare'],
    queryFn: () => spareCheck(),
    enabled: open && !renew,
    staleTime: 0,
    gcTime: 0,
  }));
  // The transport Automatic would give the spare: a named location gets it too.
  const autoKey = $derived(preflight.data?.wouldSelect?.listenerKey ?? null);
  const autoListener = $derived(listeners.find((l) => l.listenerKey === autoKey) ?? null);
  const named = createQuery(() => ({
    queryKey: [...edgeKeys.relay(relay.slug), 'preflight', 'spare', where, autoKey],
    queryFn: () => spareCheck(autoKey ?? undefined, where),
    enabled: open && !renew && where !== '' && !!autoKey,
    staleTime: 0,
    gcTime: 0,
  }));
  const blockers = $derived(
    renew ? [] : where ? (named.data?.blockers ?? []) : (preflight.data?.blockers ?? []),
  );
  // A node that wants more addresses in use takes a tested spare at once,
  // unless its free slot is held for a location the node still lacks.
  const inUseNote = $derived.by(() => {
    if (!config.data || renew) return null;
    const check = where ? named.data : preflight.data;
    if (check?.wouldSelect?.takesSlot === false && !relay.publishedEdgeIds.some(Boolean))
      return 'It will remain a spare. The open slot is reserved for a different location.';
    return spareInUseWords(config.data.config, relay, {
      takesSlot: check?.wouldSelect?.takesSlot ?? null,
      missing: setQ.data?.missing ?? [],
      held: setQ.data?.pool?.held,
    });
  });
  const autoWords = $derived.by(() => {
    const w = preflight.data?.wouldSelect;
    if (!w?.accountName || where) return null;
    return `Automatic creates it in ${w.locationLabel ? `${w.locationLabel} (${w.accountName})` : w.accountName}.`;
  });

  let destroyed = $state<string | null>(null);
  async function run(): Promise<void> {
    if (!renew) {
      // Options out of their bounds: nothing is sent, the field says why.
      const problems =
        where && whereOptions
          ? optionProblems(whereOptions.fields, oneOff ?? whereOptions.chosen, whereOptions.base)
          : [];
      if (problems.length > 0) throw new InputProblemError(problems.map(problemLine).join(' '));
      await provisionRelay(
        relay.id,
        where && autoListener
          ? {
              publish: false,
              listenerId: autoListener.id,
              locationId: where,
              // Only when they differ from the node's own options there.
              ...(oneOff && whereOptions && !deepEqual(oneOff, whereOptions.chosen)
                ? { options: $state.snapshot(oneOff) }
                : {}),
            }
          : { publish: false },
      );
      toast.success('Creating a spare address. Test it here once it is ready.');
      invalidateRelay(qc, relay.slug);
      onStarted?.();
      return;
    }
    if (destroyed !== renew.edgeId) {
      assertEdgeOk(await deleteEdge(renew.edgeId));
      destroyed = renew.edgeId;
      invalidateRelay(qc, relay.slug);
    }
    const check = await spareCheck(renew.listenerKey);
    const first = check.blockers[0];
    if (first) {
      toast.message(
        `Removed that spare. A new one cannot be created yet (${codeLabel(first.code.replace(/^edge\./, '')).toLowerCase()}). Add a spare again once that is fixed.`,
      );
      return;
    }
    await provisionRelay(relay.id, { listenerId: renew.listenerId, publish: false });
    toast.success('Replacing that spare. Test the new one here once it is ready.');
    invalidateRelay(qc, relay.slug);
    onStarted?.();
  }
</script>

<ConfirmDialog
  bind:open
  title={renew ? 'Replace this spare address?' : 'Add a spare address?'}
  body={`${
    renew
      ? 'FCP removes this spare first. If creation fails, you’ll have one fewer spare. Your provider bills for the replacement. Test it before putting it in use.'
      : 'Your provider bills for the spare. Members keep their current addresses while you test it.'
  }${inUseNote ? ` Once tested, ${inUseNote[0]!.toLowerCase()}${inUseNote.slice(1)}` : ''}`}
  confirmLabel={renew ? 'Replace the spare' : 'Add a spare'}
  confirmDisabled={!renew &&
    (preflight.isPending ||
      preflight.isError ||
      (where !== '' && (named.isPending || named.isError)) ||
      blockers.length > 0)}
  onCancel={onClose}
  onConfirm={async () => {
    await run();
    onClose?.();
  }}
>
  {#if !renew && picks.length > 1 && autoListener}
    <div class="mb-3 space-y-1.5">
      <Label for={`${uid}-where`}>Location</Label>
      <Select.Root
        type="single"
        value={where || 'auto'}
        onValueChange={(v: string) => (where = v === 'auto' ? '' : v)}
      >
        <Select.Trigger id={`${uid}-where`} class="w-full">
          {where
            ? (picks.find((p) => p.locationId === where)?.label ?? 'That location')
            : 'Automatic'}
        </Select.Trigger>
        <Select.Content>
          <Select.Item value="auto" label="Automatic">Automatic</Select.Item>
          {#each picks as p (p.locationId)}
            <Select.Item value={p.locationId} label={p.label}>
              {p.label} ({p.accountName}): {p.spare} spare
            </Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
      {#if autoWords}<p class="text-muted-foreground text-xs">{autoWords}</p>{/if}
      {#if whereOptions}
        <PickOptions
          accountId={whereOptions.pick.accountId}
          locationId={whereOptions.pick.locationId}
          fields={whereOptions.fields}
          base={whereOptions.base}
          values={oneOff ?? whereOptions.chosen}
          onchange={(next) => (oneOff = overrides(next, whereOptions.base, whereOptions.fields))}
        />
        {#if oneOff && !deepEqual(oneOff, whereOptions.chosen)}
          <p class="text-muted-foreground text-xs">
            This address only. Automatic work never puts an address built with other options in use.
          </p>
        {/if}
      {/if}
    </div>
  {/if}
  <AddressReview
    {relay}
    accountId={where
      ? picks.find((p) => p.locationId === where)?.accountId
      : preflight.data?.wouldSelect?.accountId}
    locationId={where || preflight.data?.wouldSelect?.locationId}
    test={renew
      ? 'Spare reported as failing. Test its replacement before publishing.'
      : 'Test the new address before publishing.'}
  />
  {#if !renew}
    <!-- What the new address costs a month, before it is created. -->
    <EdgeCostLine
      accountId={where
        ? (picks.find((p) => p.locationId === where)?.accountId ?? null)
        : (preflight.data?.wouldSelect?.accountId ?? null)}
      locationId={where || (preflight.data?.wouldSelect?.locationId ?? null)}
      options={where
        ? (oneOff ?? whereOptions?.chosen ?? null)
        : ((setQ.data?.picks ?? []).find(
            (p) => p.locationId === preflight.data?.wouldSelect?.locationId,
          )?.options ?? null)}
    />
    {#if preflight.isPending || (where && named.isPending)}
      <Skeleton class="h-9 w-full" />
    {:else if preflight.isError}
      <AdminListState error={preflight.error} onRetry={() => void preflight.refetch()} />
    {:else if where && named.isError}
      <AdminListState error={named.error} onRetry={() => void named.refetch()} />
    {:else if blockers.length > 0}
      <div class="space-y-1.5">
        <p class="text-sm font-medium">It cannot start yet:</p>
        {#each blockers as b, i (`${b.code}:${i}`)}
          <CodeNote issue={b} compact />
        {/each}
      </div>
    {/if}
  {/if}
</ConfirmDialog>
