<script lang="ts">
  /**
   * Replace one PUBLISHED edge (rotate = normal drain, burn = short drain, for an
   * address believed blocked), behind a dry run that says whether the run would
   * start and what it would pick. Mount it while wanted (`{#if}`) with `open={true}`.
   *
   * `brief` (the node page) shows only what blocks the start; elsewhere the
   * full dry run shows. The words are the same on both. Both say how
   * long the old address drains: the origin's drain (`drainMinutes`, its own or
   * `edge.drainMinutes`), or `edge.burnedDrainMinutes` for a burn.
   *
   * Where the replacement comes from: Automatic (a tested spare, preferring
   * another provider, then another location, else a new address; the dry run
   * says what it would use), or the operator names a tested spare of the same
   * transport, or a location of the node's set for a new address. A new
   * address's monthly cost is labelled as the new one's (never "This address",
   * which reads as the one being replaced), and where Automatic would create
   * it is said even when there is nothing to choose from.
   *
   * Props: kind 'rotate' | 'burn'; origin; edge; edges? (the origin's, for the
   * spares); spareEdgeId? (a tested spare to start on instead of Automatic: the
   * held spare a node page's "Put it in use" sends here); brief?; onClose();
   * onStarted(rotationId)
   */
  import { createQuery, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import type { EdgeAdmin, OriginAdmin } from '@shared/contracts/edges';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Label } from '@client/components/ui/label';
  import * as Select from '@client/components/ui/select';
  import {
    burnRelayEdge,
    edgeConfigQuery,
    edgeKeys,
    invalidateRelay,
    preflightRelay,
    relayProvidersQuery,
    rotateRelayEdge,
  } from '@client/lib/edgesApi';
  import CodeNote from '../components/CodeNote.svelte';
  import PreflightPanel from '../components/PreflightPanel.svelte';
  import AddressReview from '../components/AddressReview.svelte';
  import { testedWord } from '../simple/addressWords';
  import EdgeCostLine from '../components/EdgeCostLine.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { edgeAddress, replaceAutoWords } from './relayLogic';
  import { frontsNode } from '@client/lib/edgeProviderMeta';
  import { drainLength, replaceDrainMinutes } from '../simple/drainWords';

  interface Props {
    open: boolean;
    kind: 'rotate' | 'burn';
    relay: OriginAdmin;
    edge: EdgeAdmin;
    /** The origin's edges: the tested spares of the same transport are offered by name. */
    edges?: EdgeAdmin[];
    /** A tested spare of the same transport to start on (else Automatic). */
    spareEdgeId?: string | null;
    brief?: boolean;
    deliveryNote?: string;
    onClose: () => void;
    onStarted: (rotationId: string) => void;
  }
  let {
    open = $bindable(true),
    kind,
    relay,
    edge,
    edges = [],
    spareEdgeId = null,
    brief = false,
    deliveryNote,
    onClose,
    onStarted,
  }: Props = $props();

  const qc = useQueryClient();
  const uid = $props.id();
  // Where from: 'auto', `spare:<edgeId>` or `loc:<locationId>`. Mounted per
  // use, so the spare the caller names is the start, read once.
  const startWhere = () => (spareEdgeId ? `spare:${spareEdgeId}` : 'auto');
  let where = $state(startWhere());
  const setQ = relayProvidersQuery({
    slug: () => relay.slug,
    id: () => relay.id,
    poll: false,
  });
  const picks = $derived(setQ.data?.picks ?? []);
  // A WebSocket node takes no load balancer: none is offered for its replacement.
  const websocketNode = $derived(setQ.data?.websocketNode ?? false);
  const labelOf = (locationId: string | null) =>
    picks.find((p) => p.locationId === locationId)?.label ?? null;
  // An address: a TESTED spare of the same transport. A CDN front: a new one in a pick.
  const spares = $derived(
    edges.filter(
      (e) =>
        e.id !== edge.id &&
        e.listenerId === edge.listenerId &&
        e.publication === 'unpublished' &&
        e.status === 'active' &&
        e.verification.current !== false &&
        !(websocketNode && e.layer === 'l4'),
    ),
  );
  const l7 = $derived(edge.layer === 'l7');
  const choice = $derived(
    where.startsWith('spare:')
      ? { spareEdgeId: where.slice(6) }
      : where.startsWith('loc:')
        ? { locationId: where.slice(4) }
        : {},
  );
  const preflight = createQuery(() => ({
    queryKey: [...edgeKeys.relay(relay.slug), 'preflight', 'replace', edge.id, where] as const,
    queryFn: () =>
      preflightRelay(relay.id, {
        kind: 'replace',
        edgeId: edge.id,
        trigger: 'manual',
        ...choice,
      }),
    enabled: open,
    staleTime: 0,
    gcTime: 0,
  }));
  /** What Automatic would use, in words. */
  const autoWords = $derived.by(() => {
    const w = preflight.data?.wouldSelect;
    if (!w || where !== 'auto') return null;
    const s = w.standbyEdgeId ? edges.find((e) => e.id === w.standbyEdgeId) : undefined;
    if (w.standbyEdgeId && !s) {
      return w.locationLabel
        ? `Automatic uses a tested spare in ${w.locationLabel}.`
        : 'Automatic uses a tested spare.';
    }
    return replaceAutoWords(
      w,
      s ? { name: edgeAddress(s) || s.name, place: labelOf(s.locationId ?? null) } : null,
    );
  });

  /** Limits an admin may override by hand; everything else has to be fixed first. */
  const FORCEABLE = new Set(['cooldown', 'daily_cap', 'hosts_operator_managed']);
  const blockers = $derived(preflight.data?.blockers ?? []);
  const forceable = $derived(blockers.length > 0 && blockers.every((b) => FORCEABLE.has(b.code)));
  const blocked = $derived(blockers.length > 0 && !forceable);
  let force = $state(false);

  const name = $derived(edgeAddress(edge) || edge.name);
  const config = edgeConfigQuery();
  const drainMin = $derived(
    replaceDrainMinutes(kind, relay.drainMinutes, config.data?.config.burnedDrainMinutes ?? null),
  );
  // "for 24 h" once the length is known; the burn's fleet setting may still be loading.
  const drainFor = $derived(
    drainMin === null ? 'for a short time' : `for ${drainLength(drainMin)}`,
  );

  async function start(): Promise<void> {
    const body = { edgeId: edge.id, ...(forceable && force ? { force: true } : {}), ...choice };
    const res = await (kind === 'burn'
      ? burnRelayEdge(relay.id, body)
      : rotateRelayEdge(relay.id, body));
    if (!brief) toast.success('Replacement started.');
    invalidateRelay(qc, relay.slug);
    onStarted(res.rotationId);
    onClose();
  }

  const usesSpare = $derived(
    !!choice.spareEdgeId || (where === 'auto' && !!preflight.data?.wouldSelect?.standbyEdgeId),
  );
  const spare = $derived(
    spares.find((s) => s.id === (choice.spareEdgeId ?? preflight.data?.wouldSelect?.standbyEdgeId)),
  );
  const impact = $derived.by(() => {
    if (relay.origin.kind === 'manual')
      return 'Update your clients by hand after the replacement. FCP does not send them subscriptions.';
    if (blockers.some((b) => b.code === 'hosts_operator_managed'))
      return 'You must update the address on the backend before members can switch.';
    if (deliveryNote) return deliveryNote;
    if (relay.bindingDeferred) return 'Members stay on the direct address until you go live.';
    return 'Members using this address switch on their next subscription refresh.';
  });
  const copy = $derived({
    title: kind === 'burn' ? `Replace ${name} now?` : `Replace ${name}?`,
    body:
      kind === 'burn'
        ? 'Use the shorter retirement period only if this address looks blocked.'
        : undefined,
    confirm: kind === 'burn' ? 'Replace now' : 'Replace address',
  });
</script>

<ConfirmDialog
  bind:open
  title={copy.title}
  body={copy.body}
  confirmLabel={copy.confirm}
  danger={kind === 'burn'}
  confirmDisabled={preflight.isPending || preflight.isError || blocked || (forceable && !force)}
  onCancel={onClose}
  onConfirm={start}
>
  {#if spares.length > 0 || (l7 && picks.length > 0)}
    <div class="mb-3 space-y-1.5">
      <Label for={`${uid}-where`}>Replacement</Label>
      <Select.Root
        type="single"
        value={where}
        onValueChange={(v: string) => {
          if (v && v !== where) {
            force = false;
            where = v;
          }
        }}
      >
        <Select.Trigger
          id={`${uid}-where`}
          class="h-auto min-h-11 w-full text-start whitespace-normal [overflow-wrap:anywhere] sm:min-h-9"
        >
          {where === 'auto'
            ? 'Automatic'
            : where.startsWith('spare:')
              ? `The spare ${(() => {
                  const s = spares.find((x) => x.id === where.slice(6));
                  return s ? edgeAddress(s) || s.name : '';
                })()}`
              : `A new address in ${labelOf(where.slice(4)) ?? 'that location'}`}
        </Select.Trigger>
        <Select.Content>
          <Select.Item value="auto" label="Automatic">Automatic</Select.Item>
          {#each spares as s (s.id)}
            {@const place = labelOf(s.locationId)}
            <Select.Item value={`spare:${s.id}`} label={edgeAddress(s) || s.name}>
              The spare {edgeAddress(s) || s.name}{place ? ` in ${place}` : ''}
            </Select.Item>
          {/each}
          {#if l7}
            {#each picks.filter((p) => p.usable && frontsNode(p.provider, websocketNode)) as p (p.locationId)}
              <Select.Item value={`loc:${p.locationId}`} label={p.label}>
                A new address in {p.label} ({p.accountName})
              </Select.Item>
            {/each}
          {/if}
        </Select.Content>
      </Select.Root>
      {#if autoWords}<p class="text-sm [overflow-wrap:anywhere]">{autoWords}</p>{/if}
    </div>
  {:else if autoWords}
    <!-- Nothing to choose from: still say where Automatic would create the new address. -->
    <p class="mb-2 text-sm [overflow-wrap:anywhere]">{autoWords}</p>
  {/if}
  {#if brief}
    <AddressReview
      {relay}
      replacement
      existing={usesSpare}
      accountId={preflight.data?.wouldSelect?.accountId}
      locationId={preflight.data?.wouldSelect?.locationId}
      test={usesSpare
        ? spare
          ? (testedWord(spare, false)?.word ?? 'No app test required')
          : 'Spare test result unavailable'
        : 'New address not tested yet'}
    />
  {/if}
  <div class="bg-muted/50 my-3 space-y-2 rounded-lg p-3 text-sm">
    <p>{impact}</p>
    <p>
      The old address stays available {drainFor}.
      {#if edge.managed}
        FCP then deletes it at the provider to stop billing.
      {:else}
        You manage it outside FCP. Remove it at the provider yourself when it is no longer needed.
      {/if}
    </p>
    {#if preflight.isSuccess && !blocked && (usesSpare || choice.locationId || preflight.data?.wouldSelect)}
      <p class="font-medium">
        {usesSpare
          ? 'No new address charge for this spare.'
          : 'A new address may add to your provider bill.'}
      </p>
    {/if}
  </div>
  <!-- A new address (not a spare already paid for): what it costs a month, before it exists. -->
  {#if where.startsWith('loc:')}
    <EdgeCostLine
      label="The new address"
      accountId={picks.find((p) => p.locationId === where.slice(4))?.accountId ?? null}
      locationId={where.slice(4)}
      options={picks.find((p) => p.locationId === where.slice(4))?.options ?? null}
    />
  {:else if where === 'auto' && preflight.data?.wouldSelect && !preflight.data.wouldSelect.standbyEdgeId}
    <EdgeCostLine
      label="The new address"
      accountId={preflight.data.wouldSelect.accountId}
      locationId={preflight.data.wouldSelect.locationId}
      options={picks.find((p) => p.locationId === preflight.data?.wouldSelect?.locationId)
        ?.options ?? null}
    />
  {/if}
  {#if !brief}
    <PreflightPanel
      result={preflight.data}
      pending={preflight.isPending}
      error={preflight.error ?? undefined}
      onRetry={() => void preflight.refetch()}
      kind="replace"
    />
  {:else if preflight.error}
    <PreflightPanel
      result={undefined}
      error={preflight.error}
      onRetry={() => void preflight.refetch()}
    />
  {:else if preflight.isPending}
    <p role="status">Checking the replacement…</p>
  {:else if blockers.length > 0}
    <div class="space-y-1.5">
      <p class="text-sm font-medium">It cannot start yet:</p>
      {#each blockers as b, i (`${b.code}:${i}`)}
        <CodeNote issue={b} compact />
      {/each}
    </div>
  {/if}
  {#if brief}
    {#each preflight.data?.warnings ?? [] as warning, i (i)}
      <CodeNote issue={warning} tone="warning" />
    {/each}
  {/if}
  {#if forceable}
    <div class="mt-3 flex items-start gap-2">
      <Checkbox id={`force-${edge.id}`} bind:checked={force} class="mt-0.5" />
      <div>
        <Label for={`force-${edge.id}`}>Start anyway</Label>
        <p class="text-xs text-muted-foreground">
          The limits above keep budget and members safe. Overriding is recorded in the audit log.
          {#if blockers.some((b) => b.code === 'hosts_operator_managed')}
            FCP does not update the backend for this node. Change the address there right after, or
            members keep the old one.
          {/if}
        </p>
      </div>
    </div>
  {:else if blocked}
    <p class="mt-3 text-xs text-muted-foreground">Fix the blockers above to continue.</p>
  {/if}
</ConfirmDialog>
