<script lang="ts" module>
  export type DetailsPart =
    'identity' | 'transports' | 'replacements' | 'apps' | 'overrides' | 'addresses' | 'checks';
</script>

<script lang="ts">
  /**
   * An origin's technical details, one part at a time: everything the old
   * origin page held, now spread over the node page's tabs
   * (servers/lib/nodeSections.ts):
   *
   *   identity      the origin's slug and badges (state, layers, auto replace,
   *                 the detector) with its Actions menu, and the first-address
   *                 card of an origin that is not a backend node   (Advanced, Identity)
   *   transports    a card per transport and the Hosts plan (ListenersTab;
   *                 `?listener=<key>` rings one)                     (Advanced, Transports raw)
   *   replacements  every provision / publish / replace run (RotationsTab) (Advanced, Replacements)
   *   apps          what members' apps receive: delivery and the connection plan (Advanced)
   *   overrides     the pool and the block detector, with their overrides (Advanced)
   *   addresses     every address in one table with its menu (EdgesTab)  (Ways in)
   *   checks        the reachability matrix of its addresses (ProbesTab)  (Checks)
   *
   * The drawers (`?edge=`, `?rotation=`) are the page's (OriginDrawers.svelte),
   * so they open on any tab. The quarantine resolver and the running
   * replacement notice are on Overview (OriginNotices.svelte).
   *
   * Props: slug (the origin's), part
   */
  import { Button } from '@client/components/ui/button';
  import { Badge } from '@client/components/ui/badge';
  import { Skeleton } from '@client/components/ui/skeleton';
  import AdminListState from '../../AdminListState.svelte';
  import {
    providersQuery,
    relayEdgesQuery,
    relayListenersQuery,
    relayLookupQuery,
  } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import { setSearchParams } from '@client/lib/urlState.svelte';
  import type { EdgeLayer } from '@shared/contracts/edges';
  import StatusBadge from '../components/StatusBadge.svelte';
  import LayerBadge from '../components/LayerBadge.svelte';
  import { suspicionChip } from './relayLogic';
  import RelayActionsMenu from './RelayActionsMenu.svelte';
  import EdgesTab from './EdgesTab.svelte';
  import ListenersTab from './ListenersTab.svelte';
  import RotationsTab from './RotationsTab.svelte';
  import ProbesTab from './ProbesTab.svelte';
  import FirstEdgeCard from './FirstEdgeCard.svelte';
  import DeliveryCard from './DeliveryCard.svelte';
  import DetectorCard from './DetectorCard.svelte';
  import OriginCard from './OriginCard.svelte';
  import PoolCard from './PoolCard.svelte';

  interface Props {
    /** The origin's slug. */
    slug: string;
    part: DetailsPart;
  }
  let { slug, part }: Props = $props();

  const relayQ = relayLookupQuery(() => slug);
  const relay = $derived(relayQ.data ?? null);
  const ref = {
    slug: () => slug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  };
  const listenersQ = relayListenersQuery(ref);
  const edgesQ = relayEdgesQuery(ref);
  const providersQ = providersQuery();

  const listeners = $derived(listenersQ.data?.listeners ?? []);
  const edges = $derived(edgesQ.data ?? []);
  const accounts = $derived(providersQ.data?.accounts ?? []);

  const layers = $derived.by((): EdgeLayer[] => {
    const set = new Set<EdgeLayer>();
    for (const l of listeners) if (!l.retired) for (const layer of l.layers) set.add(layer);
    for (const e of edges) if (e.publication !== 'unpublished') set.add(e.layer);
    return (['l4', 'l7'] as const).filter((l) => set.has(l));
  });

  const relayState = $derived.by(
    (): { value: string; label: string; tone: 'success' | 'danger' | 'info' | 'muted' } => {
      if (!relay) return { value: 'unknown', label: 'Loading', tone: 'muted' };
      if (relay.deleting) return { value: 'deleting', label: 'Being removed', tone: 'danger' };
      if (relay.quarantine)
        return { value: 'quarantined', label: 'Paused for safety', tone: 'danger' };
      if (relay.activeRotationId) return { value: 'rotating', label: 'Replacing', tone: 'info' };
      if (!relay.enabled) return { value: 'disabled', label: 'Off', tone: 'muted' };
      return { value: 'enabled', label: 'On', tone: 'success' };
    },
  );
  const chip = $derived(suspicionChip(relay?.suspicion));

  // A manual or whole-server origin with no address yet: its first one is given here.
  const needsFirstEdge = $derived(
    !!relay &&
      relay.origin.kind !== 'panel-node' &&
      !relay.deleting &&
      // Only a SUCCESSFUL read that lists nothing: a failed one says nothing about the addresses.
      edgesQ.isSuccess &&
      edges.every((e) => e.status === 'destroyed'),
  );
  const openEdge = (edgeId: string): void => setSearchParams({ edge: edgeId, rotation: null });
  const openRotation = (rotationId: string): void =>
    setSearchParams({ rotation: rotationId, edge: null });
</script>

{#if relayQ.error && !relay}
  <AdminListState error={relayQ.error} onRetry={() => void relayQ.refetch()} />
{:else if !relay}
  <Skeleton class="h-40 w-full" />
{:else if part === 'identity'}
  <div class="space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div class="flex min-w-0 flex-wrap items-center gap-2">
        <span class="font-mono text-sm break-all">{relay.slug}</span>
        <StatusBadge
          kind="status"
          value={relayState.value}
          label={relayState.label}
          tone={relayState.tone}
        />
        {#each layers as layer (layer)}
          <LayerBadge {layer} />
        {/each}
        {#if !relay.autoRotate}
          <Badge
            variant="muted"
            title="The block detector never replaces this node's addresses on its own."
          >
            Automatic replacement off
          </Badge>
        {/if}
        {#if chip}
          <Badge variant={chip.tone} title={chip.title}>{chip.label}</Badge>
        {/if}
      </div>
      {#if !edgesQ.data || !listenersQ.data}
        {#if edgesQ.isError || listenersQ.isError}
          <p role="alert" class="text-sm">
            Could not check addresses and transports.
            <Button
              variant="outline"
              size="sm"
              onclick={() => {
                if (edgesQ.isError) void edgesQ.refetch();
                if (listenersQ.isError) void listenersQ.refetch();
              }}
            >
              Retry
            </Button>
          </p>
        {:else}
          <Skeleton class="h-9 w-24" />
        {/if}
      {:else}
        <RelayActionsMenu
          {relay}
          {listeners}
          edgeCount={edges.filter((e) => e.status !== 'destroyed').length}
          onRotationStarted={openRotation}
        />
      {/if}
    </div>
    {#if needsFirstEdge && listenersQ.isSuccess}
      <FirstEdgeCard
        {relay}
        {listeners}
        {accounts}
        onStarted={openRotation}
        onImported={openEdge}
      />
    {/if}
  </div>
{:else if part === 'transports'}
  <ListenersTab
    {relay}
    {listeners}
    {edges}
    hostsPlan={listenersQ.data?.hostsPlan ?? null}
    loading={listenersQ.isPending}
    error={listenersQ.error}
    onRetry={() => void listenersQ.refetch()}
  />
{:else if part === 'replacements'}
  <RotationsTab {relay} onOpenRotation={openRotation} />
{:else if part === 'apps'}
  <div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
    <DeliveryCard {relay} />
    {#if listenersQ.isError}
      <div>
        <p class="font-medium">Connection plan unavailable</p>
        <AdminListState error={listenersQ.error} onRetry={() => void listenersQ.refetch()} />
      </div>
    {:else if !listenersQ.data}
      <Skeleton class="h-40 w-full" />
    {:else}
      <OriginCard {relay} {listeners} connectionPlan={listenersQ.data.connectionPlan} />
    {/if}
  </div>
{:else if (part === 'overrides' || part === 'checks') && !edgesQ.data}
  {#if edgesQ.error}
    <AdminListState error={edgesQ.error} onRetry={() => void edgesQ.refetch()} />
  {:else}
    <Skeleton class="h-40 w-full" />
  {/if}
{:else if part === 'overrides'}
  <div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
    <PoolCard {relay} {edges} onOpenEdge={openEdge} />
    <DetectorCard {relay} {edges} onOpenEdge={openEdge} onRotationStarted={openRotation} />
  </div>
{:else if part === 'addresses'}
  <EdgesTab
    {relay}
    {edges}
    {listeners}
    {accounts}
    loading={edgesQ.isPending}
    error={edgesQ.error}
    onRetry={() => void edgesQ.refetch()}
    onOpenEdge={openEdge}
    onRotationStarted={openRotation}
  />
{:else}
  <ProbesTab {relay} {edges} />
{/if}
