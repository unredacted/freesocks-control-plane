<script lang="ts">
  /**
   * An origin's two drawers, open on any tab of its node's page: an address
   * (`?edge=<id>`, with its actions) and a replacement (`?rotation=<id>`).
   *
   * Props: slug (the origin's)
   */
  import { relayLookupQuery } from '@client/lib/edgesApi';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import EdgeDetailDrawer from '../components/EdgeDetailDrawer.svelte';
  import RotationDrawer from '../components/RotationDrawer.svelte';
  import EdgeActionsMenu from './EdgeActionsMenu.svelte';

  let { slug }: { slug: string } = $props();
  const relayQ = relayLookupQuery(() => slug);
  const relay = $derived(relayQ.data ?? null);
  const edgeParam = searchParam('edge');
  const rotationParam = searchParam('rotation');
  const openEdge = (edgeId: string): void => setSearchParams({ edge: edgeId, rotation: null });
  const openRotation = (rotationId: string): void =>
    setSearchParams({ rotation: rotationId, edge: null });
</script>

{#if relay}
  <EdgeDetailDrawer edgeId={edgeParam.value || null} onClose={() => (edgeParam.value = null)}>
    {#snippet actions(edge)}
      <div class="flex flex-wrap items-center justify-between gap-2">
        <p class="text-muted-foreground min-w-0 flex-1 basis-44 text-xs">
          {#if relay.origin.kind === 'manual'}
            Update clients by hand when this address changes.
          {:else if edge.publication === 'draining'}
            Retiring. New subscriptions no longer include this address.
          {:else if edge.publication === 'unpublished'}
            Members don’t receive this address while it’s a spare.
          {:else if relay.bindingDeferred}
            Members keep the direct address until go-live.
          {:else}
            Replacing this address moves members who use it on their next refresh.
          {/if}
        </p>
        <EdgeActionsMenu {relay} {edge} variant="drawer" onRotationStarted={openRotation} />
      </div>
    {/snippet}
  </EdgeDetailDrawer>
  <RotationDrawer
    rotationId={rotationParam.value || null}
    relaySlug={relay.slug}
    relayId={relay.id}
    onClose={() => (rotationParam.value = null)}
    onOpenEdge={openEdge}
  />
{/if}
