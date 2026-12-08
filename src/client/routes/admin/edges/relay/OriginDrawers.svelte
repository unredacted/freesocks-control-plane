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
      <EdgeActionsMenu {relay} {edge} variant="drawer" onRotationStarted={openRotation} />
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
