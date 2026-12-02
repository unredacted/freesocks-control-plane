<script lang="ts">
  /**
   * "Retire or remove" beside a node's addresses: the way to the node's
   * Technical details at the Edges tab, where taking one address out of use,
   * deleting it and removing a location live (each edge's menu and
   * relay/NodeLocationsCard.svelte). The node page keeps none of those itself.
   *
   * Props:
   *   onclick: () => void   opens Technical details at the Edges tab
   */
  import { Button } from '@client/components/ui/button';

  interface Props {
    onclick: () => void;
  }
  let { onclick }: Props = $props();
</script>

<Button size="sm" variant="outline" class="h-11 sm:h-8" {onclick}>Retire or remove</Button>
