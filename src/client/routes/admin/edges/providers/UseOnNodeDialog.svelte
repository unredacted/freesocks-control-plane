<script lang="ts">
  /**
   * "Use on a node" for one provider account (or one of its locations): which
   * node should get addresses here. A node fronted already opens its page on
   * "Add a location" with this account (and location) picked
   * (`edgesPaths.addLocation`); a node not fronted yet is fronted from here
   * ("Front a node", FrontNodeDialog, through `onFrontNew`). Either way the
   * first address made here is tested, and passing makes the place trusted.
   *
   * The fronted nodes are the backend nodes of the edge summary that are not
   * being removed (an origin added by hand has no provider set to add to).
   *
   * Props:
   *   open: boolean (bindable)
   *   account: { id, name }
   *   location?: { id, label } | null   use this location (the Locations tab's row menu)
   *   onFrontNew: () => void            front a node that is not fronted yet
   */
  import { DIALOG_FIT } from '../lib/dialogLayout';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { edgeSummaryQuery } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import { edgesPaths } from '../lib/routes';
  import { frontedNodes, USE_ON_NODE_WORDS as W } from './useOnNodeWords';

  interface Props {
    open: boolean;
    account: { id: string; name: string };
    location?: { id: string; label: string } | null;
    onFrontNew: () => void;
  }
  let { open = $bindable(false), account, location = null, onFrontNew }: Props = $props();

  const summary = edgeSummaryQuery();
  const nodes = $derived(frontedNodes(summary.data?.relays.map((r) => r.relay) ?? []));
</script>

<Dialog.Root bind:open>
  <Dialog.Content class={`${DIALOG_FIT} sm:max-w-lg`}>
    <Dialog.Header>
      <Dialog.Title>{W.title(location?.label ?? account.name)}</Dialog.Title>
      <Dialog.Description>{W.lead}</Dialog.Description>
    </Dialog.Header>
    {#if summary.isPending}
      <Skeleton class="h-24 w-full" />
    {:else if summary.isError}
      <AdminListState error={summary.error} onRetry={() => void summary.refetch()} />
    {:else}
      <div class="space-y-2">
        <p class="text-sm font-medium">{W.fronted}</p>
        {#if nodes.length === 0}
          <p class="text-muted-foreground text-sm">{W.noneFronted}</p>
        {:else}
          <ul class="divide-y rounded-lg border">
            {#each nodes as n (n.slug)}
              <li>
                <Link
                  href={edgesPaths.addLocation(n.slug, account.id, location?.id)}
                  class="hover:bg-accent/40 flex min-h-11 items-center justify-between gap-2 px-3 py-2 text-sm"
                >
                  <span class="min-w-0 truncate font-mono">{n.name}</span>
                  <ChevronRight class="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
                </Link>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
    {/if}
    <div class="space-y-1.5 border-t pt-3">
      <p class="text-muted-foreground text-sm">{W.notFronted}</p>
      <Button
        variant="outline"
        class="h-11 sm:h-8"
        onclick={() => {
          open = false;
          onFrontNew();
        }}
      >
        {W.frontNew}
      </Button>
    </div>
  </Dialog.Content>
</Dialog.Root>
