<script lang="ts">
  /**
   * A backend node's locations (its provider set, docs/edges.md § "Provider
   * sets"), on the Edges tab of its Technical details: each location with its
   * account and how many of the node's addresses are there, and **Remove**,
   * which drains that location's addresses (refused while what is left
   * elsewhere would not serve every transport with a tested address). The
   * node page's Addresses list adds locations and changes their options, but
   * removing one is only here (its "Retire or remove" button links here).
   * A node keeps at least one location: removing the last is "Remove fronting".
   *
   * Props:
   *   relay: { id, slug }   the origin
   *   edges: EdgeAdmin[]    its edges (the counts per location)
   *   busy: boolean         a run, a rotation, a restore or a delete holds the origin
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import type { EdgeAdmin, ProviderSetView } from '@shared/contracts/edges';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { changeProviderSet, invalidateRelay, relayProvidersQuery } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { accountText } from '../simple/addressWords';

  interface Props {
    relay: { id: string; slug: string };
    edges: EdgeAdmin[];
    busy: boolean;
  }
  let { relay, edges, busy }: Props = $props();

  const uid = $props.id();
  const qc = useQueryClient();
  const setQ = relayProvidersQuery({
    slug: () => relay.slug,
    id: () => relay.id,
    rotating: () => busy,
  });
  const picks = $derived(setQ.data?.picks ?? []);

  /** In use and spare at one location (retiring and deleted ones left out). */
  function counts(locationId: string): string {
    const here = edges.filter((e) => e.locationId === locationId && e.status !== 'destroyed');
    const inUse = here.filter((e) => e.publication === 'published').length;
    const spare = here.filter((e) => e.publication === 'unpublished').length;
    if (inUse === 0 && spare === 0) return 'No address in use.';
    return `${inUse} in use, ${spare} ${spare === 1 ? 'spare' : 'spares'}.`;
  }

  let removing = $state<ProviderSetView['picks'][number] | null>(null);
  let removeOpen = $state(false);
  const remove = createMutation(() => ({
    mutationFn: (locationId: string) => changeProviderSet(relay.id, { remove: [locationId] }),
    onSuccess: (r) => {
      invalidateRelay(qc, relay.slug);
      toast.success(r.drained > 0 ? 'Location removed. Its addresses drain.' : 'Location removed.');
    },
  }));
</script>

<section aria-labelledby={`${uid}-title`} class="space-y-2">
  <div>
    <h3 id={`${uid}-title`} class="text-sm font-semibold">Locations</h3>
    <p class="text-muted-foreground text-sm">
      Removing a location drains its addresses. Members move to the node's other addresses at their
      next refresh. To take out one address, use its menu in the table below.
    </p>
  </div>
  {#if setQ.isError}
    <AdminListState error={setQ.error} onRetry={() => void setQ.refetch()} />
  {:else if setQ.isPending}
    <p class="text-muted-foreground text-sm" role="status">Loading the locations…</p>
  {:else if picks.length === 0}
    <p class="text-muted-foreground text-sm">No location recorded for this node yet.</p>
  {:else}
    <ul class="divide-y rounded-lg border">
      {#each picks as p (p.locationId)}
        <li class="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 px-3 py-2">
          <div class="min-w-0">
            <p class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
              <span class="font-medium">{p.label}</span>
              <span class="text-muted-foreground">{accountText(p.accountName, p.provider)}</span>
              {#if !p.qualified}<Badge variant="muted">Not trusted yet</Badge>{/if}
              {#if !p.usable}<Badge variant="warning">Off</Badge>{/if}
            </p>
            <p class="text-muted-foreground text-xs">{counts(p.locationId)}</p>
          </div>
          {#if picks.length > 1}
            <Button
              size="sm"
              variant="ghost"
              class="text-destructive h-11 sm:h-8"
              disabled={busy || remove.isPending}
              onclick={() => {
                removing = p;
                removeOpen = true;
              }}
            >
              Remove
            </Button>
          {/if}
        </li>
      {/each}
    </ul>
    {#if picks.length === 1}
      <p class="text-muted-foreground text-xs">
        A node keeps at least one location. To stop fronting it, use Remove fronting on the node's
        Addresses.
      </p>
    {/if}
  {/if}
</section>

<ConfirmDialog
  bind:open={removeOpen}
  title={`Stop using ${removing?.label ?? 'this location'}?`}
  body="Its addresses drain, and members move to the node's other addresses at their next refresh. FCP refuses if that would leave a transport without a tested address."
  confirmLabel="Remove location"
  danger
  onConfirm={async () => {
    if (removing) await remove.mutateAsync(removing.locationId);
  }}
/>
