<script lang="ts">
  /**
   * What FCP sees at the provider for one location of an account: load
   * balancers or fronts, reserved addresses and the sizes on offer there (an
   * inventory is per region). A resource no edge of FCP references is marked
   * foreign.
   *
   * Props:
   *   accountId: string
   *   locations: the account's locations (a picker shows when there are several)
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import ResponsiveTable from '../../servers/ui/ResponsiveTable.svelte';
  import * as Table from '@client/components/ui/table';
  import * as Select from '@client/components/ui/select';
  import type { EdgeLocationAdmin } from '../../../../../shared/contracts/edges';
  import {
    edgeKeys,
    providerInventoryQuery,
    refreshProviderInventory,
  } from '../../../../lib/edgesApi';
  import { humanizeCode } from '../../../../lib/edgeCodes';
  import AdminListState from '../../AdminListState.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { relativeTime } from '../lib/time';
  import { inventoryOwner } from './accountWords';

  interface Props {
    accountId: string;
    locations?: EdgeLocationAdmin[];
  }
  let { accountId, locations = [] }: Props = $props();

  const qc = useQueryClient();
  let chosen = $state<string | null>(null);
  const locationId = $derived(
    chosen ?? locations.find((l) => l.isDefault)?.id ?? locations[0]?.id ?? null,
  );
  const inventory = providerInventoryQuery(
    () => accountId,
    () => locationId,
  );
  const refresh = createMutation(() => ({
    mutationFn: () => refreshProviderInventory(accountId, locationId),
    onSuccess: (res) => {
      qc.setQueryData([...edgeKeys.providerInventory(accountId), locationId ?? 'default'], res);
      void qc.invalidateQueries({ queryKey: edgeKeys.provider(accountId) });
      toast.success('Inventory refreshed');
    },
    onError: (err: unknown) =>
      toast.error('Could not read the inventory', { description: edgeErrorMessage(err) }),
  }));

  const inv = $derived(inventory.data?.inventory ?? null);
  const foreign = $derived(inv ? inv.loadBalancers.filter((r) => r.unowned === true).length : 0);
  const address = (a: {
    v4?: string | undefined;
    v6?: string | undefined;
    hostname?: string | undefined;
  }) => [a.hostname, a.v4, a.v6].filter((x): x is string => !!x);
</script>

<div class="space-y-4">
  {#if locations.length > 1}
    <div class="max-w-sm">
      <Select.Root type="single" value={locationId ?? ''} onValueChange={(v) => (chosen = v)}>
        <Select.Trigger class="w-full" aria-label="Location">
          {locations.find((l) => l.id === locationId)?.label ?? 'Choose a location'}
        </Select.Trigger>
        <Select.Content>
          {#each locations as l (l.id)}
            <Select.Item value={l.id} label={l.label}>{l.label}</Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
    </div>
  {/if}
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p class="text-sm text-muted-foreground">
      {#if inventory.data?.inventoryAt}
        Read from the provider {relativeTime(inventory.data.inventoryAt)}.
        {#if foreign > 0}
          {foreign} resource{foreign === 1 ? ' is' : 's are'} not an address of FCP. FCP never changes
          or deletes those.
        {/if}
      {:else}
        Not read yet.
      {/if}
    </p>
    <Button
      size="sm"
      variant="outline"
      disabled={refresh.isPending}
      onclick={() => refresh.mutate()}
    >
      {refresh.isPending ? 'Reading the provider' : 'Refresh'}
    </Button>
  </div>

  {#if inventory.isPending}
    <Skeleton class="h-24 w-full" />
  {:else if inventory.isError}
    <AdminListState error={inventory.error} onRetry={() => void inventory.refetch()} />
  {:else if !inv}
    <AdminListState emptyText="Not read yet. Use Refresh to list what exists at the provider." />
  {:else}
    <section class="space-y-2">
      <h3 class="text-sm font-semibold">Load balancers and fronts</h3>
      {#if inv.loadBalancers.length === 0}
        <AdminListState
          emptyText="The provider lists no resource in this account. Front a node to make the first one."
        />
      {:else}
        <ResponsiveTable>
          <Table.Header>
            <Table.Row>
              <Table.Head>Name</Table.Head>
              <Table.Head>Owner</Table.Head>
              <Table.Head>Provider status</Table.Head>
              <Table.Head>Addresses</Table.Head>
              <Table.Head>Created</Table.Head>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {#each inv.loadBalancers as r (r.id)}
              <Table.Row>
                <Table.Cell data-label="Name">
                  <div class="font-medium">{r.name}</div>
                  <div class="flex items-center gap-1 font-mono text-xs text-muted-foreground">
                    {r.id}
                    <CopyButton value={r.id} label="Copy the resource id" />
                  </div>
                </Table.Cell>
                <Table.Cell data-label="Owner">
                  {#if inventoryOwner(r) === 'fcp'}
                    <Badge variant="success">FCP address</Badge>
                  {:else}
                    <Badge variant="warning">Foreign</Badge>
                    <div class="mt-0.5 text-xs text-muted-foreground">
                      No address of FCP uses it
                    </div>
                  {/if}
                </Table.Cell>
                <Table.Cell data-label="Provider status">
                  {r.status ? humanizeCode(r.status) : 'Not reported'}
                </Table.Cell>
                <Table.Cell data-label="Addresses" class="font-mono text-xs">
                  {#each address(r.addresses) as a (a)}<div>{a}</div>{:else}
                    <span class="font-sans text-muted-foreground">None yet</span>
                  {/each}
                  {#if r.content}
                    <div class="font-sans text-muted-foreground">dials {r.content}</div>
                  {/if}
                  {#if r.hostnames && r.hostnames.length > 1}
                    <div class="font-sans text-muted-foreground">
                      serves {r.hostnames.length} hostnames
                    </div>
                  {/if}
                </Table.Cell>
                <Table.Cell
                  data-label="Created"
                  class="whitespace-nowrap text-muted-foreground"
                  title={r.createdAt}
                >
                  {r.createdAt ? relativeTime(r.createdAt) : 'Unknown'}
                </Table.Cell>
              </Table.Row>
            {/each}
          </Table.Body>
        </ResponsiveTable>
      {/if}
    </section>

    {#if inv.ips.length > 0}
      <section class="space-y-2">
        <h3 class="text-sm font-semibold">Reserved addresses</h3>
        <ResponsiveTable>
          <Table.Header>
            <Table.Row>
              <Table.Head>Address</Table.Head>
              <Table.Head>Attached to</Table.Head>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {#each inv.ips as ip (ip.id)}
              {@const owner = inv.loadBalancers.find((r) => r.id === ip.attachedTo)}
              <Table.Row>
                <Table.Cell data-label="Address" class="font-mono text-xs">{ip.address}</Table.Cell>
                <Table.Cell data-label="Attached to">
                  {#if owner}{owner.name}{:else if ip.attachedTo}
                    <span class="font-mono text-xs">{ip.attachedTo}</span>
                  {:else}
                    <span class="text-amber-700 dark:text-amber-300">
                      Nothing. A detached address may still be billed.
                    </span>
                  {/if}
                </Table.Cell>
              </Table.Row>
            {/each}
          </Table.Body>
        </ResponsiveTable>
      </section>
    {/if}

    {#if inv.flavors.length > 0}
      <section class="space-y-2">
        <h3 class="text-sm font-semibold">Sizes on offer</h3>
        <div class="flex flex-wrap gap-1.5">
          {#each inv.flavors as f (f.id)}<Badge variant="outline">{f.label}</Badge>{/each}
        </div>
      </section>
    {/if}
  {/if}
</div>
