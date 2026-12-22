<script lang="ts">
  import AdminLayout from './AdminLayout.svelte';
  import AdminListState from './AdminListState.svelte';
  import DonationPlatformCard from './DonationPlatformCard.svelte';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { formatBytes } from '../../lib/utils';
  import { adminConfigDonationsQuery, adminTiersQuery, queryKeys } from '../../lib/queries';
  import {
    DonationActionResult,
    type DonatedConfigView,
  } from '../../../shared/contracts/configDonations';
  import { configStatus, type Tone } from './configDonationWords';

  const qc = useQueryClient();
  const donations = adminConfigDonationsQuery();
  const tiers = adminTiersQuery();
  let pending = $state<DonatedConfigView | null>(null);

  const TONES: Record<Tone, string> = {
    good: 'bg-emerald-500/15 text-emerald-600',
    wait: 'bg-primary/10 text-primary',
    bad: 'bg-amber-500/15 text-amber-600',
    quiet: 'bg-muted text-muted-foreground',
  };
  const ended = (c: DonatedConfigView) => c.state === 'done' || c.state === 'failed';

  const withdraw = createMutation(() => ({
    mutationFn: (c: DonatedConfigView) =>
      apiClient.post(
        '/api/v1/admin/config-donations/withdraw',
        { platform: c.platform, id: c.id },
        DonationActionResult,
      ),
    onSuccess: () => {
      pending = null;
      void qc.invalidateQueries({ queryKey: queryKeys.adminConfigDonations });
      toast.success('Withdrawing it');
    },
    onError: (err) => toast.error('Could not withdraw it', { description: apiErrorMessage(err) }),
  }));
</script>

{#snippet row(c: DonatedConfigView)}
  {@const s = configStatus(c)}
  <li class="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-3 text-sm">
    <div class="min-w-0">
      <div class="flex flex-wrap items-center gap-2">
        <span class="font-medium">{c.name}</span>
        <span class="rounded px-2 py-0.5 text-xs {TONES[s.tone]}">{s.label}</span>
        <span class="text-muted-foreground">{c.node}</span>
      </div>
      {#if s.detail}<p class="mt-0.5 text-xs text-muted-foreground">{s.detail}</p>{/if}
    </div>
    <div class="flex items-center gap-4 text-xs text-muted-foreground tabular-nums">
      {#if c.deliveries !== null}
        <span>Handed out {c.deliveries.toLocaleString('en')} times</span>
      {/if}
      {#if c.usedBytes !== null}
        <span>
          {formatBytes(c.usedBytes)}{c.limitBytes ? ` of ${formatBytes(c.limitBytes)}` : ''} used
        </span>
      {/if}
      {#if !ended(c) && c.state !== 'withdrawing'}
        <Button size="sm" variant="ghost" onclick={() => (pending = c)}>Withdraw</Button>
      {/if}
    </div>
  </li>
{/snippet}

<AdminLayout>
  <h1 class="mb-2 text-2xl font-bold">Config donations</h1>
  <p class="mb-6 text-sm text-muted-foreground">
    Give working configs to outside platforms that pass them on to people who need one. FCP makes
    the keys, keeps their links working and takes them back when you ask.
  </p>

  {#if donations.isPending || tiers.isPending}
    <div class="space-y-3">
      <Skeleton class="h-72 w-full" />
      <Skeleton class="h-12 w-full" />
    </div>
  {:else if donations.isError}
    <AdminListState error={donations.error} onRetry={() => void donations.refetch()} />
  {:else if tiers.isError}
    <AdminListState error={tiers.error} onRetry={() => void tiers.refetch()} />
  {:else}
    {#each donations.data.platforms as p (p.id)}
      {@const configs = donations.data.configs.filter((c) => c.platform === p.id)}
      {@const open = configs.filter((c) => !ended(c))}
      {@const past = configs.filter(ended)}
      <DonationPlatformCard
        platform={p}
        nodes={donations.data.nodes}
        tiers={tiers.data}
        {configs}
      />

      <h2 class="mb-2 font-semibold">Configs at {p.label}</h2>
      {#if open.length === 0}
        <AdminListState emptyText="None yet." />
      {:else}
        <ul class="divide-y divide-border rounded-lg border border-border bg-card">
          {#each open as c (c.id)}{@render row(c)}{/each}
        </ul>
      {/if}
      {#if past.length > 0}
        <details class="mt-4">
          <summary class="cursor-pointer text-sm text-muted-foreground">
            Withdrawn lately ({past.length})
          </summary>
          <ul class="mt-2 divide-y divide-border rounded-lg border border-border bg-card">
            {#each past as c (c.id)}{@render row(c)}{/each}
          </ul>
        </details>
      {/if}
    {/each}
  {/if}

  <AlertDialog.Root open={!!pending} onOpenChange={(o) => (o ? null : (pending = null))}>
    <AlertDialog.Content>
      <AlertDialog.Header>
        <AlertDialog.Title>Withdraw {pending?.name}?</AlertDialog.Title>
        <AlertDialog.Description>
          It stops working for everyone using it. While donating is on, FCP makes a new one in its
          place; lower the number to keep live if you want fewer.
        </AlertDialog.Description>
      </AlertDialog.Header>
      <AlertDialog.Footer>
        <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
        <AlertDialog.Action
          onclick={() => pending && withdraw.mutate(pending)}
          disabled={withdraw.isPending}
        >
          {withdraw.isPending ? 'Withdrawing…' : 'Withdraw'}
        </AlertDialog.Action>
      </AlertDialog.Footer>
    </AlertDialog.Content>
  </AlertDialog.Root>
</AdminLayout>
