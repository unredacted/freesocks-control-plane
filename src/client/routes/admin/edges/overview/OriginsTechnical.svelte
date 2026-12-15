<script lang="ts">
  // Keep the maintenance warning and its confirmation next to the actions
  // it affects. Fleet figures and Reachability have dedicated destinations.
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import {
    invalidateConfig,
    invalidateOverview,
    maintenanceQuery,
    thawMaintenance,
  } from '@client/lib/edgesApi';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { relativeTime } from '../lib/time';

  const qc = useQueryClient();
  const maintenance = maintenanceQuery();
  let thawOpen = $state(false);
  async function thaw(): Promise<void> {
    await thawMaintenance();
    toast.success('New address work is allowed again.');
    invalidateConfig(qc);
    invalidateOverview(qc);
  }
</script>

{#if maintenance.data?.frozen}
  <div
    class="flex flex-wrap items-center gap-3 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-2.5 text-sm"
    role="status"
  >
    <div class="min-w-0 flex-1 basis-64">
      <p class="font-medium">New address work is paused</p>
      <p class="text-muted-foreground">
        Running replacements finish, nothing new starts.
        {#if maintenance.data.reason}Reason: {maintenance.data.reason}.{/if}
        {#if maintenance.data.since}Paused {relativeTime(maintenance.data.since)}.{/if}
      </p>
    </div>
    <Button size="sm" variant="outline" onclick={() => (thawOpen = true)}>Resume new work</Button>
  </div>
{/if}

<ConfirmDialog
  bind:open={thawOpen}
  title="Resume new address work?"
  body="Creating, putting in use and automatic replacement are allowed again for the whole fleet."
  confirmLabel="Resume new work"
  onConfirm={thaw}
/>
