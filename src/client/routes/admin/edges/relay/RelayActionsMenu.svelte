<script lang="ts">
  /**
   * The header "Actions" menu of the origin page, with its dialogs.
   *
   * Props: origin; listeners; edgeCount; onRotationStarted(rotationId)
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import type { OriginAdmin, RelayListenerAdmin } from '@shared/contracts/edges';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { invalidateProbes, probeRelay, updateRelay } from '@client/lib/edgesApi';
  import ActionConfirm from './ActionConfirm.svelte';
  import DeleteRelayDialog from './DeleteRelayDialog.svelte';
  import EditRelayDialog from './EditRelayDialog.svelte';
  import HostModeDialog from './HostModeDialog.svelte';
  import ProvisionDialog from './ProvisionDialog.svelte';
  import { relayAction } from './actions.svelte';

  interface Props {
    relay: OriginAdmin;
    listeners: RelayListenerAdmin[];
    /** Non-destroyed edges (the delete dialog says how many are torn down). */
    edgeCount: number;
    onRotationStarted: (rotationId: string) => void;
  }
  let { relay, listeners, edgeCount, onRotationStarted }: Props = $props();

  const act = relayAction(() => relay.slug);

  let editOpen = $state(false);
  let deleteOpen = $state(false);
  let hostModeOpen = $state(false);
  let provisionOpen = $state(false);
  let disableOpen = $state(false);
  let autoRotateOpen = $state(false);

  const busy = $derived(relay.deleting);

  function probeNow(): void {
    act.mutate({
      run: () => probeRelay(relay.id),
      success: (res: { runIds: string[]; skipped: string[] }) =>
        res.runIds.length > 0
          ? `${res.runIds.length} probe run(s) requested${res.skipped.length > 0 ? `, ${res.skipped.length} target(s) skipped` : ''}. Results in a minute or two.`
          : 'No probe started. Check that probes are on, a source is enabled and the hourly budget is not used up.',
      also: invalidateProbes,
    });
  }
  function enable(): void {
    act.mutate({
      run: () => updateRelay(relay.id, { enabled: true }),
      success: 'Node turned on. Its subscriptions are rendered again.',
    });
  }
</script>

<DropdownMenu.Root>
  <DropdownMenu.Trigger>
    {#snippet child({ props })}
      <Button {...props} variant="outline">Actions <ChevronDown /></Button>
    {/snippet}
  </DropdownMenu.Trigger>
  <DropdownMenu.Content align="end" class="w-60">
    <DropdownMenu.Item disabled={busy} onSelect={() => (provisionOpen = true)}>
      Provision an address
    </DropdownMenu.Item>
    <DropdownMenu.Item disabled={act.isPending} onSelect={probeNow}>Probe now</DropdownMenu.Item>
    <DropdownMenu.Separator />
    {#if relay.enabled}
      <DropdownMenu.Item disabled={busy} onSelect={() => (disableOpen = true)}>
        Turn this node off
      </DropdownMenu.Item>
    {:else}
      <DropdownMenu.Item disabled={busy || act.isPending} onSelect={enable}>
        Turn this node on
      </DropdownMenu.Item>
    {/if}
    <DropdownMenu.Item disabled={busy} onSelect={() => (autoRotateOpen = true)}>
      Turn automatic replacement {relay.autoRotate ? 'off' : 'on'}
    </DropdownMenu.Item>
    {#if relay.hostMode !== 'none'}
      <DropdownMenu.Item disabled={busy} onSelect={() => (hostModeOpen = true)}>
        {relay.hostMode === 'fcp'
          ? 'Write the backend Hosts myself'
          : 'Let FCP write the backend Hosts'}
      </DropdownMenu.Item>
    {/if}
    <DropdownMenu.Item disabled={busy} onSelect={() => (editOpen = true)}>Edit</DropdownMenu.Item>
    <DropdownMenu.Separator />
    <DropdownMenu.Item variant="destructive" disabled={busy} onSelect={() => (deleteOpen = true)}>
      {relay.origin.kind === 'manual' ? 'Delete node' : 'Stop fronting'}
    </DropdownMenu.Item>
  </DropdownMenu.Content>
</DropdownMenu.Root>

<EditRelayDialog bind:open={editOpen} {relay} />
<DeleteRelayDialog bind:open={deleteOpen} {relay} {edgeCount} />
<HostModeDialog bind:open={hostModeOpen} {relay} {listeners} />
<ProvisionDialog bind:open={provisionOpen} {relay} {listeners} onStarted={onRotationStarted} />

<ActionConfirm
  bind:open={disableOpen}
  title={`Turn ${relay.slug} off?`}
  body={relay.origin.kind === 'manual'
    ? 'Replacements and automatic provisioning stop for this node. Its addresses stay where they are.'
    : 'Members on this node get "temporarily unavailable" until you turn it on again, because it is fronted-only. Its addresses stay provisioned and keep billing.'}
  confirmLabel="Turn off"
  danger
  run={() =>
    act.mutateAsync({
      run: () => updateRelay(relay.id, { enabled: false }),
      success: 'Node turned off.',
      quiet: true,
    })}
/>

<ActionConfirm
  bind:open={autoRotateOpen}
  title={relay.autoRotate ? 'Turn automatic replacement off?' : 'Turn automatic replacement on?'}
  body={relay.autoRotate
    ? 'The block detector keeps watching but never replaces an address on its own. A suspected block waits for you on the overview.'
    : 'The block detector replaces a suspected blocked address on its own, within the cooldown and daily cap. Each replacement can cost provider budget. The fleet switch in Settings must also be on.'}
  confirmLabel={relay.autoRotate ? 'Turn off' : 'Turn on'}
  run={() =>
    act.mutateAsync({
      run: () => updateRelay(relay.id, { autoRotate: !relay.autoRotate }),
      success: relay.autoRotate
        ? 'Automatic replacement is off for this node.'
        : 'Automatic replacement is on for this node.',
      quiet: true,
    })}
/>
