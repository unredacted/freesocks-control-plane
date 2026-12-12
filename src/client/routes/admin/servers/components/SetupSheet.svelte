<script lang="ts">
  /**
   * "Set up this backend" as a side sheet (docs/servers.md "Setting up a
   * backend"): the header, then the form (./SetupForm.svelte, which says what
   * it does). On a backend FCP already writes the same sheet CHANGES the setup
   * (docs/servers.md "Changing a backend's setup").
   *
   * Props: open (bindable), slug, setup (the current view), accounts (the DNS
   * accounts, switched-on first)
   */
  import * as Sheet from '@client/components/ui/sheet';
  import type { BackendSetupView } from '../../../../../shared/contracts/servers';
  import type { OriginAccount } from '../lib/setupChange';
  import SetupForm from './SetupForm.svelte';

  interface Props {
    open: boolean;
    slug: string;
    setup: BackendSetupView | null;
    accounts: OriginAccount[];
  }
  let { open = $bindable(false), slug, setup, accounts }: Props = $props();
  let changing = $derived(setup?.established ?? false);
</script>

<Sheet.Root bind:open>
  <Sheet.Content side="right" class="gap-0 overflow-y-auto sm:max-w-2xl">
    <Sheet.Header class="border-b">
      <Sheet.Title>
        {setup?.running ? 'Setting up' : changing ? 'Change setup' : 'Set up'} · {slug}
      </Sheet.Title>
      <Sheet.Description>
        {#if setup?.running}You can close this sheet while setup runs.
        {:else if changing}
          The profile and the set-up modes stay as they are. Add a mode, or pick the zone for
          WebSocket node hostnames. You see what a change does before it runs.
        {:else}
          Choose connection modes, then review what FCP will create. Setup keys are never stored.
        {/if}
      </Sheet.Description>
    </Sheet.Header>

    <div class="p-4">
      <SetupForm {slug} {setup} {accounts} active={open} onClose={() => (open = false)} />
    </div>
  </Sheet.Content>
</Sheet.Root>
