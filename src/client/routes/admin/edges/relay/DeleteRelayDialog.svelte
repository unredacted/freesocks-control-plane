<script lang="ts">
  /**
   * Delete an origin: the typed slug AND a required choice of what the members on
   * this origin get afterwards (`restore-direct` | `keep-dark`).
   *
   * Props: open (bindable); origin; edgeCount (non-destroyed edges that will be torn down)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import type { OriginAdmin } from '@shared/contracts/edges';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Label } from '@client/components/ui/label';
  import {
    deleteRelay,
    edgeKeys,
    invalidateRelay,
    type RelayDeleteDisposition,
  } from '@client/lib/edgesApi';
  import { router } from '@client/stores/router.svelte';
  import { assertEdgeOk } from '../lib/edgeErrors';
  import { edgesPaths } from '../lib/routes';
  import ActionConfirm from './ActionConfirm.svelte';

  interface Props {
    open: boolean;
    relay: OriginAdmin;
    edgeCount: number;
  }
  let { open = $bindable(false), relay, edgeCount }: Props = $props();

  const qc = useQueryClient();
  let disposition = $state<RelayDeleteDisposition | null>(null);
  let force = $state(false);
  $effect(() => {
    if (open) {
      disposition = null;
      force = false;
    }
  });

  const manual = $derived(relay.origin.kind === 'manual');
  const OPTIONS: Array<{ id: RelayDeleteDisposition; title: string; text: string }> = [
    {
      id: 'restore-direct',
      title: 'Give members the direct address again',
      text: 'Fronted-only delivery is lifted. At their next refresh, members on this node get its own address. Choose this when the node stays in service without fronts. The node address becomes visible to members and anyone watching them.',
    },
    {
      id: 'keep-dark',
      title: 'Keep members dark',
      text: 'Fronted-only delivery stays on with no node behind it. Members on this node get "temporarily unavailable" and keep their last configuration, which stops working once the addresses are destroyed. Choose this when the node address must never be handed out, such as before you front it again. Release the leftover binding later in Settings.',
    },
  ];

  async function run(): Promise<void> {
    if (!disposition) return;
    assertEdgeOk(await deleteRelay(relay.id, disposition, force));
    toast.success('Started. Its addresses are torn down in the background.');
    invalidateRelay(qc, relay.slug);
    void qc.invalidateQueries({ queryKey: edgeKeys.deliveryBindings });
    router.navigate(edgesPaths.overview());
  }
</script>

<ActionConfirm
  bind:open
  title={manual ? `Delete node ${relay.slug}?` : `Stop fronting ${relay.slug}?`}
  body={`This retires every transport and destroys ${edgeCount === 1 ? 'the 1 address' : `all ${edgeCount} addresses`} of the node at the provider. It cannot be undone.`}
  typed={relay.slug}
  confirmLabel={manual ? 'Delete node' : 'Stop fronting'}
  danger
  disabled={disposition === null}
  {run}
>
  <fieldset class="space-y-2">
    <legend class="mb-1 font-medium">
      What should members on this node get afterwards? (required)
    </legend>
    {#if manual}
      <p class="text-xs text-muted-foreground">
        FCP serves no subscriptions for a node added by hand, so both choices do the same. Pick
        either.
      </p>
    {/if}
    {#each OPTIONS as opt (opt.id)}
      <label
        class="flex cursor-pointer items-start gap-2 rounded-md border p-3 has-[:checked]:border-primary has-[:checked]:bg-primary/5"
      >
        <input
          type="radio"
          name="relay-delete-disposition"
          class="mt-1 accent-primary"
          value={opt.id}
          checked={disposition === opt.id}
          onchange={() => (disposition = opt.id)}
        />
        <span>
          <span class="block font-medium">{opt.title}</span>
          <span class="block text-xs text-muted-foreground">{opt.text}</span>
        </span>
      </label>
    {/each}
    {#if disposition === null}
      <p class="text-xs text-muted-foreground">Choose one to continue.</p>
    {/if}
  </fieldset>
  {#if relay.activeRotationId || relay.quarantine}
    <div class="mt-3 flex items-start gap-2">
      <Checkbox id="relay-delete-force" bind:checked={force} class="mt-0.5" />
      <div>
        <Label for="relay-delete-force">
          {manual ? 'Delete' : 'Stop fronting'} even though the node is busy
        </Label>
        <p class="text-xs text-muted-foreground">
          {relay.quarantine
            ? 'The node is paused for safety, so FCP does not know which Hosts the backend serves. Check the backend Hosts by hand afterwards.'
            : 'A replacement is running. Forcing abandons it.'}
        </p>
      </div>
    </div>
  {/if}
</ActionConfirm>
