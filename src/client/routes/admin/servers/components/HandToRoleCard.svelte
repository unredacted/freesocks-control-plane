<script lang="ts">
  /**
   * Hand an adopted node to the node role (docs/servers.md "Handing an adopted
   * node to the node role"). An adopted node shows the action; its dialog asks
   * for the machine (the inventory host the role runs on) and says what the
   * role's first run does. While FCP waits for that run, the card shows the
   * exact command (with the addresses FCP accepts the run from) and Cancel.
   * Once the role has taken the node over, a line until its first report.
   *
   * Props: slug, intent (NodeIntentView), canWrite
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { cancelHandToRole, handToRole, invalidateServers } from '@client/lib/serversApi';
  import type { NodeIntentView } from '../../../../../shared/contracts/servers';
  import CopyButton from '../../edges/components/CopyButton.svelte';
  import { codeOf } from '../lib/run';
  import { serverErrorWords } from '../lib/words';
  import { handToRoleCommand, handToRoleSentence } from '../lib/handToRole';

  interface Props {
    slug: string;
    intent: NodeIntentView;
    canWrite: boolean;
  }
  let { slug, intent, canWrite }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  let open = $state(false);
  let busy = $state(false);
  let machineName = $state('');

  let takeover = $derived(intent.takeover);
  let waiting = $derived(takeover?.state === 'awaiting_role' ? takeover : null);
  // Offered on an adopted node nothing else is happening to.
  let offer = $derived(canWrite && intent.adopted && !takeover && !intent.retirement);
  let command = $derived(
    waiting ? handToRoleCommand({ name: intent.name, mode: intent.mode.slug }, waiting) : '',
  );

  function openDialog() {
    machineName = intent.machineName ?? '';
    open = true;
  }

  async function submit() {
    if (busy || !machineName.trim()) return;
    busy = true;
    try {
      await handToRole(slug, intent.id, machineName.trim());
      toast.success('Waiting for the node role. Run the command shown.');
      open = false;
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }

  async function cancel() {
    if (busy) return;
    busy = true;
    try {
      await cancelHandToRole(slug, intent.id);
      toast.success('Cancelled. The node stays adopted.');
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }
</script>

{#if offer}
  <div class="space-y-2 rounded-md border p-3 text-sm">
    <p>
      This node was adopted, so the node role does not run its machine. It gets no WARP egress and
      no machine settings from FCP.
    </p>
    <Button size="sm" variant="outline" onclick={openDialog}>
      Hand this node to the node role
    </Button>
  </div>
{:else if takeover && takeover.state !== 'done'}
  <section aria-labelledby={`${uid}-takeover`} class="space-y-2 rounded-md border p-3 text-sm">
    <h3 id={`${uid}-takeover`} class="font-medium">Handing this node to the node role</h3>
    <p role="status">{handToRoleSentence(takeover.state)}</p>
    {#if waiting}
      <div class="flex items-start gap-2">
        <code class="bg-muted block flex-1 rounded px-2 py-1.5 text-xs break-all">{command}</code>
        <CopyButton value={command} label="Copy the command" />
      </div>
      <p class="text-muted-foreground text-xs">
        FCP accepts the run only from this machine name, at these addresses, for this mode.
      </p>
      {#if canWrite}
        <Button size="sm" variant="ghost" disabled={busy} onclick={cancel}>Cancel</Button>
      {/if}
    {/if}
  </section>
{/if}

<Dialog.Root bind:open>
  <Dialog.Content class="sm:max-w-md">
    <Dialog.Header>
      <Dialog.Title>Hand {intent.name} to the node role</Dialog.Title>
      <Dialog.Description>
        The node keeps its record, its backend node and its addresses, and keeps serving. The first
        role run recreates the node container, so open sessions drop once. It also rewrites the
        machine's firewall, front server and kernel settings.
      </Dialog.Description>
    </Dialog.Header>
    <form
      class="space-y-4"
      onsubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <div class="space-y-1.5">
        <Label for={`${uid}-machine`}>Machine name</Label>
        <Input
          id={`${uid}-machine`}
          bind:value={machineName}
          placeholder="node7"
          autocomplete="off"
          spellcheck="false"
        />
        <p class="text-muted-foreground text-sm">
          The host in your Ansible inventory that the role runs on.
        </p>
      </div>
      <Dialog.Footer>
        <Button type="button" variant="outline" onclick={() => (open = false)}>Close</Button>
        <Button type="submit" disabled={busy || !machineName.trim()}>Hand it over</Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
