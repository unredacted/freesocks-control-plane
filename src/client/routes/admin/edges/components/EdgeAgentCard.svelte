<script lang="ts">
  /**
   * What to run on the node of an address served by an agent there
   * (capability `nodeAgent`: LocalToNet). The lines carry the node's token, so
   * they arrive masked; "Show token" asks again for them in full (audited) and
   * "Hide" drops them. Nothing here calls the provider. Opened before the
   * tunnel is made, the card asks again when the address starts to wait for
   * its agent, and "Check again" asks at any time.
   *
   * Props:
   *   edgeId: string
   *   waiting: boolean   the address waits for the agent now (`agent_not_connected`)
   */
  import { untrack } from 'svelte';
  import { createMutation } from '@tanstack/svelte-query';
  import Eye from '@lucide/svelte/icons/eye';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import EyeOff from '@lucide/svelte/icons/eye-off';
  import type { EdgeAgentCommand } from '@shared/contracts/edges';
  import { Button } from '@client/components/ui/button';
  import InlineError from '@client/components/InlineError.svelte';
  import { fetchEdgeAgentCommand } from '@client/lib/edgesApi';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import CopyButton from './CopyButton.svelte';
  import { agentCommandText, agentCommandWords } from './agentCommand';

  interface Props {
    edgeId: string;
    waiting: boolean;
  }
  let { edgeId, waiting }: Props = $props();

  let view = $state<EdgeAgentCommand | null>(null);

  const read = createMutation(() => ({
    mutationFn: (a: { id: string; reveal: boolean }) => fetchEdgeAgentCommand(a.id, a.reveal),
    onSuccess: (v, a) => {
      if (a.id === edgeId) view = v;
    },
  }));

  // A new address in the drawer starts masked, and a revealed token never
  // outlives the address it was shown for.
  $effect(() => {
    const id = edgeId;
    untrack(() => {
      view = null;
      read.mutate({ id, reveal: false });
    });
  });

  // Nothing to run when the drawer opened (the tunnel not made yet): ask again
  // once the address waits for its agent, which it does only after the tunnel
  // is made. A ready answer is kept (a reveal is never re-asked unseen).
  $effect(() => {
    if (!waiting) return;
    untrack(() => {
      if (view?.state === 'ready' || read.isPending) return;
      read.mutate({ id: edgeId, reveal: false });
    });
  });

  const words = $derived(agentCommandWords(view, waiting));
  const ready = $derived(view?.state === 'ready' ? view : null);
  const text = $derived(ready ? agentCommandText(ready) : '');
  const error = $derived(
    read.isError && read.variables?.id === edgeId ? edgeErrorMessage(read.error) : null,
  );
</script>

<section class="space-y-3" aria-labelledby="edge-agent-title">
  <div class="flex flex-wrap items-start justify-between gap-2">
    <div>
      <h3 id="edge-agent-title" class="text-sm font-semibold">Run this on the node</h3>
      <p class="text-muted-foreground text-xs">{words.lead}</p>
    </div>
    {#if ready}
      {#if ready.revealed}
        <Button
          size="sm"
          variant="outline"
          disabled={read.isPending}
          onclick={() => read.mutate({ id: edgeId, reveal: false })}
        >
          <EyeOff aria-hidden="true" /> Hide token
        </Button>
      {:else}
        <Button
          size="sm"
          variant="outline"
          disabled={read.isPending}
          onclick={() => read.mutate({ id: edgeId, reveal: true })}
        >
          <Eye aria-hidden="true" /> Show token
        </Button>
      {/if}
    {/if}
  </div>
  {#if error}
    <InlineError message={error} />
  {/if}
  {#if ready}
    <div class="relative">
      <pre
        class="bg-muted overflow-x-auto rounded-md p-3 pr-12 font-mono text-xs whitespace-pre-wrap break-all"
        data-testid="agent-command">{text}</pre>
      {#if ready.revealed}
        <CopyButton value={text} label="Copy the commands" class="absolute top-1 right-1 size-8" />
      {/if}
    </div>
    <ul class="text-muted-foreground space-y-1 text-xs">
      {#each words.notes as n (n)}<li>{n}</li>{/each}
    </ul>
  {:else if words.missing}
    <div class="flex flex-wrap items-center justify-between gap-2">
      <p class="text-sm">{words.missing}</p>
      {#if view && view.state !== 'not_agent'}
        <Button
          size="sm"
          variant="outline"
          disabled={read.isPending}
          onclick={() => read.mutate({ id: edgeId, reveal: false })}
        >
          <RefreshCw aria-hidden="true" /> Check again
        </Button>
      {/if}
    </div>
  {/if}
</section>
