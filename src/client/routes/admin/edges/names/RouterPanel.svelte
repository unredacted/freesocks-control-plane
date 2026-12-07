<script lang="ts">
  /**
   * A port's cover-site router, on a router list's page (docs/edges.md "A
   * list with a site per name"): its state in one line, each node's proofs,
   * and "Turn the router on" / "Turn the router off". Turning it on is its
   * own op, proven node by node; a node that cannot report the router port
   * asks for an acknowledgement first.
   *
   * Wording: ./lib/routerWords.ts (pure, unit-tested).
   *
   * Props: bindingId (the list's binding to the port).
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import { ApiCallError } from '@client/lib/api';
  import { invalidateSni, routerQuery, turnRouterOff, turnRouterOn } from '@client/lib/sniApi';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import StatusDot from '../simple/StatusDot.svelte';
  import { ROUTER_ACTION_WORDS as W, routerLine, routerNodeLine } from './lib/routerWords';
  import { sniErrorWords } from './lib/words';

  let { bindingId }: { bindingId: string } = $props();
  const qc = useQueryClient();
  const status = routerQuery(() => bindingId);
  let line = $derived(status.data ? routerLine(status.data) : null);

  let onOpen = $state(false);
  let offOpen = $state(false);
  let ackOpen = $state(false);
  let busy = $state(false);

  async function on(acknowledge: boolean) {
    onOpen = false;
    ackOpen = false;
    busy = true;
    try {
      await turnRouterOn(bindingId, acknowledge);
      toast.success(W.onDone);
    } catch (e) {
      const code = e instanceof ApiCallError ? e.payload.error.code : null;
      if (code === 'edge.sni.router_unverified_nodes' && !acknowledge) ackOpen = true;
      else toast.error(sniErrorWords(code));
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }

  async function off() {
    offOpen = false;
    busy = true;
    try {
      await turnRouterOff(bindingId);
      toast.success(W.offDone);
    } catch (e) {
      toast.error(sniErrorWords(e instanceof ApiCallError ? e.payload.error.code : null));
    } finally {
      busy = false;
      invalidateSni(qc);
    }
  }
</script>

<div class="mt-3 space-y-2 rounded-md border p-3" aria-label="Router">
  {#if status.isError}
    <p class="text-muted-foreground">The router's state could not be read just now.</p>
  {:else if status.data && line}
    {@const s = status.data}
    <div class="flex flex-wrap items-start gap-3">
      <p class="flex min-w-0 flex-1 items-start gap-2">
        <StatusDot dot={line.dot} class="mt-1.5" />
        <span>{line.text}</span>
      </p>
      {#if s.state === 'off'}
        <Button size="sm" disabled={busy || !s.enabled} onclick={() => (onOpen = true)}>
          {W.on}
        </Button>
      {:else if s.state === 'converting' || s.state === 'active'}
        <Button variant="outline" size="sm" disabled={busy} onclick={() => (offOpen = true)}>
          {W.off}
        </Button>
      {/if}
    </div>
    {#if s.state === 'off' && !s.enabled}
      <p class="text-muted-foreground">
        Lists with a site per SNI are off. Turn them on under SNIs, Settings.
      </p>
    {/if}
    {#if s.nodes.length > 0 && s.state !== 'off'}
      <ul class="divide-y rounded-md border" aria-label="Nodes behind the router">
        {#each s.nodes as n (n.relaySlug + n.listenerKey)}
          <li class="px-2.5 py-1.5">
            <span class="font-medium">{n.relaySlug}</span>
            <span class="text-muted-foreground block">{routerNodeLine(n)}</span>
          </li>
        {/each}
      </ul>
    {/if}
  {/if}
</div>

<ConfirmDialog
  bind:open={onOpen}
  title={W.onTitle}
  body={W.onBody}
  confirmLabel={W.on}
  onConfirm={() => void on(false)}
/>
<ConfirmDialog
  bind:open={ackOpen}
  title={W.ackTitle}
  body={W.ackBody}
  confirmLabel={W.ackConfirm}
  onConfirm={() => void on(true)}
/>
<ConfirmDialog
  bind:open={offOpen}
  title={W.offTitle}
  body={W.offBody}
  confirmLabel={W.off}
  danger
  onConfirm={() => void off()}
/>
