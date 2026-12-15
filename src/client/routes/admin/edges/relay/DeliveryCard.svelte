<script lang="ts">
  /**
   * Edge-required delivery of one origin: are members served through edges, on
   * the direct address, or dark, and why. The judgement is the server's
   * (`setup-status`'s `delivery`, the same projection every page reads);
   * lib/statusWords.ts words it. Also addresses the render preview.
   *
   * Props: origin
   */
  import { RenderClientFamily, type OriginAdmin } from '@shared/contracts/edges';
  import * as Card from '@client/components/ui/card';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { edgeKeys, serveRelayDirect, setupStatusQuery } from '@client/lib/edgesApi';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { SETUP_STEP_TITLES } from '@client/lib/edgeCodes';
  import RenderPreview from '../forms/RenderPreview.svelte';
  import { setupStepTarget } from '../lib/routes';
  import { deliveryWords } from '../lib/statusWords';

  interface Props {
    relay: OriginAdmin;
  }
  let { relay }: Props = $props();

  const setupQ = setupStatusQuery(() => relay.slug);
  const setup = $derived(setupQ.data ?? null);
  const kind = $derived(setup?.delivery?.kind ?? null);
  const delivery = $derived(setup?.delivery ? deliveryWords(setup.delivery) : null);
  let previewOpen = $state(false);
  // The preview opens on the family the status sampled: the first that carries
  // a live listener (sing-box wherever it can, Mihomo on an XHTTP-only node).
  const sampleFamily = $derived.by(() => {
    const p = setup?.steps.find((s) => s.id === 'rendering')?.facts.preview;
    return RenderClientFamily.safeParse((p as { family?: unknown } | null | undefined)?.family)
      .data;
  });

  // "Serve this node directly again" (the restore workflow, `release_requirement`):
  // offered on an edge-required origin no setup run owns and no restore runs on.
  // The server releases the binding BEFORE any direct Host is enabled again.
  const qc = useQueryClient();
  const canServeDirect = $derived(
    relay.origin.kind !== 'manual' && !relay.bindingDeferred && !relay.setupOwned && !relay.restore,
  );
  let directOpen = $state(false);
  async function serveDirect() {
    await serveRelayDirect(relay.id);
    void qc.invalidateQueries({ queryKey: edgeKeys.all });
    toast.success('Putting the direct address back', {
      description: 'Each step is checked first. The node page shows progress.',
    });
  }
</script>

<Card.Root>
  <Card.Header>
    <Card.Title class="flex flex-wrap items-center gap-2">
      Delivery
      {#if delivery}<Badge variant={delivery.tone}>{delivery.headline}</Badge>{/if}
    </Card.Title>
    {#if relay.origin.kind !== 'manual' && kind !== 'direct'}
      <Card.Description>
        Subscriptions require provider addresses. The node’s own address is never a fallback.
      </Card.Description>
    {/if}
  </Card.Header>
  <Card.Content class="space-y-3 text-sm">
    {#if delivery}<p>{delivery.detail}</p>{/if}
    {#if delivery?.reason}
      <div
        class={kind === 'dark'
          ? 'rounded-md border border-destructive/40 bg-destructive/10 p-3'
          : 'rounded-md border border-amber-500/40 bg-amber-500/10 p-3'}
      >
        <p class="font-medium">Why: {delivery.reason}</p>
        {#if delivery.fix}
          <p class="mt-1 text-muted-foreground">{delivery.fix}</p>
        {/if}
      </div>
    {/if}
    {#if setup && !setup.complete && setup.currentStep}
      <p class="text-muted-foreground">
        Not ready yet. Next step: {SETUP_STEP_TITLES[setup.currentStep]}.
        <Link
          href={setupStepTarget(setup.currentStep, relay.slug)}
          class="font-medium text-primary hover:underline"
        >
          Do it
        </Link>
      </p>
    {/if}
    {#if relay.origin.kind !== 'manual'}
      <div>
        <Button variant="outline" size="sm" onclick={() => (previewOpen = !previewOpen)}>
          {previewOpen ? 'Hide the preview' : 'Preview what a member receives'}
        </Button>
      </div>
      {#if previewOpen}
        <!-- RenderPreview reads its family once: mount it after the status says
             which family it sampled, and again when that changes. -->
        {#if setupQ.isPending}
          <Skeleton class="h-24 w-full" />
        {:else}
          {#key sampleFamily}
            <RenderPreview relayId={relay.id} family={sampleFamily} />
          {/key}
        {/if}
      {/if}
    {/if}
    {#if canServeDirect}
      <div class="border-t pt-3">
        <p class="text-muted-foreground">
          {relay.quarantine
            ? 'Resolve the pause for safety first to serve this node directly again.'
            : 'To stop fronting this node, serve members its own address again.'}
        </p>
        <Button
          class="mt-2"
          variant="outline"
          size="sm"
          disabled={!!relay.quarantine}
          onclick={() => (directOpen = true)}
        >
          Serve this node directly again
        </Button>
      </div>
    {/if}
  </Card.Content>
</Card.Root>

<ConfirmDialog
  bind:open={directOpen}
  title="Serve this node directly again?"
  body="Members get this node's own address instead of fronted addresses. FCP checks every member is served, lifts fronted-only delivery, then re-enables the direct addresses it hid. The fronted addresses stay, so the node can be fronted again later."
  confirmLabel="Serve directly"
  danger
  onConfirm={serveDirect}
/>
