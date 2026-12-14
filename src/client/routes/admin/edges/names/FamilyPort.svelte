<script lang="ts">
  /**
   * One binding on the list page. Tags may repeat across backends and profiles.
   * Always lead with the backend and match by binding ID, even while loading.
   * Only open rows mount the router and node controls.
   */
  import { transportName } from '@client/lib/transportName';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { ApiCallError } from '@client/lib/api';
  import { invalidateSni, transportsQuery, unbindFamily } from '@client/lib/sniApi';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { sniErrorWords } from './lib/words';
  import type { SniBinding, SniTransportNode } from '../../../../../shared/contracts/sni';
  import { serversPaths } from '../../servers/lib/routes';
  import { serverTreeQuery } from '@client/lib/serversApi';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { toneOfDot } from '../../servers/ui/parts';
  import TestNameDialog from './TestNameDialog.svelte';
  import TransportNames from './TransportNames.svelte';
  import RouterPanel from './RouterPanel.svelte';
  import { nodeLineWords, namesStep } from './lib/transportWords';
  import { transportBars, transportPill } from './lib/snisModel';

  let { binding, router = false }: { binding: SniBinding; router?: boolean } = $props();
  const uid = $props.id();
  let expanded = $state(false);
  const backend = $derived(binding.backendSlug);
  const view = transportsQuery(() => backend);
  const transport = $derived(view.data?.transports.find((t) => t.list?.bindingId === binding.id));
  const tree = serverTreeQuery(() => backend);
  const name = $derived(tree.data?.instance?.name || backend || 'Missing backend');
  const tag = $derived(transportName(binding.inboundTag));
  const pill = $derived(
    transport && view.data
      ? transportPill(namesStep(transport, view.data.switches, null), transport)
      : null,
  );
  const bars = $derived(transport ? transportBars(tree.data?.nodes ?? [], transport) : null);
  // A node can run the profile without a front. Include it in the affected
  // nodes, but never count it as delivering SNIs or present a test action.
  const profileOnly = $derived.by(() => {
    if (!transport) return [];
    const fronted = new Set(transport.nodes.map((n) => n.nodeUuid));
    return transport.profileNodes.filter((n) => !fronted.has(n.nodeUuid));
  });
  const nodes = $derived([
    ...(transport?.nodes.map((n) => n.nodeName) ?? []),
    ...profileOnly.map((n) => n.name),
  ]);
  const PILL = { green: 'In use', amber: 'Testing', red: 'Failing', grey: 'Idle' } as const;

  let testing = $state<SniTransportNode | null>(null);
  let testOpen = $state(false);

  const qc = useQueryClient();
  let stopOpen = $state(false);
  async function stop() {
    try {
      await unbindFamily(binding.id);
      stopOpen = false;
      toast.success('FCP no longer manages the SNIs of that port.');
    } catch (e) {
      toast.error(sniErrorWords(e instanceof ApiCallError ? e.payload.error.code : null));
    } finally {
      invalidateSni(qc);
    }
  }
</script>

{#snippet nodeLink(label: string, uuid: string | null)}
  {#if uuid}
    <Link
      href={serversPaths.node(uuid, { backend })}
      class="text-primary inline-flex items-center font-medium hover:underline max-sm:min-h-11"
    >
      {label}
    </Link>
  {:else}
    <span class="font-medium">{label}</span>
  {/if}
{/snippet}

<li class="text-sm [overflow-wrap:anywhere]">
  <button
    type="button"
    class="group hover:bg-muted/40 focus-visible:ring-ring/60 grid w-full grid-cols-[1rem_minmax(0,1fr)_minmax(0,max-content)] items-center gap-x-3 gap-y-1 px-4 py-3 text-start outline-none focus-visible:ring-2 focus-visible:ring-inset @min-[44rem]:[grid-template-columns:var(--port-columns)]"
    aria-expanded={expanded}
    aria-controls={expanded ? uid : undefined}
    onclick={() => (expanded = !expanded)}
  >
    <ChevronRight
      aria-hidden="true"
      class="text-muted-foreground size-4 group-aria-expanded:rotate-90 rtl:rotate-180"
    />
    <span class="min-w-0 font-semibold">
      <span class="text-muted-foreground text-xs font-medium @min-[44rem]:sr-only">Backend </span>
      {name}
      {#if backend && name !== backend}
        <span class="text-muted-foreground block text-xs font-normal">{backend}</span>
      {/if}
    </span>
    <span class="min-w-0 @max-[44rem]:col-start-2 @max-[44rem]:col-end-4">
      {tag}{transport?.port ? ` · ${transport.port}` : ''}
      {#if transport?.profileName}
        <span class="text-muted-foreground text-xs @min-[44rem]:block">
          <span class="me-1 @min-[44rem]:hidden"> · </span>{transport.profileName}
        </span>
      {/if}
    </span>
    <span class="min-w-0 @max-[44rem]:col-start-2 @max-[44rem]:col-end-4">
      {#if nodes.length}
        <span class="text-muted-foreground me-1 text-xs @min-[44rem]:sr-only">
          {nodes.length === 1 ? 'Node' : 'Nodes'}
        </span>
        {nodes[0]}{#if nodes.length > 1}
          <span class="text-primary ms-1.5 text-xs font-semibold">+{nodes.length - 1}</span>
        {/if}
      {:else if transport}
        <span class="text-muted-foreground">No nodes</span>
      {:else}
        <span aria-hidden="true" class="text-muted-foreground @max-[44rem]:hidden">—</span>
      {/if}
    </span>
    <span
      class="min-w-0 text-end @max-[44rem]:col-start-3 @max-[44rem]:row-start-1 @max-[44rem]:max-w-28"
    >
      {#if view.isError}
        <StatusPill kind="warn" label="Read failed" />
      {:else if !backend || (view.data && !transport)}
        <StatusPill kind="warn" label={backend ? 'Transport missing' : 'Backend missing'} />
      {:else if pill}
        <StatusPill kind={pill.kind} label={pill.label} />
      {:else}
        <span class="text-muted-foreground">Loading…</span>
      {/if}
    </span>
  </button>

  {#if expanded}
    <div id={uid} class="bg-muted/20 border-t p-4 @min-[44rem]:ps-11 max-sm:[&_button]:min-h-11">
      {#if backend}
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
          <Link
            href={serversPaths.backends({ backend })}
            class="text-primary inline-flex items-center font-medium hover:underline max-sm:min-h-11"
          >
            Backend settings
          </Link>
          <span class="text-muted-foreground font-mono text-xs">{binding.inboundTag}</span>
        </div>
      {/if}
      {#if view.isError}
        <div class="mt-2 flex flex-wrap items-center gap-2">
          Could not load this backend’s transports.
          <Button variant="outline" size="sm" onclick={() => view.refetch()}>Retry</Button>
        </div>
      {:else if !backend || (view.data && !transport)}
        <div class="mt-2 flex flex-wrap items-center justify-between gap-3">
          <p class="text-warning">
            {backend
              ? 'This transport was missing at the last refresh. Check it under Nodes.'
              : 'The attached backend is no longer available.'}
          </p>
          <Button variant="outline" size="sm" onclick={() => (stopOpen = true)}>
            Stop managing
          </Button>
        </div>
        <ConfirmDialog
          bind:open={stopOpen}
          title="Stop managing this port's SNIs?"
          body={`${name} · ${tag}. The port’s SNIs and this list will stay in place.`}
          confirmLabel="Stop managing"
          danger
          onConfirm={stop}
        />
      {:else if !transport}
        <Skeleton class="mt-2 h-5 w-full max-w-48" />
      {:else}
        {#if bars}<CheckBars states={bars} height={18} axis class="mt-3" />{/if}
        <TransportNames
          backendSlug={backend}
          nodeUuid={null}
          {transport}
          switches={view.data?.switches}
          names={[]}
          serversHref={serversPaths.nodes({ backend })}
        />
        {#if router}
          <RouterPanel
            bindingId={binding.id}
            target={`${backend} · ${tag} · ${transport.profileName}`}
          />
        {/if}
        {#if nodes.length}
          <ul class="mt-3 divide-y border-t" aria-label={`Nodes on ${backend}`}>
            {#each transport.nodes as n (n.relaySlug)}
              {@const w = nodeLineWords(n)}
              <li class="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                <div class="min-w-0 grow">
                  {@render nodeLink(n.nodeName, n.nodeUuid)}
                  <p class="text-muted-foreground text-xs">{w.text}</p>
                </div>
                {#if n.serving}
                  <StatusPill kind={toneOfDot(w.dot)} label={PILL[w.dot]} />
                {:else}
                  <StatusPill kind="muted" label="Out of service" />
                {/if}
                {#if n.waitingTest > 0 && transport.send?.phase === 'panel_confirmed' && n.testable.length > 0}
                  <Button
                    size="sm"
                    onclick={() => {
                      testing = n;
                      testOpen = true;
                    }}
                  >
                    Test one SNI
                  </Button>
                {/if}
              </li>
            {/each}
            {#each profileOnly as n (n.nodeUuid)}
              <li class="flex flex-wrap items-center justify-between gap-2 py-2">
                {@render nodeLink(n.name, n.nodeUuid)}
                <span class="text-muted-foreground text-xs">Profile only</span>
              </li>
            {/each}
          </ul>
        {/if}
        {#if testing && transport.send}
          <TestNameDialog bind:open={testOpen} send={transport.send} node={testing} />
        {/if}
      {/if}
    </div>
  {/if}
</li>
