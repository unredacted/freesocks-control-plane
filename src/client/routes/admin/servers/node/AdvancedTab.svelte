<script lang="ts">
  /**
   * A node page's Advanced tab: everything rare, behind a left menu
   * (`?part=`, lib/nodeSections.ts ADVANCED_PARTS). Raw ids and tags are in
   * mono here and only here. On a phone the menu expands in place.
   *
   *   Identity            the node's ids and facts, then its origin's badges and
   *                       Actions menu (edges/relay/TechnicalDetails.svelte, identity)
   *   Backend addresses               every Host of its transports, each with Edit (FCP's own are not edited)
   *   Profile and groups     the origin's transport cards and Hosts plan, else each transport's raw fields
   *   Replacements        every provision / publish / replace run
   *   What apps receive   delivery and the connection plan
   *   Overrides           the pool and the block detector
   *   Logging and egress  where the logging and WARP egress of this node are set
   *   Pause or remove     the node's own actions (NodeActions, list) and stopping fronting
   *
   * The origin parts need an origin: a node nothing fronts says so.
   *
   * Props: part, hrefOf(part), onPick(part), relaySlug, node (null: an origin
   * added by hand), backend, intent, canWrite, warp (this node's WARP row),
   * onEditHost, remove (the page's Pause or remove list)
   */
  import type { Snippet } from 'svelte';
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { countryLabel } from '../lib/words';
  import { realCountry } from '../ui/flags';
  import { cn } from '@client/lib/utils';
  import type { AddressView, NodeView } from '../../../../../shared/contracts/servers';
  import TechnicalDetails from '../../edges/relay/TechnicalDetails.svelte';
  import CopyButton from '../../edges/components/CopyButton.svelte';
  import Card from '../ui/Card.svelte';
  import KvRow from '../ui/KvRow.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import { ADVANCED_PARTS, PART_LABELS, type AdvancedPart } from '../lib/nodeSections';
  import { NODE_PAGE_EMPTY } from '../lib/nodePageWords';
  import { serversPaths } from '../lib/routes';
  import type { NodeTransport } from '../lib/transportRows';

  interface Props {
    part: AdvancedPart;
    hrefOf: (part: AdvancedPart) => string;
    onPick: (part: AdvancedPart) => void;
    relaySlug: string | null;
    node: NodeView | null;
    backend: { slug: string; name: string } | null;
    machineName?: string | null;
    canWrite: boolean;
    warp?: {
      backend: 'off' | 'provision' | 'active';
      node: 'ready' | 'waiting' | 'unverified' | null;
    } | null;
    onEditHost?: (t: NodeTransport, host: AddressView | null) => void;
    remove?: Snippet;
  }
  let {
    part,
    hrefOf,
    onPick,
    relaySlug,
    node,
    backend,
    machineName = null,
    canWrite,
    warp = null,
    onEditHost,
    remove,
  }: Props = $props();

  function click(e: MouseEvent, p: AdvancedPart) {
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    menuOpen = false;
    onPick(p);
    picker?.focus({ preventScroll: true });
  }
  let picker = $state<HTMLButtonElement>();
  let menuOpen = $state(false);
  const uid = $props.id();
  const label = (p: AdvancedPart) => {
    if (!node && p === 'transports') return 'Ports and Hosts plan';
    return PART_LABELS[p];
  };
  // Historical links still resolve, even for a page with no backend record.
  const parts = $derived(
    ADVANCED_PARTS.filter((p) => node || p === part || (p !== 'hosts' && p !== 'logging')),
  );
  const hosts = $derived(
    (node?.transports ?? []).flatMap((t) => t.addresses.map((h) => ({ t, h }))),
  );
  const WARP_WORDS = {
    ready: 'WARP confirmed on this node',
    waiting: 'Waiting for the node role to set WARP up',
    unverified: 'WARP not confirmed on this node',
  } as const;
</script>

{#snippet needsOrigin()}
  <p class="text-muted-foreground rounded-xl border p-4 text-sm">
    No fronting information is available for this node. Check Ways in to see how members reach it.
  </p>
{/snippet}

<div
  class="grid items-start gap-4 grid-cols-1 md:grid-cols-[200px_minmax(0,1fr)]"
  data-testid="node-advanced"
>
  <nav aria-label="Advanced" class="min-w-0">
    <button
      type="button"
      bind:this={picker}
      class="bg-card flex min-h-11 w-full items-center justify-between gap-2 rounded-lg border px-3 text-start text-sm font-semibold md:hidden"
      aria-controls={uid}
      aria-expanded={menuOpen}
      onclick={() => (menuOpen = !menuOpen)}
    >
      {label(part)}
      <ChevronDown class={cn('size-4 shrink-0', menuOpen && 'rotate-180')} aria-hidden="true" />
    </button>
    <ul
      id={uid}
      class={cn(
        'm-0 list-none rounded-xl border bg-card p-1 text-[13px] max-md:mt-1',
        !menuOpen && 'max-md:hidden',
      )}
    >
      {#each parts as p (p)}
        <li class={cn((p === 'replacements' || p === 'remove') && 'mt-1 border-t pt-1')}>
          <a
            href={hrefOf(p)}
            aria-current={p === part ? 'page' : undefined}
            onclick={(e) => click(e, p)}
            class={cn(
              'focus-visible:ring-ring/50 flex min-h-11 items-center rounded-lg px-2.5 py-2 outline-none focus-visible:ring-3 md:min-h-9',
              p === part
                ? 'bg-primary/10 text-primary font-semibold'
                : 'text-muted-foreground hover:bg-muted hover:text-foreground',
              p === 'remove' && 'text-destructive',
            )}
          >
            {label(p)}
          </a>
        </li>
      {/each}
    </ul>
  </nav>

  <div class="min-w-0 space-y-4 [overflow-wrap:anywhere]">
    {#if part === 'identity'}
      {#if node}
        <Card label="Node identity">
          <KvRow label="Name"><span class="font-mono text-[12.5px]">{node.name}</span></KvRow>
          <KvRow label="Node id">
            <span class="font-mono text-[12.5px] break-all">{node.nodeUuid}</span>
            {#snippet right()}<CopyButton
                value={node.nodeUuid}
                label="Copy the node id"
              />{/snippet}
          </KvRow>
          {#if backend}
            <KvRow label="Backend">
              <span class="font-mono text-[12.5px]">
                {backend.name}{backend.name !== backend.slug ? ` (${backend.slug})` : ''}
              </span>
            </KvRow>
          {/if}
          {#if node.profile}
            <KvRow label="Profile">
              {node.profile.name}
              <span class="text-muted-foreground block font-mono text-xs break-all">
                {node.profile.profileUuid}
              </span>
            </KvRow>
          {/if}
          {#if node.address}
            <KvRow label="Address">
              <span class="font-mono text-[12.5px] break-all">
                {node.address}{node.port !== null ? `:${node.port}` : ''}
              </span>
            </KvRow>
          {/if}
          {#if realCountry(node.countryCode)}
            <KvRow label="Country">
              {countryLabel(node.countryCode)}
              <span class="text-muted-foreground font-mono text-xs">
                {realCountry(node.countryCode)}
              </span>
            </KvRow>
          {/if}
          {#if machineName}
            <KvRow label="Machine">
              <span class="font-mono text-[12.5px]">{machineName}</span>
            </KvRow>
          {/if}
          {#if node.xrayVersion}
            <KvRow label="Xray">
              <span class="font-mono text-[12.5px]">{node.xrayVersion}</span>
            </KvRow>
          {/if}
          {#if node.tags.length > 0}
            <KvRow label="Backend tags">
              <span class="font-mono text-[12.5px] break-all">{node.tags.join(', ')}</span>
            </KvRow>
          {/if}
        </Card>
      {/if}
      {#if relaySlug}
        <Card label="Fronting">
          <div class="border-border/70 border-t p-4 sm:px-[18px]">
            <TechnicalDetails slug={relaySlug} part="identity" />
          </div>
        </Card>
      {/if}
    {:else if part === 'hosts'}
      {#if !node}
        <p class="bg-card rounded-xl border p-4 text-sm">
          This node has no backend addresses to edit here.
          <a
            href={hrefOf('transports')}
            onclick={(e) => click(e, 'transports')}
            class="text-primary underline"
          >
            View ports and the Hosts plan
          </a>
        </p>
      {:else}
        <Card label="Backend addresses" count={hosts.length}>
          {#if hosts.length === 0}
            <p class="text-muted-foreground m-0 border-t p-4 text-sm">
              No backend addresses on these transports.{#if canWrite && node.transports.length}
                Add an address from Transports.{/if}
            </p>
          {:else}
            <ul class="m-0 list-none p-0">
              {#each hosts as { t, h } (h.addressUuid)}
                <li
                  class="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1 border-t px-4 py-3 text-[13px] sm:grid-cols-[minmax(0,1fr)_auto_auto]"
                >
                  <div>
                    <b class="font-semibold">{h.remark}</b>
                    <span class="text-muted-foreground ms-1.5 font-mono text-xs">{t.tag}</span>
                    <div class="font-mono text-xs">{h.address}:{h.port}</div>
                  </div>
                  <div>
                    {#if h.fcpOwned}
                      <StatusPill kind="info" label="Managed by FCP" />
                    {:else if h.operatorFront}
                      <StatusPill kind="warn" label="Old front" />
                    {:else if h.isDisabled}
                      <StatusPill kind="muted" label="Off" />
                    {:else}
                      <StatusPill kind="ok" label="Enabled" />
                    {/if}
                  </div>
                  {#if canWrite && onEditHost && !h.fcpOwned}
                    <Button
                      size="sm"
                      variant="outline"
                      class="max-sm:col-span-2 max-sm:min-h-11"
                      aria-label={`Edit ${h.remark}`}
                      onclick={() => onEditHost(t, h)}
                    >
                      Edit
                    </Button>
                  {/if}
                </li>
              {/each}
            </ul>
            <p class="text-muted-foreground m-0 border-t px-4 py-3 text-[13px]">
              {#if hosts.some(({ h }) => h.fcpOwned)}
                FCP updates managed templates automatically. See Ways in for the addresses members
                receive.
              {:else}
                An address here is a Host on the backend. Editing it does not move the transport to
                a new port.
              {/if}
            </p>
          {/if}
        </Card>
      {/if}
    {:else if part === 'transports'}
      {#if relaySlug}
        <TechnicalDetails slug={relaySlug} part="transports" />
      {/if}
      {#if node && node.transports.length > 0}
        <Card label={node.profile?.name ?? 'Backend transports'} count={node.transports.length}>
          {#if backend}
            <p class="text-muted-foreground m-0 border-t px-4 py-3 text-[13px]">
              To review mode groups, open <Link
                href={serversPaths.nodes({ backend: backend.slug })}
                class="text-primary underline"
              >
                Nodes
              </Link> and choose Details for {backend.name}. Changes there can affect other nodes.
            </p>
          {/if}
          {#each node.transports as t (t.transportUuid)}
            <div class="border-border/70 border-t px-4 py-3 sm:px-[18px]">
              <p class="m-0 font-mono text-[12.5px] font-semibold break-all">{t.tag}</p>
              <dl
                class="text-muted-foreground mt-1 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-0.5 font-mono text-xs"
              >
                <dt>Transport ID</dt>
                <dd class="m-0 break-all">{t.transportUuid}</dd>
                <dt>Protocol</dt>
                <dd class="m-0">
                  {t.protocol} · {t.network} · {t.security}{t.encrypted ? ' · encrypted' : ''}
                </dd>
                <dt>Listens on</dt>
                <dd class="m-0 break-all">
                  {t.listen ?? '*'}:{t.port ?? '*'}{t.path ? ` ${t.path}` : ''}
                </dd>
                {#if t.realityTarget}<dt>Target</dt>
                  <dd class="m-0 break-all">{t.realityTarget}</dd>{/if}
                {#if t.realityPublicKey}<dt>Public key</dt>
                  <dd class="m-0 break-all">{t.realityPublicKey}</dd>{/if}
                {#if t.serverNames?.length}<dt>SNIs</dt>
                  <dd class="m-0 break-all">{t.serverNames.join(', ')}</dd>{/if}
                {#if t.tlsServerName}<dt>Server name</dt>
                  <dd class="m-0 break-all">{t.tlsServerName}</dd>{/if}
                <dt>Mode groups</dt>
                <dd class="m-0 break-all">
                  {t.modeGroups.map((g) => `${g.name} (${g.groupUuid})`).join(', ') || 'none'}
                </dd>
              </dl>
            </div>
          {/each}
        </Card>
      {:else if node}
        <p class="bg-card rounded-xl border p-4 text-sm">
          {NODE_PAGE_EMPTY.noTransports} Check its profile on the backend.
        </p>
      {/if}
    {:else if part === 'replacements' || part === 'apps' || part === 'overrides'}
      {#if relaySlug}
        <TechnicalDetails slug={relaySlug} {part} />
      {:else}
        {@render needsOrigin()}
      {/if}
    {:else if part === 'logging' && !node}
      <p class="bg-card rounded-xl border p-4 text-sm">
        No backend node is linked here. Check logging and egress on the machine that runs this
        service.
      </p>
    {:else if part === 'logging'}
      <Card label="Logging and egress">
        <KvRow label="Xray logs" keyWidth="80px">
          FCP keeps client addresses out of every node's logs, checked each hour.
          {#snippet right()}
            <Link
              href={serversPaths.backends({ backend: backend?.slug })}
              class="underline underline-offset-4"
            >
              Change
            </Link>
          {/snippet}
        </KvRow>
        <KvRow label="WARP egress" keyWidth="80px">
          {#if warp?.backend === 'off'}
            Off. Traffic goes out from the node itself.
          {:else if warp?.node}
            {WARP_WORDS[warp.node]}{warp.backend === 'provision' ? ', routes not in use yet' : ''}.
          {:else}
            Not known for this node.
          {/if}
          {#snippet right()}
            <Link
              href={serversPaths.backends({ backend: backend?.slug })}
              class="underline underline-offset-4"
            >
              Change
            </Link>
          {/snippet}
        </KvRow>
      </Card>
    {:else if part === 'remove'}
      {#if remove}{@render remove()}{/if}
    {/if}
  </div>
</div>
