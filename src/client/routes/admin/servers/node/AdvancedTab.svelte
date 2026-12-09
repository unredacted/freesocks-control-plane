<script lang="ts">
  /**
   * A node page's Advanced tab: everything rare, behind a left menu
   * (`?part=`, lib/nodeSections.ts ADVANCED_PARTS). Raw ids and tags are in
   * mono here and only here. On a phone the menu is a row that scrolls sideways.
   *
   *   Identity            the node's ids and facts, then its origin's badges and
   *                       Actions menu (edges/relay/TechnicalDetails.svelte, identity)
   *   Hosts               every Host of its transports, each with Edit (FCP's own are not edited)
   *   Transports, raw     the origin's transport cards and Hosts plan, else each transport's raw fields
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
    onPick(p);
  }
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
    {NODE_PAGE_EMPTY.advancedDirect}
  </p>
{/snippet}

<div class="grid items-start gap-4 md:grid-cols-[200px_minmax(0,1fr)]" data-testid="node-advanced">
  <nav aria-label="Advanced" class="-mx-4 overflow-x-auto px-4 md:mx-0 md:px-0">
    <ul class="m-0 flex list-none gap-0.5 p-0 text-[13px] max-md:min-w-max md:flex-col">
      {#each ADVANCED_PARTS as p (p)}
        <li class={cn(p === 'remove' && 'md:mt-2')}>
          <a
            href={hrefOf(p)}
            aria-current={p === part ? 'page' : undefined}
            onclick={(e) => click(e, p)}
            class={cn(
              'focus-visible:ring-ring/50 block rounded-[7px] px-2.5 py-[7px] whitespace-nowrap outline-none focus-visible:ring-3',
              p === part
                ? 'bg-muted text-foreground font-semibold'
                : 'text-muted-foreground hover:text-foreground',
              p === 'remove' && p !== part && 'text-destructive hover:text-destructive',
            )}
          >
            {PART_LABELS[p]}
          </a>
        </li>
      {/each}
    </ul>
  </nav>

  <div class="min-w-0 space-y-4">
    {#if part === 'identity'}
      {#if node}
        <Card label="Identity">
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
              <span class="font-mono text-[12.5px]">{backend.slug}</span>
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
        <p class="text-muted-foreground rounded-xl border p-4 text-sm">
          A node added by hand has no backend Hosts. Its Hosts plan is under Transports, raw.
        </p>
      {:else}
        <Card label="Hosts" count={hosts.length}>
          {#if hosts.length === 0}
            <p
              class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]"
            >
              No Host on the backend names this node.
            </p>
          {:else}
            <div class="overflow-x-auto border-t">
              <table class="w-full border-collapse text-[13px]">
                <thead>
                  <tr class="text-muted-foreground text-left text-[11.5px]">
                    <th class="px-3 py-2 ps-4 font-semibold sm:ps-[18px]">Remark</th>
                    <th class="px-3 py-2 font-semibold">Transport tag</th>
                    <th class="px-3 py-2 font-semibold">Address</th>
                    <th class="px-3 py-2 font-semibold">State</th>
                    <th class="px-3 py-2"><span class="sr-only">Edit</span></th>
                  </tr>
                </thead>
                <tbody>
                  {#each hosts as { t, h } (h.addressUuid)}
                    <tr class="border-border/70 border-t">
                      <td class="px-3 py-2 ps-4 font-mono text-xs break-all sm:ps-[18px]">
                        {h.remark}
                      </td>
                      <td class="px-3 py-2 font-mono text-xs break-all">{t.tag}</td>
                      <td class="px-3 py-2 font-mono text-xs break-all">{h.address}:{h.port}</td>
                      <td class="px-3 py-2">
                        {#if h.fcpOwned}
                          <StatusPill kind="info" label="FCP keeps it" />
                        {:else if h.operatorFront}
                          <StatusPill kind="warn" label="Old front" />
                        {:else if h.isDisabled}
                          <StatusPill kind="muted" label="Off" />
                        {:else}
                          <StatusPill kind="ok" label="In use" />
                        {/if}
                      </td>
                      <td class="px-3 py-2 text-end">
                        {#if canWrite && onEditHost && !h.fcpOwned}
                          <Button
                            size="sm"
                            variant="ghost"
                            class="h-7"
                            aria-label={`Edit ${h.remark}`}
                            onclick={() => onEditHost(t, h)}
                          >
                            Edit
                          </Button>
                        {/if}
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </Card>
      {/if}
    {:else if part === 'transports'}
      {#if relaySlug}
        <TechnicalDetails slug={relaySlug} part="transports" />
      {/if}
      {#if node && node.transports.length > 0}
        <Card label="Transports on the backend" count={node.transports.length}>
          {#each node.transports as t (t.transportUuid)}
            <div class="border-border/70 border-t px-4 py-3 sm:px-[18px]">
              <p class="m-0 font-mono text-[12.5px] font-semibold break-all">{t.tag}</p>
              <dl
                class="text-muted-foreground mt-1 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-0.5 font-mono text-xs"
              >
                <dt>uuid</dt>
                <dd class="m-0 break-all">{t.transportUuid}</dd>
                <dt>protocol</dt>
                <dd class="m-0">
                  {t.protocol} · {t.network} · {t.security}{t.encrypted ? ' · encrypted' : ''}
                </dd>
                <dt>listen</dt>
                <dd class="m-0 break-all">
                  {t.listen ?? '*'}:{t.port ?? '*'}{t.path ? ` ${t.path}` : ''}
                </dd>
                {#if t.realityTarget}<dt>target</dt>
                  <dd class="m-0 break-all">{t.realityTarget}</dd>{/if}
                {#if t.realityPublicKey}<dt>public key</dt>
                  <dd class="m-0 break-all">{t.realityPublicKey}</dd>{/if}
                {#if t.serverNames?.length}<dt>SNIs</dt>
                  <dd class="m-0 break-all">{t.serverNames.join(', ')}</dd>{/if}
                <dt>groups</dt>
                <dd class="m-0 break-all">
                  {t.modeGroups.map((g) => `${g.name} (${g.groupUuid})`).join(', ') || 'none'}
                </dd>
              </dl>
            </div>
          {/each}
        </Card>
      {:else if !relaySlug}
        {@render needsOrigin()}
      {/if}
    {:else if part === 'replacements' || part === 'apps' || part === 'overrides'}
      {#if relaySlug}
        <TechnicalDetails slug={relaySlug} {part} />
      {:else}
        {@render needsOrigin()}
      {/if}
    {:else if part === 'logging'}
      <Card label="Logging and egress">
        <KvRow label="Xray logs" keyWidth="110px">
          FCP keeps client addresses out of every node's logs, checked each hour.
          {#snippet right()}
            <Link href={serversPaths.backends()} class="underline underline-offset-4">Change</Link>
          {/snippet}
        </KvRow>
        <KvRow label="WARP egress" keyWidth="110px">
          {#if !warp || warp.backend === 'off'}
            Off: every site goes out from the node itself.
          {:else if warp.node}
            {WARP_WORDS[warp.node]}{warp.backend === 'provision' ? ', routes not in use yet' : ''}.
          {:else}
            Not known for this node.
          {/if}
          {#snippet right()}
            <Link href={serversPaths.backends()} class="underline underline-offset-4">Change</Link>
          {/snippet}
        </KvRow>
      </Card>
    {:else if part === 'remove'}
      {#if remove}{@render remove()}{/if}
    {/if}
  </div>
</div>
