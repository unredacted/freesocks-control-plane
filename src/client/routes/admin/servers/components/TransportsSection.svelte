<script lang="ts">
  /**
   * A node's Transports, grouped by the mode they serve (lib/transportRows.ts,
   * docs/servers.md "A node's Transports"). Each row: whether members get it
   * (a dot and one sentence), how it is reached, its actions, a technical
   * line, and Details (the Hosts, each with Edit; the Host FCP keeps; the
   * operator's old fronts; listen address, target, mode groups, tag).
   *
   * The encrypted twin's and an extra mode's status and Stop button are on
   * their transport's row; turning one on stays in Modes.
   *
   * Props: slug, node, intent, canWrite, fronted (an origin fronts this node;
   * null while unknown), notLiveYet, sniList (which SNI list manages a
   * transport, for the fronted line), and the page's handlers.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import {
    extraModeAction,
    invalidateServers,
    nodeTwinAction,
    setupQuery,
  } from '@client/lib/serversApi';
  import type {
    AddressView,
    NodeIntentView,
    NodeView,
  } from '../../../../../shared/contracts/servers';
  import MoreText from '../../edges/components/MoreText.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import StatusDot from '../../edges/simple/StatusDot.svelte';
  import { codeOf } from '../lib/run';
  import {
    REACH_WORDS,
    shownOnRows,
    transportGroups,
    type NodeTransport,
    type Reach,
    type TransportRow,
  } from '../lib/transportRows';
  import { frontedAddressWords, frontsHint, serverErrorWords, splitAddresses } from '../lib/words';
  import PortChangesCard from './PortChangesCard.svelte';

  interface Props {
    slug: string;
    node: NodeView;
    intent: NodeIntentView | null;
    canWrite: boolean;
    fronted: boolean | null;
    notLiveYet: boolean;
    sniList: (transportUuid: string) => { slug: string; label: string } | null | 'unknown';
    onEditHost: (t: NodeTransport, host: AddressView | null) => void;
    onChangePort: (t: NodeTransport) => void;
    onAddTransport: () => void;
    onFront: () => void;
    onSection: (section: 'addresses' | 'snis') => void;
    sectionHref: (section: 'addresses' | 'snis') => string;
    /** The twin and extra modes shown on rows (Modes leaves them out). */
    onShown?: (shown: { twin: boolean; extraModes: string[] }) => void;
    /** The section heading's id (the page's section is labelled by it). */
    titleId: string;
  }
  let {
    slug,
    node,
    intent,
    canWrite,
    fronted,
    notLiveYet,
    sniList,
    onEditHost,
    onChangePort,
    onAddTransport,
    onFront,
    onSection,
    sectionHref,
    onShown,
    titleId,
  }: Props = $props();
  const qc = useQueryClient();
  const setup = setupQuery(() => slug);

  let groups = $derived(
    transportGroups({
      node,
      intent,
      modes: setup.data?.modes ?? null,
      fronted,
      canWrite,
    }),
  );
  $effect(() => onShown?.(shownOnRows(groups)));

  const CHIP: Record<Reach, string> = {
    fronted: 'bg-primary/15 text-foreground',
    twin: 'bg-primary/15 text-foreground',
    direct: 'bg-background text-foreground border',
    none: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300',
  };

  let busy = $state(false);
  async function act(run: () => Promise<unknown>, done: string) {
    if (busy) return;
    busy = true;
    try {
      await run();
      toast.success(done);
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }
  const stopTwin = () =>
    intent && act(() => nodeTwinAction(slug, intent.id, 'remove'), 'Being removed.');
  const extra = (mode: string, action: 'firewall-confirmed' | 'remove', done: string) =>
    intent && act(() => extraModeAction(slug, intent.id, mode, action), done);
</script>

{#snippet sectionLink(to: 'addresses' | 'snis', text: string)}
  <a
    href={sectionHref(to)}
    class="text-primary underline underline-offset-4"
    onclick={(e) => {
      e.preventDefault();
      onSection(to);
    }}
  >
    {text}
  </a>
{/snippet}

{#snippet hostRow(t: NodeTransport, host: AddressView)}
  <li class="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
    <span class={host.isDisabled ? 'text-muted-foreground line-through' : ''}>
      <span class="break-all">{host.remark}</span>
    </span>
    <span class="text-muted-foreground break-all">
      {host.address}:{host.port}{host.sni ? ` · ${host.sni}` : ''}{host.isDisabled ? ' · off' : ''}
    </span>
    {#if canWrite}
      <Button
        variant="ghost"
        size="sm"
        class="-my-1 h-7 px-2"
        aria-label={`Edit ${host.remark}`}
        onclick={() => onEditHost(t, host)}
      >
        Edit
      </Button>
    {/if}
  </li>
{/snippet}

{#snippet details(r: TransportRow)}
  {@const t = r.transport}
  {@const split = splitAddresses(t.addresses)}
  {@const count = split.members.length}
  <details class="text-sm" data-testid="transport-details">
    <summary class="text-muted-foreground w-fit cursor-pointer">
      Details{count > 0 ? ` · ${count} ${count === 1 ? 'address' : 'addresses'}` : ''}
    </summary>
    <div class="bg-background mt-2 space-y-3 rounded-md border p-3">
      {#if split.owned.length > 0}
        {@const list = sniList(t.transportUuid)}
        <div>
          <h4 class="text-muted-foreground text-xs font-medium uppercase">
            {notLiveYet ? 'What members will get once live' : 'What members get'}
          </h4>
          <p class="mt-1" data-testid="fronted-addresses">
            {#each frontedAddressWords( { reality: t.security === 'reality', list, twin: t.twin, encrypted: t.encrypted } ) as part, i (i)}{#if part.to === 'list' && list && list !== 'unknown'}<Link
                  href={edgesPaths.family(list.slug)}
                  class="text-primary underline underline-offset-4"
                >
                  {part.text}
                </Link>{:else if part.to === 'addresses' || part.to === 'snis'}{@render sectionLink(
                  part.to,
                  part.text,
                )}{:else}{part.text}{/if}{/each}
          </p>
          <p class="text-muted-foreground mt-1">
            FCP keeps one Host for it as a template and points it at the fronts itself. It is not
            edited by hand.
          </p>
        </div>
      {/if}
      {#if count > 0}
        <div>
          <h4 class="text-muted-foreground text-xs font-medium uppercase">
            {notLiveYet ? 'Addresses members will get once live' : 'Addresses members get'}
          </h4>
          <ul class="mt-1 space-y-1">
            {#each split.members as host (host.addressUuid)}
              {@render hostRow(t, host)}
            {/each}
          </ul>
        </div>
      {/if}
      {#if r.addAddress === 'details'}
        <div>
          <Button variant="outline" size="sm" onclick={() => onEditHost(t, null)}>
            Add an address
          </Button>
          <p class="text-muted-foreground mt-1 text-xs">
            Members get an address made by hand as it stands. FCP does not check or replace it.
          </p>
        </div>
      {/if}
      {#if split.fronts.length > 0}
        <div>
          <h4 class="text-muted-foreground text-xs font-medium uppercase">Old fronts</h4>
          <p class="text-muted-foreground mt-1">
            <MoreText text={frontsHint(split.fronts.length, node.frontKeys)} />
          </p>
          <ul class="mt-1 space-y-1">
            {#each split.fronts as host (host.addressUuid)}
              {@render hostRow(t, host)}
            {/each}
          </ul>
        </div>
      {/if}
      {#if r.twin && intent?.twin?.route && intent.twin.state !== 'removing'}
        <p class="text-muted-foreground break-all">
          Route on the node’s front server: {intent.twin.route.path} to 127.0.0.1:{intent.twin.route
            .port}.
          {#if intent.twin.state === 'activating'}
            {intent.twin.routeBy === 'operator'
              ? 'No role runs this node, so it is added by hand.'
              : intent.twin.routeServed === true
                ? 'The node role was handed it on its last run.'
                : 'Run the node role on this node to add it.'}
          {/if}
        </p>
      {/if}
      <dl class="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-0.5">
        <dt class="text-muted-foreground">
          {t.modeGroups.length === 1 ? 'Mode group' : 'Mode groups'}
        </dt>
        <dd class="break-all">
          {t.modeGroups.length === 0 ? 'None' : t.modeGroups.map((g) => g.name).join(', ')}
        </dd>
        <dt class="text-muted-foreground">Listens on</dt>
        <dd class="break-all">
          {t.listen ?? 'every address'}{t.port !== null ? `, port ${t.port}` : ''}
        </dd>
        {#if t.realityTarget}
          <dt class="text-muted-foreground">REALITY target</dt>
          <dd class="break-all">{t.realityTarget}</dd>
        {/if}
        {#if t.tlsServerName}
          <dt class="text-muted-foreground">Server name</dt>
          <dd class="break-all">{t.tlsServerName}</dd>
        {/if}
        <dt class="text-muted-foreground">Tag</dt>
        <dd class="break-all">{t.tag}</dd>
      </dl>
    </div>
  </details>
{/snippet}

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h2 id={titleId} class="text-base font-semibold">Transports</h2>
      <p class="text-muted-foreground text-sm">How members reach this node, by mode.</p>
    </div>
    {#if canWrite && node.profile}
      <Button variant="outline" size="sm" onclick={onAddTransport}>Add a transport</Button>
    {/if}
  </div>
  {#if node.profile}
    <PortChangesCard {slug} profileUuid={node.profile.profileUuid} {canWrite} />
  {/if}
  {#if node.transports.length === 0}
    <p class="text-muted-foreground text-sm">This node serves no transport.</p>
  {:else}
    {#each groups as g (g.key)}
      <section class="space-y-2" aria-label={`${g.name} mode`} data-testid="transport-mode">
        <p class="flex flex-wrap items-baseline gap-x-2 text-sm">
          <span class="font-semibold break-all">{g.name}</span>
          {#if g.role}<span class="text-muted-foreground">{g.role}</span>{/if}
        </p>
        {#if g.warning}
          <p class="text-sm text-amber-700 dark:text-amber-300">
            {g.warning}
            <Link href="/admin/connection-modes" class="text-primary underline underline-offset-4">
              Connection modes
            </Link>
          </p>
        {/if}
        <ul class="space-y-2">
          {#each g.rows as r (r.transport.transportUuid)}
            {@const t = r.transport}
            <li
              class="bg-card space-y-1.5 rounded-lg border p-3 text-sm"
              data-testid="transport-row"
            >
              <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
                <StatusDot dot={r.dot} />
                <span class="font-medium break-all">{r.title}</span>
                <span class={`rounded-full px-2 py-px text-xs font-medium ${CHIP[r.reach]}`}>
                  {REACH_WORDS[r.reach]}
                </span>
                <span class="ms-auto flex flex-wrap gap-1">
                  {#if r.frontNode}
                    <Button size="sm" variant="outline" class="h-7" onclick={onFront}>
                      Front this node
                    </Button>
                  {/if}
                  {#if r.addAddress === 'row'}
                    <Button
                      variant="ghost"
                      size="sm"
                      class="h-7"
                      onclick={() => onEditHost(t, null)}
                    >
                      Add an address
                    </Button>
                  {/if}
                  {#if r.changePort}
                    <Button variant="ghost" size="sm" class="h-7" onclick={() => onChangePort(t)}>
                      Change port
                    </Button>
                  {/if}
                  {#if canWrite && r.extraMode?.state === 'waiting_firewall' && r.extraMode.firewall.confirmedBy === 'operator'}
                    {@const m = r.extraMode}
                    <Button
                      size="sm"
                      variant="outline"
                      class="h-7"
                      disabled={busy}
                      onclick={() =>
                        extra(m.slug, 'firewall-confirmed', 'Confirmed. Turning it on.')}
                    >
                      Its firewall lets {m.firewall.port}
                      {m.firewall.protocol === 'udp' ? '(UDP)' : ''} in
                    </Button>
                  {/if}
                  {#if canWrite && r.twin && intent?.twin && intent.twin.state !== 'removing'}
                    <Button
                      size="sm"
                      variant="ghost"
                      class="text-destructive h-7"
                      disabled={busy}
                      onclick={stopTwin}
                    >
                      Stop serving it
                    </Button>
                  {/if}
                  {#if canWrite && r.extraMode && r.extraMode.state !== 'removing'}
                    {@const m = r.extraMode}
                    <Button
                      size="sm"
                      variant="ghost"
                      class="text-destructive h-7"
                      disabled={busy}
                      onclick={() => extra(m.slug, 'remove', 'Being removed.')}
                    >
                      Stop serving it
                    </Button>
                  {/if}
                </span>
              </div>
              <p role="status">
                {r.sentence}
                {#if r.toAddresses}{@render sectionLink('addresses', 'Addresses')}{/if}
                {#if r.snis}{@render sectionLink('snis', 'SNIs')}{/if}
              </p>
              {#if r.oldFronts}
                <p class="border-s-2 border-amber-500 ps-2 text-amber-800 dark:text-amber-300">
                  {r.oldFronts}
                </p>
              {/if}
              <p class="text-muted-foreground text-xs break-all">{r.tech}</p>
              {@render details(r)}
            </li>
          {/each}
        </ul>
      </section>
    {/each}
  {/if}
</div>
