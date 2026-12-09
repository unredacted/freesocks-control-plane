<script lang="ts">
  /**
   * A node's Transports tab: one card per transport (lib/transportRows.ts,
   * docs/servers.md "A node's Transports"). Each card: an icon tile, its name
   * and where it listens, a state pill, its last 24 hours of checks, Edit and
   * ⋯, then one sentence (whether members get it) and four facts: Mode,
   * Reached, SNI list, Encryption. Under them, Details (the Hosts with Edit,
   * the Host FCP keeps, old fronts, listen address, target, mode groups, tag)
   * and, on a REALITY transport, its SNIs with their one next step
   * (TransportNames). The old SNIs and Modes sections live here now.
   *
   *   Edit   Change port, Edit SNIs by hand, Add an address
   *   ⋯      Front this node, the twin's and an extra mode's Stop and
   *          firewall confirm, the SNI list, Add a transport
   *
   * Under the cards: the port changes in flight (PortChangesCard), and turning
   * on the encrypted twin or another mode (EncryptedTwinCard, ExtraModesCard);
   * once one has its transport, its status and Stop are on that card.
   *
   * Props: slug, node, intent, canWrite, fronted (null while unknown),
   * notLiveYet, sniList, sniTransports (the SNI read, for TransportNames),
   * barsOf (a transport's 24 h bars by tag), and the page's handlers.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import {
    extraModeAction,
    invalidateServers,
    nodeTwinAction,
    setupQuery,
  } from '@client/lib/serversApi';
  import type {
    AddressView,
    CheckMark,
    NodeIntentView,
    NodeView,
  } from '../../../../../shared/contracts/servers';
  import type { SniTransportsView } from '../../../../../shared/contracts/sni';
  import { serversPaths } from '../lib/routes';
  import MoreText from '../../edges/components/MoreText.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import TransportNames from '../../edges/names/TransportNames.svelte';
  import { codeOf } from '../lib/run';
  import {
    REACH_WORDS,
    shownOnRows,
    transportGroups,
    type NodeTransport,
    type TransportRow,
  } from '../lib/transportRows';
  import { frontsHint, serverErrorWords, splitAddresses, frontedAddressWords } from '../lib/words';
  import { encryptionFact, sniFact, transportPill, NODE_PAGE_EMPTY } from '../lib/nodePageWords';
  import CheckBars from '../ui/CheckBars.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import PortChangesCard from '../components/PortChangesCard.svelte';
  import ExtraModesCard from '../components/ExtraModesCard.svelte';
  import EncryptedTwinCard from '../components/EncryptedTwinCard.svelte';

  interface Props {
    slug: string;
    node: NodeView;
    intent: NodeIntentView | null;
    canWrite: boolean;
    fronted: boolean | null;
    notLiveYet: boolean;
    sniList: (transportUuid: string) => { slug: string; label: string } | null | 'unknown';
    sniTransports: SniTransportsView | undefined;
    sniError: boolean;
    barsOf: (tag: string) => CheckMark[];
    waysHref: string;
    onEditHost: (t: NodeTransport, host: AddressView | null) => void;
    onChangePort: (t: NodeTransport) => void;
    onEditNames: (t: NodeTransport) => void;
    onAddTransport: () => void;
    onFront: () => void;
  }
  let {
    slug,
    node,
    intent,
    canWrite,
    fronted,
    notLiveYet,
    sniList,
    sniTransports,
    sniError,
    barsOf,
    waysHref,
    onEditHost,
    onChangePort,
    onEditNames,
    onAddTransport,
    onFront,
  }: Props = $props();
  const qc = useQueryClient();
  const setup = setupQuery(() => slug);

  const groups = $derived(
    transportGroups({ node, intent, modes: setup.data?.modes ?? null, fronted, canWrite }),
  );
  const rows = $derived(groups.flatMap((g) => g.rows.map((r) => ({ r, g }))));
  const onRows = $derived(shownOnRows(groups));
  // A mode whose encrypted twin this node serves: its plain card says so.
  const twinGroups = $derived(
    new Set(groups.filter((g) => g.rows.some((r) => r.reach === 'twin')).map((g) => g.key)),
  );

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

  /** The icon tile: the transport's kind in one letter, coloured by how it is reached. */
  function tile(t: NodeTransport): { letter: string; look: string } {
    const letter =
      t.protocol === 'hysteria'
        ? 'H'
        : t.security === 'reality'
          ? 'R'
          : t.network === 'ws'
            ? 'W'
            : t.network === 'xhttp'
              ? 'X'
              : t.network.slice(0, 1).toUpperCase();
    return {
      letter,
      look:
        t.security === 'reality' || t.protocol === 'hysteria'
          ? 'bg-primary/15 text-primary'
          : 'bg-info-soft text-info',
    };
  }
  const DOT = { ok: 'bg-success', warn: 'bg-warning', muted: 'bg-muted-status' } as const;
  const REACH_TONE: Record<TransportRow['reach'], 'ok' | 'warn' | 'muted'> = {
    fronted: 'ok',
    direct: 'ok',
    twin: 'ok',
    none: 'muted',
  };
  /** "Fronted, 2 addresses", "Direct, 1 address". */
  function reachedText(r: TransportRow): string {
    const split = splitAddresses(r.transport.addresses);
    const handed = split.members.filter((a) => !a.isDisabled).length;
    if (r.reach === 'direct')
      return `${REACH_WORDS.direct}, ${handed === 1 ? '1 address' : `${handed} addresses`}`;
    return REACH_WORDS[r.reach];
  }
  /** "tcp/443", "path /ws · port 8443 behind the front server" (the full line is its title). */
  function portLine(t: NodeTransport): string {
    const loopback = t.port !== null && !!t.listen && /^(127\.|::1|localhost)/.test(t.listen);
    const where =
      t.port === null
        ? 'several ports'
        : loopback
          ? `port ${t.port} behind the front server`
          : `${t.protocol === 'hysteria' ? 'udp' : 'tcp'}/${t.port}`;
    return [t.path ? `path ${t.path}` : null, where].filter(Boolean).join(' · ');
  }
  const hasEdit = (r: TransportRow) =>
    r.changePort ||
    r.addAddress === 'row' ||
    r.addAddress === 'details' ||
    (canWrite && !!node.profile && r.snis);
</script>

{#snippet hostRow(t: NodeTransport, host: AddressView)}
  <li class="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
    <span class={host.isDisabled ? 'text-muted-foreground line-through' : ''}>
      <span class="break-all">{host.remark}</span>
    </span>
    <span class="text-muted-foreground font-mono text-xs break-all">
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
  <details class="group text-sm" data-testid="transport-details">
    <summary class="text-muted-foreground w-fit cursor-pointer text-[13px]">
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
                </Link>{:else if part.to === 'addresses'}<Link
                  href={waysHref}
                  class="text-primary underline underline-offset-4"
                >
                  {part.text}
                </Link>{:else}{part.text}{/if}{/each}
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
        <dd class="font-mono text-xs break-all">
          {t.listen ?? 'every address'}{t.port !== null ? `, port ${t.port}` : ''}
        </dd>
        {#if t.realityTarget}
          <dt class="text-muted-foreground">REALITY target</dt>
          <dd class="font-mono text-xs break-all">{t.realityTarget}</dd>
        {/if}
        {#if t.tlsServerName}
          <dt class="text-muted-foreground">Server name</dt>
          <dd class="font-mono text-xs break-all">{t.tlsServerName}</dd>
        {/if}
        <dt class="text-muted-foreground">Tag</dt>
        <dd class="font-mono text-xs break-all">{t.tag}</dd>
      </dl>
    </div>
  </details>
{/snippet}

<div class="space-y-4" data-testid="node-transports">
  <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
    <h2 class="font-display m-0 text-lg font-bold">
      {node.transports.length === 1 ? '1 transport' : `${node.transports.length} transports`} on this
      node
    </h2>
    <span class="text-muted-foreground text-[13px]">checked every 10 min</span>
    {#if canWrite && node.profile}
      <Button variant="outline" size="sm" class="ms-auto" onclick={onAddTransport}>
        Add a transport
      </Button>
    {/if}
  </div>

  {#if node.profile}
    <PortChangesCard {slug} profileUuid={node.profile.profileUuid} {canWrite} />
  {/if}

  {#each groups.filter((g) => g.warning) as g (g.key)}
    <p class="text-warning text-sm">
      {g.name}: {g.warning}
      <Link href="/admin/connection-modes" class="text-primary underline underline-offset-4">
        Connection modes
      </Link>
    </p>
  {/each}

  {#if node.transports.length === 0}
    <p class="text-muted-foreground text-sm">{NODE_PAGE_EMPTY.noTransports}</p>
  {:else}
    <ul class="flex list-none flex-col gap-4 p-0">
      {#each rows as { r, g } (r.transport.transportUuid)}
        {@const t = r.transport}
        {@const ic = tile(t)}
        {@const pill = transportPill(r.dot)}
        {@const list = sniList(t.transportUuid)}
        {@const sni = sniFact({
          reality: t.security === 'reality',
          names: t.serverNames?.length ?? 0,
          list,
        })}
        {@const enc = encryptionFact({
          encrypted: t.encrypted,
          twin: t.twin,
          hasTwin: twinGroups.has(g.key),
        })}
        {@const bars = barsOf(t.tag)}
        <li class="bg-card overflow-hidden rounded-xl border" data-testid="transport-card">
          <div class="flex flex-wrap items-center gap-3 px-4 py-3.5 sm:px-[18px]">
            <span
              class={cn(
                'grid size-[34px] shrink-0 place-items-center rounded-[9px] text-[13px] font-bold',
                ic.look,
              )}
              aria-hidden="true"
            >
              {ic.letter}
            </span>
            <span class="min-w-0 flex-1 basis-56 sm:flex-none">
              <b class="block text-[14.5px] font-bold break-words">{r.title}</b>
              <span
                class="text-muted-foreground block font-mono text-xs break-words"
                title={r.tech}
              >
                {portLine(t)}
              </span>
            </span>
            <StatusPill kind={pill.kind} label={pill.label} title={r.sentence} />
            <span
              class="order-last w-full sm:order-none sm:ms-auto sm:w-auto sm:max-w-[340px] sm:flex-1"
            >
              {#if bars.length > 0}
                <CheckBars states={bars} label={`${r.title}, last 24 hours`} />
              {/if}
            </span>
            <span class="flex items-center gap-1.5 max-sm:ms-auto">
              {#if canWrite && hasEdit(r)}
                <DropdownMenu.Root>
                  <DropdownMenu.Trigger>
                    {#snippet child({ props })}
                      <Button {...props} size="sm" variant="outline" class="h-7">
                        Edit <ChevronDown aria-hidden="true" />
                      </Button>
                    {/snippet}
                  </DropdownMenu.Trigger>
                  <DropdownMenu.Content align="end" class="w-56">
                    {#if r.changePort}
                      <DropdownMenu.Item onSelect={() => onChangePort(t)}>
                        Change port…
                      </DropdownMenu.Item>
                    {/if}
                    {#if r.snis && node.profile && !(list && list !== 'unknown')}
                      <DropdownMenu.Item onSelect={() => onEditNames(t)}>
                        Edit SNIs by hand…
                      </DropdownMenu.Item>
                    {/if}
                    {#if r.addAddress}
                      <DropdownMenu.Item onSelect={() => onEditHost(t, null)}>
                        Add an address…
                      </DropdownMenu.Item>
                    {/if}
                  </DropdownMenu.Content>
                </DropdownMenu.Root>
              {/if}
              <DropdownMenu.Root>
                <DropdownMenu.Trigger>
                  {#snippet child({ props })}
                    <Button
                      {...props}
                      size="sm"
                      variant="ghost"
                      class="h-7 px-2"
                      aria-label={`More for ${r.title}`}
                    >
                      <Ellipsis aria-hidden="true" />
                    </Button>
                  {/snippet}
                </DropdownMenu.Trigger>
                <DropdownMenu.Content align="end" class="w-64">
                  {#if r.frontNode}
                    <DropdownMenu.Item onSelect={onFront}>Front this node…</DropdownMenu.Item>
                  {/if}
                  {#if canWrite && r.extraMode?.state === 'waiting_firewall' && r.extraMode.firewall.confirmedBy === 'operator'}
                    {@const m = r.extraMode}
                    <DropdownMenu.Item
                      disabled={busy}
                      onSelect={() =>
                        extra(m.slug, 'firewall-confirmed', 'Confirmed. Turning it on.')}
                    >
                      Its firewall lets {m.firewall.port}{m.firewall.protocol === 'udp'
                        ? ' (UDP)'
                        : ''} in
                    </DropdownMenu.Item>
                  {/if}
                  {#if list && list !== 'unknown'}
                    <DropdownMenu.Item onSelect={() => undefined}>
                      {#snippet child({ props })}
                        <Link {...props} href={edgesPaths.family(list.slug)}>
                          Open the SNI list
                        </Link>
                      {/snippet}
                    </DropdownMenu.Item>
                  {/if}
                  <DropdownMenu.Item onSelect={() => undefined}>
                    {#snippet child({ props })}
                      <Link {...props} href={waysHref}>Ways in</Link>
                    {/snippet}
                  </DropdownMenu.Item>
                  {#if canWrite && r.twin && intent?.twin && intent.twin.state !== 'removing'}
                    <DropdownMenu.Separator />
                    <DropdownMenu.Item variant="destructive" disabled={busy} onSelect={stopTwin}>
                      Stop serving the twin
                    </DropdownMenu.Item>
                  {/if}
                  {#if canWrite && r.extraMode && r.extraMode.state !== 'removing'}
                    {@const m = r.extraMode}
                    <DropdownMenu.Separator />
                    <DropdownMenu.Item
                      variant="destructive"
                      disabled={busy}
                      onSelect={() => extra(m.slug, 'remove', 'Being removed.')}
                    >
                      Stop serving this mode
                    </DropdownMenu.Item>
                  {/if}
                </DropdownMenu.Content>
              </DropdownMenu.Root>
            </span>
          </div>

          <div class="px-4 pb-3 text-[13.5px] sm:px-[18px]">
            <p class="m-0" role="status">{r.sentence}</p>
            {#if r.frontNode}
              <Button size="sm" class="mt-2" onclick={onFront}>Front this node</Button>
            {/if}
            {#if r.oldFronts}
              <p class="text-warning border-warning mt-1.5 border-s-2 ps-2">{r.oldFronts}</p>
            {/if}
          </div>

          <dl
            class="border-border/70 m-0 grid grid-cols-2 border-t md:grid-cols-4"
            data-testid="transport-facts"
          >
            <div class="border-border/70 min-w-0 px-4 py-2.5 sm:px-[18px]">
              <dt class="text-muted-foreground text-[11.5px]">Mode</dt>
              <dd class="m-0 text-[13px] font-semibold break-words">
                {g.name}
                {#if g.role}<span class="text-muted-foreground font-normal">· {g.role}</span>{/if}
              </dd>
            </div>
            <div class="border-border/70 min-w-0 border-s px-4 py-2.5 sm:px-[18px]">
              <dt class="text-muted-foreground text-[11.5px]">Reached</dt>
              <dd class="m-0 text-[13px] font-semibold">
                {#snippet reached()}
                  <span
                    class={cn('size-2 shrink-0 rounded-full', DOT[REACH_TONE[r.reach]])}
                    aria-hidden="true"
                  ></span>
                  <span>{reachedText(r)}</span>
                {/snippet}
                {#if r.toAddresses}
                  <Link href={waysHref} class="inline-flex items-center gap-1.5 hover:underline">
                    {@render reached()}
                  </Link>
                {:else}
                  <span class="inline-flex items-center gap-1.5">{@render reached()}</span>
                {/if}
              </dd>
            </div>
            <div
              class="border-border/70 min-w-0 border-t px-4 py-2.5 sm:px-[18px] md:border-s md:border-t-0"
            >
              <dt class="text-muted-foreground text-[11.5px]">SNI list</dt>
              <dd
                class={cn(
                  'm-0 text-[13px] font-semibold break-words',
                  sni.tone === 'muted' && 'text-muted-foreground font-normal',
                )}
              >
                {#if list && list !== 'unknown'}
                  <Link href={edgesPaths.family(list.slug)} class="hover:underline">
                    {sni.text}
                  </Link>
                {:else}
                  {sni.text}
                {/if}
              </dd>
            </div>
            <div
              class="border-border/70 min-w-0 border-s border-t px-4 py-2.5 sm:px-[18px] md:border-t-0"
            >
              <dt class="text-muted-foreground text-[11.5px]">Encryption</dt>
              <dd class="m-0 flex items-center gap-1.5 text-[13px] font-semibold">
                <span
                  class={cn(
                    'size-2 shrink-0 rounded-full',
                    DOT[enc.tone === 'warn' ? 'warn' : enc.tone],
                  )}
                  aria-hidden="true"
                ></span>
                {enc.text}
              </dd>
            </div>
          </dl>

          <div class="border-border/70 space-y-2 border-t px-4 py-2.5 sm:px-[18px]">
            {#if r.snis && t.security === 'reality' && !sniError}
              <details class="text-sm" data-testid="transport-snis">
                <summary class="text-muted-foreground w-fit cursor-pointer text-[13px]">
                  SNIs{t.serverNames ? ` · ${t.serverNames.length}` : ''}
                </summary>
                <div class="mt-2">
                  <TransportNames
                    backendSlug={slug}
                    nodeUuid={node.nodeUuid}
                    transport={sniTransports?.transports.find(
                      (x) => x.transportUuid === t.transportUuid,
                    )}
                    switches={sniTransports?.switches}
                    names={t.serverNames ?? []}
                    serversHref={serversPaths.nodes({ backend: slug })}
                    onEditByHand={canWrite && node.profile ? () => onEditNames(t) : undefined}
                  />
                </div>
              </details>
            {:else if r.snis && sniError}
              <p class="text-muted-foreground m-0 text-[13px]">
                Could not read whether FCP manages these SNIs. Reload to try again.
              </p>
            {/if}
            {@render details(r)}
          </div>
        </li>
      {/each}
    </ul>
  {/if}

  {#if intent}
    <ExtraModesCard {slug} {intent} {canWrite} onRows={onRows.extraModes} />
    <EncryptedTwinCard {slug} {intent} {canWrite} onRow={onRows.twin} />
  {/if}
</div>
