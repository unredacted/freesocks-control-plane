<script lang="ts">
  /**
   * Keep the member impact and any action needed on the card. Addresses
   * and SNIs expand in place. A port change affects the shared profile.
   * Stop actions stay in the menu for a twin or an extra mode.
   *
   * Props: slug, node, intent, canWrite, fronted (null while unknown),
   * notLiveYet, sniList, sniTransports (the SNI read, for TransportNames),
   * barsOf (a transport's 24 h bars by tag), and the page's handlers.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import { patchSearch } from '../lib/nodeSections';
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
  import { encryptionFact, sniFact, transportPill } from '../lib/nodePageWords';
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
    groupsInHeader: boolean;
    groupsHref: string;
    checksHref: string;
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
    groupsInHeader,
    groupsHref,
    checksHref,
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
  // Use the shell's tab link so the backend, run and open drawer survive.
  const profileHref = $derived.by(() => {
    const [path = '', query] = waysHref.split('?');
    return patchSearch(path, query ?? '', { tab: 'advanced', part: 'transports' });
  });
</script>

{#snippet hostRow(t: NodeTransport, host: AddressView)}
  <li class="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 sm:flex sm:flex-wrap">
    <span class={host.isDisabled ? 'text-muted-foreground line-through' : ''}>
      <span class="break-all">{host.remark}</span>
    </span>
    <span class="text-muted-foreground col-start-1 font-mono text-xs break-all">
      {host.address}:{host.port}{host.sni ? ` · ${host.sni}` : ''}{host.isDisabled ? ' · off' : ''}
    </span>
    {#if canWrite}
      <Button
        variant="ghost"
        size="sm"
        class="col-start-2 row-span-2 row-start-1 ms-auto px-2 max-sm:min-h-11"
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
    <summary class="text-primary w-fit cursor-pointer py-2 text-[13px] font-medium max-sm:py-3">
      Addresses{count > 0 ? ` · ${count}` : ''}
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
          <p class="text-muted-foreground mt-1">FCP updates the address template automatically.</p>
        </div>
      {/if}
      {#if count > 0}
        <div>
          <h4 class="text-muted-foreground text-xs font-medium uppercase">Backend addresses</h4>
          <ul class="mt-1 space-y-1">
            {#each split.members as host (host.addressUuid)}
              {@render hostRow(t, host)}
            {/each}
          </ul>
        </div>
      {/if}
      {#if r.addAddress}
        <div>
          <Button variant="outline" size="sm" onclick={() => onEditHost(t, null)}>
            Add an address
          </Button>
          <p class="text-muted-foreground mt-1 text-xs">
            {#if r.addAddress === 'details'}
              A manual address can expose the node directly.
            {/if}
            FCP does not check or replace manual addresses.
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
    </div>
  </details>
{/snippet}

<div class="space-y-4" data-testid="node-transports">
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
    {#if node.profile}
      <Link
        href={profileHref}
        class="bg-card flex min-h-11 items-center justify-between rounded-xl border p-4 text-sm font-semibold [overflow-wrap:anywhere]"
      >
        Profile and groups · {node.profile.name}
        <ChevronRight class="size-4 shrink-0" aria-hidden="true" />
      </Link>
    {/if}
  {:else}
    <ul class="flex list-none flex-col gap-4 p-0">
      {#each rows as { r, g } (r.transport.transportUuid)}
        {@const t = r.transport}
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
          reality: t.security === 'reality',
        })}
        {@const bars = barsOf(t.tag)}
        {@const names = sniTransports?.transports.find((x) => x.transportUuid === t.transportUuid)}
        <li class="bg-popover overflow-hidden rounded-xl border" data-testid="transport-card">
          <div class="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 pt-3 sm:px-[18px]">
            <h3 class="m-0 min-w-0 text-base font-bold [overflow-wrap:anywhere]" title={r.tech}>
              {r.title}
            </h3>
            <StatusPill
              kind={r.unassigned ? 'warn' : pill.kind}
              label={r.unassigned
                ? 'Unassigned'
                : r.reach === 'none' && r.dot === 'grey'
                  ? 'No address'
                  : pill.label}
              title={r.sentence}
            />
            <span class="text-muted-foreground font-mono text-xs [overflow-wrap:anywhere]">
              {portLine(t)}
            </span>
            {#if canWrite && ((r.twin && intent?.twin && intent.twin.state !== 'removing') || (r.extraMode && r.extraMode.state !== 'removing'))}
              <DropdownMenu.Root>
                <DropdownMenu.Trigger>
                  {#snippet child({ props })}
                    <Button
                      {...props}
                      size="sm"
                      variant="ghost"
                      class="px-2 max-sm:min-h-11"
                      aria-label={`More for ${r.title}`}
                    >
                      <Ellipsis aria-hidden="true" />
                    </Button>
                  {/snippet}
                </DropdownMenu.Trigger>
                <DropdownMenu.Content align="end" class="w-64">
                  {#if canWrite && r.twin && intent?.twin && intent.twin.state !== 'removing'}
                    <DropdownMenu.Item variant="destructive" disabled={busy} onSelect={stopTwin}>
                      Stop serving the twin
                    </DropdownMenu.Item>
                  {/if}
                  {#if canWrite && r.extraMode && r.extraMode.state !== 'removing'}
                    {@const m = r.extraMode}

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
            {/if}
          </div>

          <div class="px-4 pt-1.5 pb-3 text-[13.5px] sm:px-[18px]">
            {#if r.unassigned}
              {#if !groupsInHeader}
                <p class="m-0">
                  No group assigned. <Link
                    href={groupsHref}
                    class="text-primary font-semibold underline underline-offset-4"
                  >
                    Review mode groups
                  </Link>
                </p>
              {/if}
            {:else}
              <p class="m-0" role="status">{r.sentence}</p>
              {#if r.frontNode}
                <Button size="sm" class="mt-2" onclick={onFront}>Front this node</Button>
              {/if}
            {/if}
            {#if !r.unassigned && r.addAddress === 'row' && t.addresses.length === 0 && !r.frontNode}
              <Button size="sm" class="mt-2" onclick={() => onEditHost(t, null)}>
                Add an address
              </Button>
            {:else if !r.unassigned && !r.frontNode && r.reach === 'none' && fronted === false && r.addAddress === 'details' && !r.extraMode}
              <Link class="text-primary underline" href={waysHref}>Review addresses</Link>
            {/if}
            {#if canWrite && r.extraMode?.state === 'waiting_firewall' && r.extraMode.firewall.confirmedBy === 'operator'}
              {@const m = r.extraMode}
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onclick={() => extra(m.slug, 'firewall-confirmed', 'Confirmed. Turning it on.')}
              >
                Its firewall lets {m.firewall.port}{m.firewall.protocol === 'udp' ? ' (UDP)' : ''} in
              </Button>
            {/if}
            {#if r.oldFronts}
              <p class="text-warning border-warning mt-1.5 border-s-2 ps-2">{r.oldFronts}</p>
            {/if}
          </div>

          <div class="divide-y border-t text-sm [overflow-wrap:anywhere]">
            <Link
              href={profileHref}
              class="flex items-center gap-3 px-4 py-3 hover:bg-muted sm:px-[18px]"
            >
              <span class="min-w-0 flex-1">
                <b class="block">Profile and groups</b>
                <span class="text-muted-foreground text-[13px]">
                  {node.profile?.name ?? 'No profile'} · {t.modeGroups.length}
                  {t.modeGroups.length === 1 ? 'group' : 'groups'}
                </span>
              </span>
              <ChevronRight class="size-4 shrink-0" aria-hidden="true" />
            </Link>
            <Link
              href={checksHref}
              class="flex items-center gap-3 px-4 py-3 hover:bg-muted sm:px-[18px]"
            >
              <span class="min-w-0 flex-1">
                <b class="block">Check history</b>
                <span class="text-muted-foreground text-[13px]">
                  View app and country results separately
                </span>
              </span>
              {#if bars.length > 0}
                <span class="hidden w-60 shrink-0 items-center gap-2 lg:flex">
                  <span class="text-muted-foreground shrink-0 text-xs">24 h</span>
                  <CheckBars class="flex-1" states={bars} label={r.title + ', last 24 hours'} />
                </span>
              {/if}
              <ChevronRight class="size-4 shrink-0" aria-hidden="true" />
            </Link>
          </div>
          {#if !r.unassigned || r.snis || t.encrypted}
            <dl
              class="border-border/70 m-0 grid grid-cols-2 border-t lg:grid-cols-4"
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
                class="border-border/70 min-w-0 border-t px-4 py-2.5 sm:px-[18px] lg:border-s lg:border-t-0"
              >
                <dt class="text-muted-foreground text-[11.5px]">SNI list</dt>
                <dd
                  class={cn(
                    'm-0 text-[13px] font-semibold break-words',
                    sni.tone === 'muted' && 'text-muted-foreground font-normal',
                  )}
                >
                  {#if list && list !== 'unknown'}
                    <Link href={edgesPaths.family(list.slug)} class="text-primary hover:underline">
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
                <dd
                  class="m-0 flex items-center gap-1.5 text-[13px] font-semibold"
                  title={enc.hint}
                >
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
          {/if}

          <div class="border-border/70 border-t px-4 py-1 sm:px-[18px]">
            {#if r.twin && intent?.twin?.route && intent.twin.state !== 'removing'}
              <p class="text-muted-foreground break-all">
                Route on the node’s front server: {intent.twin.route.path} to 127.0.0.1:{intent.twin
                  .route.port}.
                {#if intent.twin.state === 'activating'}
                  {intent.twin.routeBy === 'operator'
                    ? 'No role runs this node, so it is added by hand.'
                    : intent.twin.routeServed === true
                      ? 'The node role was handed it on its last run.'
                      : 'Run the node role on this node to add it.'}
                {/if}
              </p>
            {/if}
            <div class="flex flex-wrap items-start justify-between gap-x-2">
              {#if (r.unassigned && r.addAddress) || t.addresses.length || r.addAddress === 'details' || (r.frontNode && r.addAddress)}
                <div class="min-w-0 flex-1 basis-36">{@render details(r)}</div>
              {/if}
              {#if r.changePort}
                <Button
                  size="sm"
                  variant="ghost"
                  class="ms-auto max-sm:min-h-11"
                  title="Preview changes to the shared profile"
                  onclick={() => onChangePort(t)}
                >
                  Change port…
                </Button>
              {/if}
            </div>
            {#if r.snis && t.security === 'reality' && !sniError}
              <details class="text-sm" data-testid="transport-snis">
                <summary
                  class="text-primary w-fit cursor-pointer py-2 text-[13px] font-medium max-sm:py-3"
                >
                  Server names (SNIs){t.serverNames ? ` · ${t.serverNames.length}` : ''}
                </summary>
                <div class="mt-2">
                  {#if !names && sniTransports}
                    <p class="m-0 break-all">{t.serverNames?.join(', ') || 'No names set.'}</p>
                  {:else}
                    <TransportNames
                      backendSlug={slug}
                      nodeUuid={node.nodeUuid}
                      transport={names}
                      switches={sniTransports?.switches}
                      names={t.serverNames ?? []}
                      serversHref={serversPaths.nodes({ backend: slug })}
                      onEditByHand={canWrite && node.profile ? () => onEditNames(t) : undefined}
                    />
                  {/if}
                  {#if !names && canWrite && node.profile && list === null}
                    <Button size="sm" variant="outline" onclick={() => onEditNames(t)}>
                      Edit SNIs by hand…
                    </Button>
                  {/if}
                </div>
              </details>
            {:else if r.snis && sniError}
              <p class="text-muted-foreground m-0 text-[13px]">
                Could not read whether FCP manages these SNIs. Reload to try again.
              </p>
            {/if}
            {#if r.snis && canWrite && node.profile && list === null && t.security !== 'reality'}
              <Button size="sm" variant="ghost" onclick={() => onEditNames(t)}>
                Edit SNIs by hand…
              </Button>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
  {/if}

  {#if canWrite && node.profile}
    <Button variant="ghost" class="text-primary min-h-11" onclick={onAddTransport}>
      Add a transport
    </Button>
  {/if}
  {#if intent}
    <ExtraModesCard {slug} {intent} {canWrite} onRows={onRows.extraModes} />
    <EncryptedTwinCard {slug} {intent} {canWrite} onRow={onRows.twin} />
  {/if}
</div>
