<script lang="ts">
  /**
   * One edge in a side sheet. First what an operator acts on: its state, why it
   * failed, its hostname, the outside checks and the checks from each country;
   * the footer holds the one fix its state calls for (EdgeActionsMenu). Then,
   * folded under Details: identity (its location and, for a CDN front, the
   * zone, DNS account, TLS configuration and certificate authority it froze),
   * addresses, publication, readiness,
   * qualification, provider resources, reachability, the checks from each
   * country (with "Mark for a country" and "Check from every country now"),
   * what the watched lists of what works say about its addresses (with
   * "Seen it"), recent probes and the live
   * provider snapshot ("Refresh live" pulls a new one; "Show raw" reveals the
   * recorded provider payload, hidden by default).
   *
   * Open by setting `edgeId` (pages keep it in `?edge=` through searchParam, a
   * search-only change that does not remount the page); `onClose` must clear it.
   *
   * Props:
   *   edgeId: string | null
   *   onClose: () => void
   *   actions?: Snippet<[EdgeAdmin]>        footer buttons for the loaded edge (publish, replace, ...)
   */
  import type { Snippet } from 'svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import type { EdgeAdmin } from '@shared/contracts/edges';
  import * as Sheet from '@client/components/ui/sheet';
  import { Button } from '@client/components/ui/button';
  import { Progress } from '@client/components/ui/progress';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Badge } from '@client/components/ui/badge';
  import { edgeErrorCode, liveRefreshFailure } from '../lib/edgeErrors';
  import InlineError from '@client/components/InlineError.svelte';
  import Link from '@client/components/Link.svelte';
  import {
    edgeConfigQuery,
    edgeCountriesQuery,
    dismissEdgeName,
    edgeDetailQuery,
    edgeKeys,
    invalidateEdge,
    providersQuery,
    refreshEdgeLive,
    renewEdgeName,
    setEdgeLiveSnapshot,
  } from '@client/lib/edgesApi';
  import {
    codeExplain,
    codeLabel,
    humanizeCode,
    outsideReachOf,
    readinessTone,
    READINESS_LABELS,
  } from '@client/lib/edgeCodes';
  import { EDGE_PROVIDER_META } from '@client/lib/edgeProviderMeta';
  import { countryName } from '@client/lib/countries';
  import AdminListState from '../../AdminListState.svelte';
  import StatusBadge from './StatusBadge.svelte';
  import LayerBadge from './LayerBadge.svelte';
  import KeyValue from './KeyValue.svelte';
  import { optionSummary } from '../lib/options';
  import CodeNote from './CodeNote.svelte';
  import ProviderAnswer from './ProviderAnswer.svelte';
  import EdgeCountryActions from './EdgeCountryActions.svelte';
  import EdgeDdosCard from './EdgeDdosCard.svelte';
  import EdgeAgentCard from './EdgeAgentCard.svelte';
  import EdgeListMarks from '../countries/EdgeListMarks.svelte';
  import { anyCountryCheckPending } from '../lib/countryCheckRequests';
  import { edgeHasCountryData } from '../lib/countryChecks';
  import {
    NAME_BLOCK_SHORT,
    NAME_BLOCK_TONE,
    nameBlockIn,
    nameBlockLines,
  } from '../lib/nameBlocks';
  import { formatBytes, providerLabel } from '../lib/format';
  import { addressText } from '../simple/addressWords';
  import { showsPublication } from '../lib/pool';
  import { FIRST_NAME_WORDS, firstNameOffer } from '../lib/addressName';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime, shortId } from '../lib/time';
  import type { KeyValueRow } from '../lib/types';

  interface Props {
    edgeId: string | null;
    onClose: () => void;
    actions?: Snippet<[EdgeAdmin]>;
  }
  let { edgeId, onClose, actions }: Props = $props();

  // The states the server lets protection change in (httpEdges.ts DDOS_CHANGE_STATES).
  const DDOS_CHANGE_STATES = new Set(['verifying', 'active', 'draining', 'quarantined']);

  const qc = useQueryClient();
  // The detail carries the live snapshot too: one cache, polled by the detail
  // query, so a newer poll always replaces what is shown.
  const detail = edgeDetailQuery(() => edgeId);
  // Only while the drawer shows an edge: the page keeps it mounted when closed.
  const countries = edgeCountriesQuery({
    busy: (d) => anyCountryCheckPending(d),
    enabled: () => edgeId !== null,
  });

  let heading = $state<HTMLElement | null>(null);
  let showRaw = $state(false);
  $effect(() => {
    void edgeId;
    showRaw = false;
  });

  const edge = $derived(detail.data?.edge ?? null);
  const live = $derived(detail.data?.live ?? null);
  // Names for load balancer addresses: what members dial instead of the IPs.
  const addressName = $derived(detail.data?.name ?? null);
  const NAME_STATE_WORDS: Record<string, string> = {
    creating: 'Being made',
    live: 'In use',
    moving: 'Moving here',
    removing: 'Being removed',
    gone: 'Removed',
    parked: 'Stuck',
  };
  const nameRows = $derived.by((): KeyValueRow[] => {
    const n = addressName;
    if (!n) return [];
    return [
      {
        label: 'Hostname',
        value: n.fqdn,
        mono: true,
        copy: true,
        hint: n.movedHere ? 'Moved here from the address this one replaced.' : undefined,
      },
      {
        label: 'State',
        value: NAME_STATE_WORDS[n.state] ?? humanizeCode(n.state),
        tone: n.state === 'parked' ? 'danger' : n.state === 'live' ? 'success' : 'neutral',
      },
      {
        label: 'Moved',
        value: n.movedAt ? `${n.moves} times, last ${relativeTime(n.movedAt)}` : '',
      },
      { label: 'Last problem', value: n.failure ? codeLabel(n.failure.code) : '' },
    ];
  });
  // An address planned before the switch was on has none: its first name is
  // the same call as New name. The settings say whether one can be made.
  const nameConfig = edgeConfigQuery();
  const NAME_DONE_WORDS = {
    first: 'Making a hostname',
    renew: 'Making a new hostname',
    dismiss: 'Hostname dismissed',
  } as const;
  const nameAction = createMutation(() => ({
    mutationFn: (a: { id: string; kind: keyof typeof NAME_DONE_WORDS }) =>
      a.kind === 'dismiss' ? dismissEdgeName(a.id) : renewEdgeName(a.id),
    onSuccess: (_d, a) => {
      invalidateEdge(qc, a.id);
      toast.success(NAME_DONE_WORDS[a.kind]);
    },
    onError: (err) => {
      // The settings changed since they were read: read them again.
      if (edgeErrorCode(err) === 'names_off')
        void qc.invalidateQueries({ queryKey: edgeKeys.config });
      toast.error('The hostname could not be changed');
    },
  }));
  const firstName = $derived.by(() => {
    if (!edge || nameConfig.isPending) return null;
    const offer = firstNameOffer(edge, addressName, nameConfig.data ?? null);
    const v = nameAction.variables;
    const refused =
      offer === 'offer' &&
      nameAction.isError &&
      v?.kind === 'first' &&
      v.id === edge.id &&
      edgeErrorCode(nameAction.error) === 'names_off';
    return refused ? 'refused' : offer;
  });

  // The accounts (with their locations) name the edge's location and the DNS
  // account its front writes through. The page around the drawer reads the
  // same list, so this shares its cache.
  const providers = providersQuery();
  const accounts = $derived(providers.data?.accounts ?? []);
  const locationLabel = $derived.by((): string => {
    if (!edge) return '';
    if (edge.locationId) {
      for (const a of accounts) {
        const l = a.locations.find((x) => x.id === edge.locationId);
        if (l) return l.label;
      }
    }
    return edge.placeKey ?? '';
  });
  const accountName = (id: string): string => accounts.find((a) => a.id === id)?.name ?? id;
  const CERTIFICATE_AUTHORITY_WORDS: Record<string, string> = {
    certainly: 'Certainly',
    'lets-encrypt': "Let's Encrypt",
    globalsign: 'GlobalSign',
  };

  // A failed refresh is shown in the live section itself (not a toast): the
  // operator is looking right at it, and it stays until the next try.
  const refresh = createMutation(() => ({
    mutationFn: (id: string) => refreshEdgeLive(id),
    onSuccess: (data, id) => {
      setEdgeLiveSnapshot(qc, id, data.live);
      invalidateEdge(qc, id);
      toast.success(data.live ? 'Live snapshot refreshed' : 'The provider returned no snapshot');
    },
  }));
  const refreshError = $derived(
    refresh.isError && refresh.variables === edgeId ? liveRefreshFailure(refresh.error) : null,
  );

  const when = (iso: string | null | undefined): string =>
    iso ? `${relativeTime(iso)} (${new Date(iso).toLocaleString()})` : '';

  const building = $derived(
    !!edge && ['planning', 'provisioning', 'verifying', 'destroying'].includes(edge.status),
  );

  // The node's options it was built with, in words (empty: built before options).
  const builtWith = $derived.by(() => {
    if (!edge?.choices || !edge.provider) return '';
    const said = optionSummary(
      providers.data?.optionSchemas[edge.provider]?.fields ?? [],
      edge.choices,
    );
    return said.length > 0 ? said.join(', ') : "The location's defaults";
  });
  // What an L7 edge froze when it was planned: later edits of its location or
  // account never move it, so these are the values its provider calls use.
  const frontRows = $derived.by((): KeyValueRow[] => {
    const f = edge?.front;
    if (!edge || !f) return [];
    // Only a front whose records go through a DNS account picks a TLS configuration.
    const picksTls = !!edge.provider && EDGE_PROVIDER_META[edge.provider].needsDnsAccount;
    return [
      { label: 'Zone', value: f.zoneName, mono: true, copy: true },
      { label: 'DNS account', value: f.dnsAccountId ? accountName(f.dnsAccountId) : '' },
      {
        label: 'TLS configuration',
        value: f.tlsConfigurationId ?? (picksTls ? 'Default' : ''),
        mono: !!f.tlsConfigurationId,
      },
      {
        label: 'Certificate authority',
        value: f.certificateAuthority
          ? (CERTIFICATE_AUTHORITY_WORDS[f.certificateAuthority] ?? f.certificateAuthority)
          : '',
      },
    ];
  });

  const identityRows = $derived.by((): KeyValueRow[] => {
    if (!edge) return [];
    return [
      { label: 'Name', value: edge.name, mono: true, copy: true },
      { label: 'Provider', value: providerLabel(edge.provider) },
      { label: 'Location', value: locationLabel },
      ...frontRows,
      {
        label: 'Managed by FCP',
        value: edge.managed,
        hint: edge.managed ? undefined : 'Imported. FCP never deletes it at the provider.',
      },
      { label: 'Pool slot', value: edge.poolIndex === null ? '' : `Slot ${edge.poolIndex + 1}` },
      { label: 'IPv4', value: edge.addresses.v4, mono: true, copy: true },
      { label: 'IPv6', value: edge.addresses.v6, mono: true, copy: true },
      { label: 'Hostname', value: edge.addresses.hostname, mono: true, copy: true },
      { label: 'Address id', value: edge.id, mono: true, copy: true },
      {
        label: 'Built with',
        value: builtWith,
        hint: 'Set when it was planned. Later changes do not affect it.',
      },
    ];
  });
  const timeRows = $derived.by((): KeyValueRow[] => {
    if (!edge) return [];
    return [
      { label: 'Created', value: when(edge.createdAt) },
      { label: 'Status changed', value: when(edge.statusChangedAt) },
      { label: 'Published', value: when(edge.publishedAt) },
      { label: 'Last provider check', value: when(edge.lastHealthAt) },
      { label: 'Draining until', value: when(edge.drainUntil) },
      {
        label: 'Kept up for stale apps until',
        value: edge.drainHold ? when(edge.drainHold.until) : '',
        hint: 'Deleted sooner if those apps refresh first.',
      },
      {
        label: 'Apps that may still use it',
        value: edge.drainHold?.holders ?? '',
      },
      { label: 'Burned', value: when(edge.burnedAt) },
      { label: 'Destroyed', value: when(edge.destroyedAt) },
      { label: 'Destroy attempts', value: edge.destroyAttempts > 0 ? edge.destroyAttempts : '' },
    ];
  });
  const liveRows = $derived.by((): KeyValueRow[] => {
    if (!live) return [];
    const s = live.summary;
    return [
      { label: 'Provider status', value: s.status ? humanizeCode(s.status) : '' },
      {
        label: 'Operating status',
        value: s.operatingStatus ? humanizeCode(s.operatingStatus) : '',
      },
      { label: 'Size', value: s.flavor },
      { label: 'Region', value: s.region },
      { label: 'IPv4', value: s.addresses.v4, mono: true, copy: true },
      { label: 'IPv6', value: s.addresses.v6, mono: true, copy: true },
      { label: 'Hostname', value: s.addresses.hostname, mono: true, copy: true },
      { label: 'Connections', value: s.stats?.connections },
      { label: 'Traffic in', value: formatBytes(s.stats?.bytesIn) },
      { label: 'Traffic out', value: formatBytes(s.stats?.bytesOut) },
    ];
  });
  const rawText = $derived.by(() => {
    if (!live) return '';
    try {
      return JSON.stringify(live.raw, null, 2) ?? '';
    } catch {
      return String(live.raw);
    }
  });

  const VERDICT_TONE = {
    reachable: 'success',
    unreachable: 'danger',
    mixed: 'warning',
    unknown: 'muted',
  } as const;
  const DELETE_STATE_WORDS = {
    present: 'Present',
    delete_requested: 'Delete requested',
    confirmed_gone: 'Gone',
  } as const;
</script>

<Sheet.Root
  open={edgeId !== null}
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  <Sheet.Content
    side="right"
    class="gap-0 sm:max-w-xl"
    onOpenAutoFocus={(event) => {
      event.preventDefault();
      heading?.focus();
    }}
  >
    <Sheet.Header class="border-b">
      <Sheet.Title
        bind:ref={heading}
        tabindex={-1}
        class="outline-none pe-6 font-mono [overflow-wrap:anywhere]"
      >
        {edge ? addressText(edge) : 'Address details'}
      </Sheet.Title>
      <Sheet.Description>
        {edge
          ? `${providerLabel(edge.provider)} · Status changed ${relativeTime(edge.statusChangedAt)}`
          : 'Address, checks and provider details.'}
      </Sheet.Description>
      {#if edge}
        <div class="flex flex-wrap items-center gap-1.5 pt-1">
          <LayerBadge layer={edge.layer} />
          <StatusBadge kind="status" value={edge.status} />
          {#if showsPublication(edge)}
            <StatusBadge kind="publication" value={edge.publication} />
          {/if}
          <StatusBadge kind="health" value={edge.health} />
          <StatusBadge kind="reach" value={outsideReachOf(edge.reachability)} />
        </div>
      {/if}
    </Sheet.Header>

    <div class="flex-1 space-y-6 overflow-y-auto p-4">
      {#if detail.isPending}
        <div class="space-y-3" role="status">
          <span class="sr-only">Loading the address</span>
          <Skeleton class="h-5 w-1/2" />
          <Skeleton class="h-24 w-full" />
          <Skeleton class="h-24 w-full" />
        </div>
      {:else if detail.isError}
        <AdminListState error={detail.error} onRetry={() => detail.refetch()} />
      {:else if edge}
        {#if building}
          <div>
            <div class="mb-1 flex justify-between text-xs">
              <span id="edge-progress-label">
                Steps {edge.progress.done} of {edge.progress.total}
              </span>
              <span class="text-muted-foreground">{Math.round(edge.progress.percent)}%</span>
            </div>
            <Progress value={edge.progress.percent} aria-labelledby="edge-progress-label" />
          </div>
        {/if}
        {#if edge.failure}
          <CodeNote
            issue={{
              code: edge.failure.code ?? 'provision_failed',
              detail: `Failed at step ${humanizeCode(edge.failure.step)}${edge.failure.status ? `, provider status ${edge.failure.status}` : ''}`,
            }}
            tone="blocker"
          />
          <ProviderAnswer detail={edge.failure.detail} names />
        {/if}
        {#if edge.waiting && edge.status === 'provisioning'}
          <CodeNote issue={{ code: edge.waiting.code }} tone="warning" />
        {/if}
        {#if edge.provider && EDGE_PROVIDER_META[edge.provider].nodeAgent && edge.managed && edge.status !== 'destroyed'}
          <EdgeAgentCard
            edgeId={edge.id}
            waiting={edge.status === 'provisioning' && edge.waiting?.code === 'agent_not_connected'}
          />
        {/if}

        {#if addressName}
          <section class="space-y-2">
            <KeyValue title="Hostname" rows={nameRows} hideEmpty />
            <p class="text-muted-foreground text-xs">
              Members connect to this hostname. Their apps also get its IPv4 and IPv6 in case it is
              blocked.
            </p>
            <div class="flex flex-wrap gap-2">
              {#if addressName.state !== 'removing' && addressName.state !== 'gone'}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={nameAction.isPending}
                  onclick={() => nameAction.mutate({ id: edge.id, kind: 'renew' })}
                >
                  New hostname
                </Button>
              {/if}
              {#if addressName.stuck}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={nameAction.isPending}
                  onclick={() => nameAction.mutate({ id: edge.id, kind: 'dismiss' })}
                >
                  Dismiss
                </Button>
              {/if}
            </div>
            {#if addressName.stuck}
              <p class="text-muted-foreground text-xs">
                Dismiss only after removing its records in the zone by hand.
              </p>
            {/if}
          </section>
        {:else if firstName}
          <section class="space-y-2">
            <h3 class="text-sm font-semibold">Hostname</h3>
            <p class="text-muted-foreground text-sm">It has none, so members get its IPs.</p>
            {#if firstName === 'offer' || firstName === 'refused'}
              <Button
                size="sm"
                variant="outline"
                disabled={nameAction.isPending}
                onclick={() => nameAction.mutate({ id: edge.id, kind: 'first' })}
              >
                Give it a hostname
              </Button>
            {/if}
            {#if firstName !== 'offer'}
              <p class="text-muted-foreground text-xs">
                {FIRST_NAME_WORDS[firstName]}
                {#if firstName === 'refused'}
                  <Link href={edgesPaths.providers()} class="underline">Open Providers</Link>
                {:else}
                  <Link href={edgesPaths.settings({ section: 'names' })} class="underline">
                    Open Settings
                  </Link>
                {/if}
              </p>
            {/if}
          </section>
        {/if}
        <section class="space-y-2">
          <h3 class="text-sm font-semibold">Outside checks</h3>
          {#if edge.reachability && edge.reachability.byCountry.length > 0}
            <ul class="flex flex-wrap gap-1.5">
              {#each edge.reachability.byCountry as c (c.country)}
                {@const block = nameBlockIn(edge.nameBlocks, c.country)}
                <li>
                  <Badge
                    variant={block ? NAME_BLOCK_TONE[block] : VERDICT_TONE[c.verdict]}
                    title={`${countryName(c.country, 'en')}: ${c.okVantages} ok, ${c.failVantages} failing, ${relativeTime(c.lastAt)}${block ? `. ${codeExplain(block)}` : ''}`}
                  >
                    {c.country === 'XX' ? 'FCP' : c.country}: {humanizeCode(
                      c.verdict,
                    ).toLowerCase()}{block ? `, ${NAME_BLOCK_SHORT[block]}` : ''}
                  </Badge>
                </li>
              {/each}
            </ul>
            {#each nameBlockLines(edge.nameBlocks) as line (line.kind)}
              <p class="text-sm" title={codeExplain(line.kind)}>{line.text}.</p>
            {/each}
            {#if edge.baseDomain}
              <p class="text-muted-foreground text-xs">
                Its base domain {edge.baseDomain} is checked from the same countries.
              </p>
            {/if}
            <p class="text-muted-foreground text-xs">
              Updated {relativeTime(edge.reachability.updatedAt)}.
            </p>
          {:else}
            <p class="text-muted-foreground text-sm">
              No outside check has reached this address yet.
            </p>
          {/if}
        </section>

        {#if countries.data && countries.data.countries.length > 0 && (countries.data.enabled || edgeHasCountryData(countries.data, edge.id))}
          <section class="space-y-2">
            <h3 class="text-sm font-semibold">Checks from each country</h3>
            <EdgeCountryActions
              edgeId={edge.id}
              name={edge.addresses.hostname ?? edge.addresses.v4 ?? edge.addresses.v6 ?? edge.name}
              data={countries.data}
            />
          </section>
        {/if}

        <EdgeListMarks edgeId={edge.id} />
        <details class="group rounded-md border">
          <summary
            class="cursor-pointer px-3 py-2 text-sm font-semibold min-h-11 flex items-center"
          >
            Details
          </summary>
          <div class="space-y-6 border-t p-3">
            <KeyValue title="Identity" rows={identityRows} hideEmpty />
            <KeyValue title="Times" rows={timeRows} hideEmpty />

            {#if edge.readiness}
              <section class="space-y-2">
                <h3 class="text-sm font-semibold">Front readiness</h3>
                <div class="flex flex-wrap gap-1.5 text-sm">
                  {#each [['DNS', edge.readiness.dns], ['Certificate', edge.readiness.certificate], ['Front', edge.readiness.front]] as [name, state] (name)}
                    <Badge variant={readinessTone(state ?? 'unknown')}>
                      {name}: {READINESS_LABELS[state ?? 'unknown'] ??
                        humanizeCode(state ?? 'unknown')}
                    </Badge>
                  {/each}
                </div>
                <p class="text-muted-foreground text-xs">
                  Checked {relativeTime(edge.readiness.checkedAt)}.
                </p>
              </section>
            {/if}

            {#if edge.frontQualification}
              {@const fq = edge.frontQualification}
              <section class="space-y-2">
                <h3 class="text-sm font-semibold">Front test</h3>
                <div class="flex flex-wrap items-center gap-1.5">
                  <Badge variant={fq.ok && fq.current ? 'success' : fq.ok ? 'warning' : 'danger'}>
                    {fq.ok
                      ? fq.current
                        ? 'Proven end to end'
                        : 'Proof is out of date'
                      : 'Proof failed'}
                  </Badge>
                  <span class="text-muted-foreground text-xs">
                    checked {relativeTime(fq.checkedAt)}, expires {relativeTime(fq.expiresAt)}
                  </span>
                </div>
                {#if !fq.ok && fq.code}
                  <CodeNote issue={{ code: fq.code }} tone="warning" compact />
                {/if}
              </section>
            {/if}

            {#if edge.listeners.length > 0}
              <section class="space-y-2">
                <h3 class="text-sm font-semibold">Forwarding</h3>
                <ul class="space-y-1 text-sm">
                  {#each edge.listeners as l (`${l.edgePort}:${l.originPort}`)}
                    <li class="font-mono text-xs">
                      port {l.edgePort} <span aria-hidden="true">→</span><span class="sr-only">
                        to
                      </span>
                      {l.originAddress}:{l.originPort}
                    </li>
                  {/each}
                </ul>
              </section>
            {/if}

            {#if edge.resources.length > 0}
              <section class="space-y-2">
                <h3 class="text-sm font-semibold">Provider resources</h3>
                <ul class="divide-border divide-y rounded-md border text-sm">
                  {#each edge.resources as r (`${r.stepId}:${r.resourceId}`)}
                    <li class="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5">
                      <span>
                        {humanizeCode(r.kind)}
                        <span class="text-muted-foreground font-mono text-xs">
                          {shortId(r.resourceId, 10)}
                        </span>
                      </span>
                      <span class="flex gap-1">
                        <Badge variant="outline">
                          {r.ownership === 'created' ? 'Created by FCP' : 'Imported'}
                        </Badge>
                        <Badge
                          variant={r.deleteState === 'present'
                            ? 'neutral'
                            : r.deleteState === 'confirmed_gone'
                              ? 'muted'
                              : 'warning'}
                        >
                          {DELETE_STATE_WORDS[r.deleteState]}
                        </Badge>
                      </span>
                    </li>
                  {/each}
                </ul>
              </section>
            {/if}

            {#if detail.data && detail.data.probes.length > 0}
              <section class="space-y-2">
                <h3 class="text-sm font-semibold">Recent probes</h3>
                <ul class="space-y-1 text-sm">
                  {#each detail.data.probes as p (p.id)}
                    <li class="flex flex-wrap justify-between gap-2">
                      <span>{humanizeCode(p.source)}, {humanizeCode(p.status).toLowerCase()}</span>
                      <span class="text-muted-foreground text-xs">
                        {p.okVantages} ok, {p.failVantages} failing · {relativeTime(p.requestedAt)}
                      </span>
                    </li>
                  {/each}
                </ul>
              </section>
            {/if}

            {#if edge.provider && EDGE_PROVIDER_META[edge.provider].ddosProtection}
              <EdgeDdosCard
                edgeId={edge.id}
                canChange={edge.managed && DDOS_CHANGE_STATES.has(edge.status)}
              />
            {/if}

            <section class="space-y-3">
              <KeyValue
                title="Live at the provider"
                description={live
                  ? `Snapshot taken ${relativeTime(live.liveAt)}.`
                  : 'No snapshot yet. Refresh to ask the provider.'}
                rows={liveRows}
                hideEmpty
              >
                {#snippet actions()}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={refresh.isPending || !edgeId}
                    onclick={() => edgeId && refresh.mutate(edgeId)}
                  >
                    <RefreshCw class={refresh.isPending ? 'animate-spin' : ''} aria-hidden="true" />
                    {refresh.isPending ? 'Refreshing…' : 'Refresh live'}
                  </Button>
                {/snippet}
              </KeyValue>
              {#if refreshError}
                <InlineError message={refreshError} />
              {/if}
              {#if live}
                {#if live.summary.members.length > 0}
                  <div>
                    <h4 class="text-muted-foreground mb-1 text-xs">Members</h4>
                    <ul class="space-y-0.5 font-mono text-xs">
                      {#each live.summary.members as m (`${m.address}:${m.port}`)}
                        <li>
                          {m.address}:{m.port}
                          {#if m.health}
                            <span class="text-muted-foreground font-sans">
                              {codeLabel(m.health)}
                            </span>
                          {/if}
                        </li>
                      {/each}
                    </ul>
                  </div>
                {/if}
                {#if live.summary.listeners.length > 0}
                  <div>
                    <h4 class="text-muted-foreground mb-1 text-xs">Transports</h4>
                    <p class="font-mono text-xs">
                      {live.summary.listeners
                        .map((l) => `${l.port}${l.protocol ? ` ${l.protocol}` : ''}`)
                        .join(', ')}
                    </p>
                  </div>
                {/if}
                <div>
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-expanded={showRaw}
                    aria-controls="edge-live-raw"
                    onclick={() => (showRaw = !showRaw)}
                  >
                    {showRaw ? 'Hide raw' : 'Show raw'}
                  </Button>
                  {#if showRaw}
                    <p class="text-muted-foreground mt-1 text-xs">
                      The provider's raw view of the resource. It may contain internal identifiers,
                      so do not post it publicly.
                    </p>
                    <pre
                      id="edge-live-raw"
                      class="bg-muted mt-2 max-h-80 overflow-auto rounded-md p-2 text-xs"
                      tabindex="0">{rawText}</pre>
                  {/if}
                </div>
              {/if}
            </section>
          </div>
        </details>
      {/if}
    </div>

    {#if actions && edge}
      <Sheet.Footer class="border-t">{@render actions(edge)}</Sheet.Footer>
    {/if}
  </Sheet.Content>
</Sheet.Root>
