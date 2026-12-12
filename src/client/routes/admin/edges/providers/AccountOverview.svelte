<script lang="ts">
  /**
   * An account page's Overview tab. Two columns (one on a phone):
   *
   *   left   Action needed (only when something is wrong: credentials, the
   *          monthly limit, a location whose check failed; one button each),
   *          This month (In use with its spares, the month's cost against its
   *          limit, addresses made today against the daily budget), and the
   *          addresses in use (address, node, location; ONE pill each), each
   *          opening its node's Ways in at that address.
   *   right  Locations in short (flag, name, pill; all of them on the
   *          Locations tab) and Recent activity (the account's and its
   *          locations' audit rows).
   *
   * Counts come from providers/usage, so they match the Providers card and
   * the Locations tab (providerWords.ts). The address list is the fleet
   * summary's in-use addresses that carry this account's id.
   *
   * Props:
   *   account: EdgeProviderAccountAdmin
   *   counts: usage row of the account (published, standby, draining, ...) | null
   *   onProblem: (problem) => void     a problem row's button
   */
  import AlertTriangle from '@lucide/svelte/icons/triangle-alert';
  import Gauge from '@lucide/svelte/icons/gauge';
  import Globe from '@lucide/svelte/icons/globe';
  import History from '@lucide/svelte/icons/history';
  import MapPin from '@lucide/svelte/icons/map-pin';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import { auditActionLabel } from '@client/lib/edgeCodes';
  import { EDGE_PROVIDER_META } from '@client/lib/edgeProviderMeta';
  import { edgeSummaryQuery } from '@client/lib/edgesApi';
  import { targetAuditQuery } from '@client/lib/queries';
  import type { EdgeProviderAccountAdmin } from '@shared/contracts/edges';
  import { accountAuditHref } from '../../servers/lib/serverAudit';
  import Card from '../../servers/ui/Card.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import ProblemRow from '../../servers/ui/ProblemRow.svelte';
  import StatTiles, { type Stat } from '../../servers/ui/StatTiles.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import TimelineRow from '../../servers/ui/TimelineRow.svelte';
  import { edgesPaths } from '../lib/routes';
  import { holdsAddresses } from './accountWords';
  import { relativeTime } from '../lib/time';
  import {
    monthNote,
    addressOf,
    inUseWords,
    locationPill,
    monthWords,
    poolPill,
    type AccountProblem,
    type Counts,
  } from './providerWords';

  interface Props {
    account: EdgeProviderAccountAdmin;
    counts: (Counts & { allocationsToday?: number; dailyAllocationBudget?: number }) | null;
    onProblem: (p: AccountProblem) => void;
    problems: AccountProblem[];
  }
  let { account: a, counts, onProblem, problems }: Props = $props();

  const fronts = $derived(holdsAddresses(a));
  const zones = $derived(EDGE_PROVIDER_META[a.provider].layer === 'l7');
  const placeWord = $derived(
    zones
      ? a.locations.length === 1
        ? 'Zone'
        : 'Zones'
      : a.locations.length === 1
        ? 'Location'
        : 'Locations',
  );
  const used = $derived(inUseWords(counts));
  const month = $derived(monthWords(a.cost));
  const stats = $derived<Stat[]>([
    {
      label: 'In use',
      value: counts ? used.value : null,
      unit: used.unit,
      sub: counts && counts.draining > 0 ? `${counts.draining} retiring` : undefined,
    },
    {
      label: 'This month',
      value: month?.value ?? null,
      unit: month?.unit,
      sub: monthNote(a.cost) || undefined,
    },
    {
      label: 'Made today',
      value: String(a.allocationsToday),
      unit: a.dailyAllocationBudget > 0 ? `of ${a.dailyAllocationBudget}` : undefined,
    },
  ]);

  // The addresses in use: the fleet summary's pool entries that carry this account.
  const summary = edgeSummaryQuery();
  const locationLabel = (id: string | null) =>
    a.locations.find((l) => l.id === id)?.memberPlace.name ??
    a.locations.find((l) => l.id === id)?.label ??
    null;
  const locationCountry = (id: string | null) =>
    a.locations.find((l) => l.id === id)?.memberPlace.country ?? null;
  const inUse = $derived(
    (summary.data?.relays ?? []).flatMap((r) =>
      r.pool
        .filter((p) => p.accountId === a.id)
        .map((p) => ({
          ...p,
          node: r.relay.label ?? r.relay.slug,
          href: `/admin/servers/origins/${encodeURIComponent(r.relay.slug)}?tab=ways&address=${encodeURIComponent(p.edgeId)}`,
        })),
    ),
  );

  const activity = targetAuditQuery(() => [
    { type: 'edge_provider_account', id: a.id },
    ...a.locations.slice(0, 8).map((l) => ({ type: 'edge_location', id: l.id })),
  ]);
  const time = (iso: string) => {
    const d = new Date(iso);
    return Date.now() - d.getTime() < 86_400_000
      ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })
      : d.toLocaleDateString([], { weekday: 'short' });
  };
  const who = (t: string) =>
    t === 'admin' ? 'Admin' : t === 'system' ? 'FCP' : t === 'webhook' ? 'Webhook' : null;
  const locationOfTarget = (id: string | null) => a.locations.find((l) => l.id === id)?.label;

  const SEVERITY = {
    bad: 'critical',
    warn: 'warning',
    info: 'info',
    ok: 'ok',
    muted: 'info',
  } as const;
</script>

{#snippet addrFoot()}
  {#if counts && (counts.standby > 0 || counts.draining > 0)}
    Not listed: {[
      counts.standby > 0 ? `${counts.standby} spare` : null,
      counts.draining > 0 ? `${counts.draining} retiring` : null,
    ]
      .filter(Boolean)
      .join(' and ')}.
  {:else}
    Each one opens its node at that address.
  {/if}
{/snippet}

<div class="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
  <div class="min-w-0 space-y-4">
    {#if problems.length > 0}
      <Card label="Action needed" icon={AlertTriangle} count={problems.length} countTone="warn">
        {#each problems as p (p.key)}
          <ProblemRow severity={SEVERITY[p.tone]} title={p.title} fact={p.fact}>
            {#snippet action()}
              <Button size="sm" variant="outline" onclick={() => onProblem(p)}>{p.button}</Button>
            {/snippet}
          </ProblemRow>
        {/each}
      </Card>
    {/if}

    <Card label={fronts ? 'Use and cost' : 'Monthly cost'} icon={Gauge}>
      {#snippet right()}
        <Link
          href={edgesPaths.provider(a.id, { tab: 'settings', part: 'cost' })}
          class="text-primary inline-flex max-sm:min-h-11 items-center text-[13px] hover:underline"
        >
          Cost settings
        </Link>
      {/snippet}
      <StatTiles
        stats={fronts ? stats : stats.slice(1, 2)}
        class="[overflow-wrap:anywhere] max-sm:[&>div]:px-2.5"
      />
    </Card>

    {#if fronts}
      <Card
        label="Addresses in use"
        icon={Globe}
        count={summary.data ? inUse.length : null}
        foot={summary.data && (inUse.length > 0 || (counts && counts.standby + counts.draining > 0))
          ? addrFoot
          : undefined}
      >
        {#if summary.isPending}
          <p class="text-muted-foreground border-t px-4 py-3 text-sm sm:px-[18px]">Reading…</p>
        {:else if summary.isError}
          <p class="border-t px-4 py-3 text-sm">
            Could not load addresses. <button
              class="text-primary min-h-11 underline"
              onclick={() => void summary.refetch()}
            >
              Retry
            </button>
          </p>
        {:else if inUse.length === 0}
          <p class="text-muted-foreground border-t px-4 py-3 text-sm sm:px-[18px]">
            Nothing in use here yet.
          </p>
        {:else}
          <ul>
            {#each inUse as e (e.edgeId)}
              {@const pill = poolPill(e)}
              <li class="border-border/70 border-t">
                <Link
                  href={e.href}
                  class="hover:bg-accent/60 focus-visible:ring-ring/50 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-0.5 px-4 py-2.5 outline-none focus-visible:ring-3 focus-visible:ring-inset sm:px-[18px]"
                >
                  <span class="min-w-0 truncate font-mono text-[13px]">
                    {addressOf(e.addresses)}
                  </span>
                  <StatusPill kind={pill.kind} label={pill.label} class="row-span-2 self-center" />
                  <span class="text-muted-foreground flex min-w-0 items-center gap-1.5 text-xs">
                    {#if locationCountry(e.locationId)}<Flag
                        code={locationCountry(e.locationId)!}
                      />{/if}
                    <span class="truncate">
                      {e.node}{#if locationLabel(e.locationId)}{' · '}{locationLabel(
                          e.locationId,
                        )}{/if}
                    </span>
                  </span>
                </Link>
              </li>
            {/each}
          </ul>
        {/if}
      </Card>
    {/if}
  </div>

  <div class="min-w-0 space-y-4">
    <Card label={placeWord} icon={MapPin} count={a.locations.length}>
      {#if a.locations.length === 0}
        <p class="text-muted-foreground border-t px-4 py-3 text-sm sm:px-[18px]">None yet.</p>
      {:else}
        <ul>
          {#each a.locations.slice(0, 5) as l (l.id)}
            {@const pill = locationPill(l)}
            <li
              class="border-border/70 flex items-center gap-2 border-t px-4 py-2 text-[13.5px] sm:px-[18px]"
            >
              {#if l.memberPlace.country}<Flag code={l.memberPlace.country} />{/if}
              <span class="min-w-0 flex-1 truncate">{l.label}</span>
              <StatusPill kind={pill.kind} label={pill.label} />
            </li>
          {/each}
        </ul>
      {/if}
      {#snippet foot()}
        <Link
          href={edgesPaths.provider(a.id, { tab: 'locations' })}
          class="text-primary inline-flex max-sm:min-h-11 items-center hover:underline"
        >
          {a.locations.length > 5
            ? `All ${a.locations.length} ${zones ? 'zones' : 'locations'}`
            : zones
              ? 'Open zones'
              : 'Open locations'}
        </Link>
      {/snippet}
    </Card>

    <Card label="Recent activity" icon={History}>
      {#if activity.isPending}
        <p class="text-muted-foreground border-t px-4 py-3 text-sm sm:px-[18px]">Reading…</p>
      {:else if activity.isError}
        <p class="border-t px-4 py-3 text-sm">
          Could not load activity. <button
            class="text-primary min-h-11 underline"
            onclick={() => void activity.refetch()}
          >
            Retry
          </button>
        </p>
      {:else if (activity.data ?? []).length === 0}
        <p class="text-muted-foreground border-t px-4 py-3 text-sm sm:px-[18px]">Nothing yet.</p>
      {:else}
        {#each activity.data ?? [] as e (e.id)}
          <TimelineRow time={time(e.createdAt)} tone="muted">
            <span class="font-medium">{auditActionLabel(e.action, e.payload)}</span>
            <span class="text-muted-foreground block text-xs">
              {[
                e.targetType === 'edge_location' ? locationOfTarget(e.targetId) : null,
                who(e.actorType),
                relativeTime(e.createdAt),
              ]
                .filter(Boolean)
                .join(' · ')}
            </span>
          </TimelineRow>
        {/each}
      {/if}
      {#snippet foot()}
        <Link
          href={accountAuditHref(a.id)}
          class="text-primary inline-flex max-sm:min-h-11 items-center hover:underline"
        >
          View account audit log
        </Link>
      {/snippet}
    </Card>
  </div>
</div>
