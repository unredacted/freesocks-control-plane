<script lang="ts">
  // Usage counts include spares and retiring addresses. Only published addresses
  // have individual node links in the fleet summary.
  import AlertTriangle from '@lucide/svelte/icons/triangle-alert';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import { auditActionLabel } from '@client/lib/edgeCodes';
  import { edgeSummaryQuery } from '@client/lib/edgesApi';
  import { targetAuditQuery } from '@client/lib/queries';
  import type { EdgeProviderAccountAdmin } from '@shared/contracts/edges';
  import { accountAuditHref } from '../../servers/lib/serverAudit';
  import Card from '../../servers/ui/Card.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import type { Alert } from '../../servers/lib/acknowledgments.svelte';
  import Acknowledge from '../../servers/ui/Acknowledge.svelte';
  import Acknowledged from '../../servers/ui/Acknowledged.svelte';
  import ProblemRow from '../../servers/ui/ProblemRow.svelte';
  import MonthlyCost from './MonthlyCost.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import TimelineRow from '../../servers/ui/TimelineRow.svelte';
  import { edgesPaths } from '../lib/routes';
  import { holdsAddresses, testWords } from './accountWords';
  import { relativeTime } from '../lib/time';
  import {
    addressOf,
    dailyUsage,
    locationStatus,
    poolPill,
    type AccountProblem,
    type Counts,
  } from './providerWords';

  interface Props {
    account: EdgeProviderAccountAdmin;
    counts: (Counts & { allocationsToday?: number; dailyAllocationBudget?: number }) | null;
    onProblem: (p: AccountProblem) => void;
    problems: AccountProblem[];
    identify: (p: AccountProblem) => Alert;
    acknowledged: Alert[];
  }
  let { account: a, counts, onProblem, problems, identify, acknowledged }: Props = $props();

  const fronts = $derived(holdsAddresses(a));
  const location = $derived(a.locations.length === 1 ? a.locations[0] : null);
  const row =
    'hover:bg-accent/50 flex min-h-12 items-center justify-between gap-3 px-4 py-3 text-sm';
  const summaryRow = row + ' group cursor-pointer list-none [&::-webkit-details-marker]:hidden';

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

{#snippet arrow()}
  <ChevronRight
    aria-hidden="true"
    class="text-muted-foreground size-4 shrink-0 group-open:rotate-90"
  />
{/snippet}

<div class="space-y-4 [overflow-wrap:anywhere]">
  {#if problems.length || acknowledged.length}
    <Card
      label={problems.length ? 'Action needed' : 'Alerts'}
      icon={AlertTriangle}
      count={problems.length || null}
      countTone="warn"
    >
      {#each problems as p (p.key)}
        <ProblemRow severity={SEVERITY[p.tone]} title={p.title} fact={p.fact}>
          {#snippet action()}
            <Button size="sm" variant="outline" onclick={() => onProblem(p)}>{p.button}</Button>
          {/snippet}
          {#snippet body()}<Acknowledge items={[identify(p)]} />{/snippet}
        </ProblemRow>
      {/each}
      <Acknowledged items={acknowledged} />
    </Card>
  {/if}

  {#if fronts}
    <MonthlyCost account={a} />
  {/if}

  <div class="bg-card divide-y rounded-xl border">
    {#if fronts}
      <Link class={row} href={edgesPaths.provider(a.id, { tab: 'locations' })}>
        <span>
          <strong class="block">{location?.label ?? 'Locations'}</strong>
          <span class="text-muted-foreground text-[13px]">
            {locationStatus(a)}
            {#if location && location.liveEdges >= (location.maxLiveEdges ?? Infinity)}
              · At capacity{/if}
          </span>
        </span>
        <span class="text-primary flex shrink-0 items-center gap-1 text-[13px] font-semibold">
          {location ? 'Location' : 'Locations'}
          {@render arrow()}
        </span>
      </Link>
    {/if}
    <Link class={row} href={edgesPaths.provider(a.id, { tab: 'settings' })}>
      <span>
        <strong class="block">Credentials</strong>
        <span class="text-muted-foreground text-[13px]">{testWords(a).detail}</span>
      </span>
      <span class="text-primary flex shrink-0 items-center gap-1 text-[13px] font-semibold">
        Settings {@render arrow()}
      </span>
    </Link>
  </div>

  {#if fronts}
    <section class="space-y-2">
      <h2 class="font-display text-base font-bold">Address inventory</h2>
      <div class="bg-card divide-y rounded-xl border">
        <details open={summary.isError}>
          <summary class={summaryRow}>
            <span>
              <strong>{counts ? counts.published + ' published' : 'Published addresses'}</strong>
              {#if inUse.length}
                <span class="text-muted-foreground block text-[13px]">
                  {[...new Set(inUse.map((e) => e.node))].slice(0, 4).join(' · ')}
                </span>
              {/if}
            </span>
            {@render arrow()}
          </summary>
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
                    <StatusPill
                      kind={pill.kind}
                      label={pill.label}
                      class="row-span-2 self-center"
                    />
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
        </details>
        {#if counts && (counts.standby || counts.draining)}
          <div class={row}>
            <strong>
              {[
                counts.standby ? counts.standby + ' spare' : '',
                counts.draining ? counts.draining + ' retiring' : '',
              ]
                .filter(Boolean)
                .join(' · ')}
            </strong>
            <Link
              class="text-primary text-right text-[13px] font-semibold hover:underline"
              href={edgesPaths.provider(a.id, { tab: 'locations' })}
            >
              By location →
            </Link>
          </div>
        {/if}
        <div class={row}>
          Created today <strong class="text-right tabular-nums">{dailyUsage(a)}</strong>
        </div>
      </div>
    </section>
  {/if}

  <div class="bg-card divide-y rounded-xl border">
    <details open={activity.isError}>
      <summary class={summaryRow}><strong>Recent activity</strong>{@render arrow()}</summary>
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
    </details>
    <Link class={row} href={accountAuditHref(a.id)}>
      <strong>Account audit log</strong>{@render arrow()}
    </Link>
  </div>
</div>
