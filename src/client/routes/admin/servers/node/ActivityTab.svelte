<script lang="ts">
  /**
   * A fronted node's activity (the origin's timeline, without probe runs) as a
   * timeline by day: filter chips on top (All, Problems, Addresses, Changes by
   * people, Node role: lib/nodeOverview.ts `activityKinds`), one TimelineRow per
   * event with who did it, and a click opens its details in a side sheet
   * (ActivityEventSheet: what it acted on with links, how it ended, the other
   * steps of its run). With `limit` it draws only the newest rows, no chips
   * and no sheet trigger of its own (the Overview's Recently card).
   *
   * Props:
   *   slug: string                              the origin's slug
   *   detailsHref: (p: DetailsLink) => string   where an address, run or transport link goes
   *   runHref?: (runId) => string               where a setup run link goes
   *   limit?: number                            Recently: the newest N rows only
   */
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { auditActionLabel } from '@client/lib/edgeCodes';
  import { relayListenersQuery, relayLookupQuery, relayTimelineQuery } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import AdminListState from '../../AdminListState.svelte';
  import { auditDetailLine, transportName } from '../../edges/lib/format';
  import { actorLabel, nodeActivityEntries } from '../../edges/lib/timeline';
  import type { DetailsLink } from '../../edges/lib/eventDetails';
  import ActivityEventSheet from '../../edges/simple/ActivityEventSheet.svelte';
  import Chip from '../ui/Chip.svelte';
  import TimelineDay from '../ui/TimelineDay.svelte';
  import TimelineRow from '../ui/TimelineRow.svelte';
  import Card from '../ui/Card.svelte';
  import {
    ACTIVITY_FILTERS,
    ACTIVITY_FILTER_LABELS,
    activityTone,
    dayGroups,
    matchesFilter,
    shortWhen,
    timeLabel,
    whenLabel,
    type ActivityFilter,
  } from '../lib/nodeOverview';
  import { NODE_PAGE_EMPTY } from '../lib/nodePageWords';

  interface Props {
    slug: string;
    detailsHref: (p: DetailsLink) => string;
    runHref?: (runId: string) => string;
    limit?: number;
  }
  let { slug, detailsHref, runHref, limit }: Props = $props();

  const relayQ = relayLookupQuery(() => slug);
  const relay = $derived(relayQ.data ?? null);
  const ref = {
    slug: () => slug,
    id: () => relay?.id ?? null,
    rotating: () => !!relay && originBusy(relay),
  };
  const listenersQ = relayListenersQuery(ref);
  const timelineQ = relayTimelineQuery(ref);
  const listeners = $derived(listenersQ.data?.listeners ?? []);
  const all = $derived(nodeActivityEntries(timelineQ.data?.entries ?? []));

  let filter = $state<ActivityFilter>('all');
  let shown = $state(40);
  const filtered = $derived(all.filter((e) => matchesFilter(e, filter)));
  const now = Date.now();
  const groups = $derived(dayGroups(filtered.slice(0, limit ?? shown), now));
  const counts = $derived(
    Object.fromEntries(
      ACTIVITY_FILTERS.map((f) => [f, all.filter((e) => matchesFilter(e, f)).length]),
    ),
  );

  let openId = $state<string | null>(null);
  const openEntry = $derived(all.find((e) => e.id === openId) ?? null);
  const listenerName = (key: string) => {
    const l = listeners.find((x) => x.listenerKey === key);
    return l ? transportName(l) : 'a transport';
  };
  const byWords = (e: (typeof all)[number]) =>
    e.actorType === 'system' ? 'FCP' : e.actorType === 'webhook' ? 'Node role' : actorLabel(e);
</script>

{#snippet rows(withDays: boolean)}
  {#each groups as g (g.label)}
    {#if withDays}<TimelineDay label={g.label} />{/if}
    {#each g.entries as e (e.id)}
      {@const detail = auditDetailLine(e.payload, listenerName)}
      <TimelineRow
        class="max-sm:min-h-11 [overflow-wrap:anywhere]"
        time={withDays ? timeLabel(e.createdAt) : shortWhen(e.createdAt, now)}
        timeTitle={withDays ? null : whenLabel(e.createdAt, now)}
        tone={activityTone(e)}
        by={withDays ? byWords(e) : null}
        onclick={() => (openId = e.id)}
      >
        <b class="font-semibold">{auditActionLabel(e.action, e.payload)}</b>
        {#if detail}<span class="text-muted-foreground"> {detail}</span>{/if}
      </TimelineRow>
    {/each}
  {/each}
{/snippet}

{#snippet failure()}
  {#if relayQ.isError}
    <AdminListState error={relayQ.error} onRetry={() => void relayQ.refetch()} />
  {:else}
    <AdminListState error={timelineQ.error} onRetry={() => void timelineQ.refetch()} />
  {/if}
{/snippet}

{#if limit !== undefined}
  {#if relayQ.isError || timelineQ.isError}{@render failure()}{:else if timelineQ.isPending}
    <Skeleton class="mx-4 mb-3 h-16" />
  {:else if all.length === 0}
    <p class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]">
      {NODE_PAGE_EMPTY.noActivity}
    </p>
  {:else}
    {@render rows(false)}
  {/if}
{:else}
  <div class="space-y-3" data-testid="node-activity">
    <div class="flex flex-wrap items-center justify-between gap-x-4 text-sm">
      <p class="text-muted-foreground m-0">
        Recent changes to this origin and its addresses. Open an event for details.
      </p>
      <Link
        href="/admin/audit"
        class="text-primary inline-flex min-h-11 items-center font-medium hover:underline"
      >
        Audit log →
      </Link>
    </div>
    {#if all.length}
      <div class="flex flex-wrap gap-2" role="group" aria-label="Show">
        {#each ACTIVITY_FILTERS as f (f)}
          <Chip
            class="max-sm:h-11"
            label={ACTIVITY_FILTER_LABELS[f]}
            count={f === 'all' ? null : counts[f] || null}
            pressed={filter === f}
            onclick={() => {
              filter = f;
              shown = 40;
            }}
          />
        {/each}
      </div>
    {/if}
    {#if relayQ.isError || timelineQ.isError}{@render failure()}{:else if timelineQ.isPending}
      <Skeleton class="h-40 w-full" />
    {:else}
      <Card class="bg-popover">
        {#if filtered.length === 0}
          <p class="text-muted-foreground m-0 px-4 py-4 text-sm sm:px-[18px]">
            {all.length === 0 ? NODE_PAGE_EMPTY.noActivity : NODE_PAGE_EMPTY.noActivityFilter}
            {#if filter !== 'all'}<Button
                variant="link"
                onclick={() => {
                  filter = 'all';
                  shown = 40;
                }}
              >
                Show all activity
              </Button>{/if}
          </p>
        {:else}
          <div class="[&>*:first-child]:border-t-0">{@render rows(true)}</div>
        {/if}
        {#snippet foot()}
          {#if filtered.length > shown}
            <Button
              variant="link"
              size="sm"
              class="h-auto p-0 max-sm:min-h-11"
              onclick={() => (shown += 40)}
            >
              Show older
            </Button>
          {:else}
            {filtered.length === 1 ? '1 event' : `${filtered.length} events`}{timelineQ.data
              ?.truncated
              ? ', older ones are in the audit log'
              : ''}
          {/if}
        {/snippet}
      </Card>
    {/if}
  </div>
{/if}

<ActivityEventSheet
  {slug}
  relayId={relay?.id ?? null}
  rotating={ref.rotating}
  auditId={openId}
  entry={openEntry}
  onClose={() => (openId = null)}
  onOpenEvent={(id) => (openId = id)}
  {detailsHref}
  {runHref}
/>
