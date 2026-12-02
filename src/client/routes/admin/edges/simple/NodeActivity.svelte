<script lang="ts">
  /**
   * A fronted node's recent activity in plain words (the origin's timeline
   * through `plainAuditActionLabel`), without probe runs (the Probes tab has
   * them). A failed run is named by what it was (adding a spare is no
   * replacement) with the provider's words. Each event opens its details in a
   * side sheet (ActivityEventSheet): what it acted on with links, who did it,
   * how it ended and the other steps of its run. The node page shows it as its
   * Activity section; NodeEdgesPanel shows it at its foot when the page has no
   * such section.
   *
   * Props:
   *   slug: string                                 the origin's slug
   *   detailsHref?: (p: DetailsLink) => string     where an address, run or transport link goes
   *                                                (default: the origin's details page)
   *   runHref?: (runId: string) => string          where a setup run link goes (none: no link)
   *   heading?: boolean                            its own "Recent activity" heading (default true)
   */
  import { Skeleton } from '@client/components/ui/skeleton';
  import { plainAuditActionLabel } from '@client/lib/edgeCodes';
  import { relayListenersQuery, relayLookupQuery, relayTimelineQuery } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import AdminListState from '../../AdminListState.svelte';
  import Timeline from '../components/Timeline.svelte';
  import { transportName } from '../lib/format';
  import { edgesPaths } from '../lib/routes';
  import { nodeActivityEntries } from '../lib/timeline';
  import type { DetailsLink } from '../lib/eventDetails';
  import ActivityEventSheet from './ActivityEventSheet.svelte';

  interface Props {
    slug: string;
    detailsHref?: (p: DetailsLink) => string;
    runHref?: (runId: string) => string;
    heading?: boolean;
  }
  let { slug, detailsHref, runHref, heading = true }: Props = $props();
  const uid = $props.id();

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

  const activity = $derived(nodeActivityEntries(timelineQ.data?.entries ?? []));

  // The event whose details are open (a related one may not be in the list).
  let openId = $state<string | null>(null);
  const openEntry = $derived(activity.find((e) => e.id === openId) ?? null);
  const linkTo = (p: DetailsLink) => (detailsHref ? detailsHref(p) : edgesPaths.relay(slug, p));
</script>

<section
  aria-labelledby={heading ? `${uid}-activity` : undefined}
  aria-label={heading ? undefined : 'Recent activity'}
>
  {#if heading}
    <h3 id={`${uid}-activity`} class="mb-3 text-sm font-semibold">Recent activity</h3>
  {/if}
  {#if timelineQ.isPending}
    <Skeleton class="h-24 w-full" />
  {:else if timelineQ.isError}
    <AdminListState error={timelineQ.error} onRetry={() => void timelineQ.refetch()} />
  {:else}
    <Timeline
      entries={activity}
      max={8}
      labelFor={plainAuditActionLabel}
      onOpen={(e) => (openId = e.id)}
      {openId}
      listenerName={(key) => {
        const l = listeners.find((x) => x.listenerKey === key);
        return l ? transportName(l) : 'a transport';
      }}
      label="Recent activity"
    />
  {/if}
</section>

<ActivityEventSheet
  {slug}
  relayId={relay?.id ?? null}
  rotating={ref.rotating}
  auditId={openId}
  entry={openEntry}
  onClose={() => (openId = null)}
  onOpenEvent={(id) => (openId = id)}
  detailsHref={linkTo}
  {runHref}
/>
