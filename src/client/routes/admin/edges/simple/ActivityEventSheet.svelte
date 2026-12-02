<script lang="ts">
  /**
   * One Activity event in a side sheet: what happened and how it ended, who or
   * what did it, when, what it acted on (its addresses, run, transport, probe
   * target or setup run, each a link), every other fact it recorded, and the
   * other steps of the same run (or the address's recent events), each of which
   * opens here in turn. Data: `timelineEventQuery` (GET relays/{id}/timeline/{auditId});
   * the row the list already holds draws the title while it loads.
   * Words: ../lib/eventDetails.ts (pure, unit-tested).
   *
   * Props:
   *   slug: string, relayId: string | null   the origin
   *   rotating?: () => boolean                the origin is busy: poll at the busy cadence
   *   auditId: string | null                 the open event; null = closed
   *   entry?: TimelineRow | null             the list's row for it (title while loading)
   *   onClose: () => void
   *   onOpenEvent: (auditId: string) => void  open a related event here
   *   detailsHref: (p: DetailsLink) => string  where an address, run or transport link goes
   *   runHref?: (runId: string) => string     where a setup run link goes (none: no link)
   *   labelFor?: (action, payload) => string   the words for an action
   */
  import * as Sheet from '@client/components/ui/sheet';
  import { Badge } from '@client/components/ui/badge';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Link from '@client/components/Link.svelte';
  import { plainAuditActionLabel, phaseLabel } from '@client/lib/edgeCodes';
  import { timelineEventQuery } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import KeyValue from '../components/KeyValue.svelte';
  import { auditDetailLine, providerLabel, transportName } from '../lib/format';
  import { edgesPaths } from '../lib/routes';
  import { ROTATION_KIND_LABELS, ROTATION_TRIGGER_LABELS } from '../lib/rotation';
  import { relativeTime } from '../lib/time';
  import {
    EDGE_ROLE_WORDS,
    outcomeOf,
    probeTargetOf,
    recordedRows,
    relatedHeading,
    setupRunOf,
    startedByWords,
    type DetailsLink,
  } from '../lib/eventDetails';
  import type { KeyValueRow, TimelineRow } from '../lib/types';
  import { addressText } from './addressWords';

  interface Props {
    slug: string;
    relayId: string | null;
    rotating?: () => boolean;
    auditId: string | null;
    entry?: TimelineRow | null;
    onClose: () => void;
    onOpenEvent: (auditId: string) => void;
    detailsHref: (p: DetailsLink) => string;
    runHref?: (runId: string) => string;
    labelFor?: (action: string, payload?: unknown) => string;
  }
  let {
    slug,
    relayId,
    rotating = () => false,
    auditId,
    entry = null,
    onClose,
    onOpenEvent,
    detailsHref,
    runHref,
    labelFor = plainAuditActionLabel,
  }: Props = $props();

  const q = timelineEventQuery(
    { slug: () => slug, id: () => relayId, rotating: () => rotating() },
    () => auditId,
  );
  const d = $derived(q.data ?? null);
  const row = $derived(d?.entry ?? entry);

  const TONE = {
    success: 'success',
    warning: 'warning',
    danger: 'danger',
    muted: 'muted',
  } as const;
  const outcome = $derived(d ? outcomeOf(d.entry, d.rotation) : null);
  const detail = $derived(
    d
      ? auditDetailLine(d.entry.payload, (key) =>
          d.listener && d.listener.listenerKey === key ? transportName(d.listener) : key,
        )
      : '',
  );

  const whenRows = $derived.by((): KeyValueRow[] => {
    if (!d) return [];
    return [
      {
        label: 'When',
        value: new Date(d.entry.createdAt).toLocaleString(),
        hint: relativeTime(d.entry.createdAt),
      },
      { label: 'Done by', value: startedByWords(d.entry, d.actor) },
      d.entry.requestId
        ? { label: 'Request', value: d.entry.requestId, mono: true, copy: true }
        : { label: 'Request', value: null },
    ];
  });

  const runRows = $derived.by((): KeyValueRow[] => {
    const r = d?.rotation;
    if (!r) return [];
    return [
      { label: 'Kind', value: ROTATION_KIND_LABELS[r.kind] },
      { label: 'Started by', value: ROTATION_TRIGGER_LABELS[r.trigger] },
      { label: 'Where it stands', value: phaseLabel(r.phase) },
      {
        label: 'Started',
        value: new Date(r.startedAt).toLocaleString(),
        hint: relativeTime(r.startedAt),
      },
      {
        label: 'Finished',
        value: r.finishedAt ? new Date(r.finishedAt).toLocaleString() : null,
        hint: r.finishedAt ? relativeTime(r.finishedAt) : undefined,
      },
      { label: 'Host entries to re-point', value: r.hostsPlanned || null },
      // What the run was asked to do; a run that failed early burned nothing.
      { label: 'Asked to burn the old address', value: r.burn ? 'Yes' : null },
    ];
  });

  const recorded = $derived(d ? recordedRows(d.entry.payload) : []);
  const probeTarget = $derived(d ? probeTargetOf(d.entry) : null);
  const setupRun = $derived(d ? setupRunOf(d.entry) : null);
  const hasLinks = $derived(
    !!d && (d.edges.length > 0 || !!d.rotation || !!d.listener || !!probeTarget || !!setupRun),
  );

  const linkClass = 'text-primary underline underline-offset-4';
</script>

<Sheet.Root
  open={auditId !== null}
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  <Sheet.Content side="right" class="gap-0 sm:max-w-xl">
    <Sheet.Header class="border-b">
      <Sheet.Title>{row ? labelFor(row.action, row.payload) : 'Event'}</Sheet.Title>
      <Sheet.Description>
        {#if row}
          <time datetime={row.createdAt} title={new Date(row.createdAt).toLocaleString()}>
            {relativeTime(row.createdAt)}
          </time>{#if detail && !outcome}<span aria-hidden="true">{' · '}</span>{detail}{/if}
        {:else}
          What this event was about.
        {/if}
      </Sheet.Description>
      {#if outcome}
        <div class="pt-1">
          <Badge variant={TONE[outcome.tone]} class="h-auto text-start whitespace-normal">
            {outcome.words}
          </Badge>
        </div>
      {/if}
    </Sheet.Header>

    <div class="flex-1 space-y-6 overflow-y-auto p-4">
      {#if q.isPending}
        <div class="space-y-3" role="status">
          <span class="sr-only">Loading the event</span>
          <Skeleton class="h-5 w-1/2" />
          <Skeleton class="h-16 w-full" />
          <Skeleton class="h-24 w-full" />
        </div>
      {:else if q.isError}
        <AdminListState error={q.error} onRetry={() => void q.refetch()} />
      {:else if d}
        <KeyValue title="When and who" rows={whenRows} columns={1} hideEmpty />

        {#if hasLinks}
          <section class="space-y-2" aria-labelledby="event-acted-on">
            <h3 id="event-acted-on" class="text-sm font-semibold">What it acted on</h3>
            <ul class="space-y-1.5 text-sm">
              {#each d.edges as e (e.id)}
                <li class="flex flex-wrap items-baseline gap-x-2">
                  <span class="text-muted-foreground">{EDGE_ROLE_WORDS[e.role]}</span>
                  <Link
                    href={detailsHref({ tab: 'edges', edge: e.id })}
                    class={`${linkClass} font-mono text-xs`}
                    onclick={onClose}
                  >
                    {addressText(e)}
                  </Link>
                  <span class="text-muted-foreground text-xs">
                    {providerLabel(e.provider)} · {e.layer.toUpperCase()}{e.status === 'destroyed'
                      ? ' · removed'
                      : ''}
                  </span>
                </li>
              {/each}
              {#if d.rotation}
                <li class="flex flex-wrap items-baseline gap-x-2">
                  <span class="text-muted-foreground">Run</span>
                  <Link
                    href={detailsHref({ tab: 'rotations', rotation: d.rotation.id })}
                    class={linkClass}
                    onclick={onClose}
                  >
                    {ROTATION_KIND_LABELS[d.rotation.kind]}, {phaseLabel(
                      d.rotation.phase,
                    ).toLowerCase()}
                  </Link>
                </li>
              {/if}
              {#if d.listener}
                <li class="flex flex-wrap items-baseline gap-x-2">
                  <span class="text-muted-foreground">Transport</span>
                  <Link
                    href={detailsHref({ tab: 'listeners', listener: d.listener.listenerKey })}
                    class={linkClass}
                    onclick={onClose}
                  >
                    {transportName(d.listener)}
                  </Link>
                  {#if d.listener.retired}
                    <span class="text-muted-foreground text-xs">retired</span>
                  {/if}
                </li>
              {/if}
              {#if probeTarget}
                <li class="flex flex-wrap items-baseline gap-x-2">
                  <span class="text-muted-foreground">Probe target</span>
                  <Link
                    href={edgesPaths.probes({ target: probeTarget })}
                    class={linkClass}
                    onclick={onClose}
                  >
                    Its probe results
                  </Link>
                </li>
              {/if}
              {#if setupRun}
                <li class="flex flex-wrap items-baseline gap-x-2">
                  <span class="text-muted-foreground">Setup run</span>
                  {#if runHref}
                    <Link href={runHref(setupRun)} class={linkClass} onclick={onClose}>
                      Its progress
                    </Link>
                  {:else}
                    <span class="font-mono text-xs">{setupRun}</span>
                  {/if}
                </li>
              {/if}
            </ul>
          </section>
        {/if}

        {#if d.rotation}
          <KeyValue title="Its run" rows={runRows} hideEmpty />
        {/if}

        {#if recorded.length > 0}
          <KeyValue title="Recorded details" rows={recorded} />
        {/if}

        {#if d.related.length > 0}
          <section class="space-y-2" aria-labelledby="event-related">
            <h3 id="event-related" class="text-sm font-semibold">
              {relatedHeading(d.relatedBy)}
            </h3>
            <ol class="divide-border divide-y rounded-md border text-sm">
              {#each d.related as r (r.id)}
                <li>
                  <button
                    type="button"
                    class="hover:bg-muted/60 flex w-full items-baseline justify-between gap-3 px-2.5 py-1.5 text-start"
                    onclick={() => onOpenEvent(r.id)}
                  >
                    <span class="min-w-0">{labelFor(r.action, r.payload)}</span>
                    <time
                      class="text-muted-foreground shrink-0 text-xs"
                      datetime={r.createdAt}
                      title={new Date(r.createdAt).toLocaleString()}
                    >
                      {relativeTime(r.createdAt)}
                    </time>
                  </button>
                </li>
              {/each}
            </ol>
            {#if d.relatedTruncated}
              <p class="text-muted-foreground text-xs">
                Older steps are not shown here. The audit log has the full history.
              </p>
            {/if}
          </section>
        {/if}
      {:else}
        <p class="text-muted-foreground text-sm">
          This event is not part of this node's activity any more.
        </p>
      {/if}
    </div>
  </Sheet.Content>
</Sheet.Root>
