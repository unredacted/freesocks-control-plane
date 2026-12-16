<script lang="ts">
  /**
   * The Rotations tab: every provision / publish / replace run of the origin. A
   * row opens the rotation drawer (`?rotation=`); the running one can be cancelled.
   *
   * Props: origin; onOpenRotation(rotationId)
   */
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import type { OriginAdmin } from '@shared/contracts/edges';
  import { cancelRelayRotation, edgeKeys, relayRotationsQuery } from '@client/lib/edgesApi';
  import { originBusy } from '@client/lib/livePoll';
  import AdminListState from '../../AdminListState.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
  import { ROTATION_KIND_LABELS, ROTATION_TRIGGER_LABELS } from '../lib/rotation';
  import { durationLabel, relativeTime } from '../lib/time';
  import ActionConfirm from './ActionConfirm.svelte';
  import { relayAction } from './actions.svelte';
  import { rotationDurationMs, rotationOutcomeWords } from './relayLogic';

  interface Props {
    relay: OriginAdmin;
    onOpenRotation: (rotationId: string) => void;
  }
  let { relay, onOpenRotation }: Props = $props();

  const act = relayAction(() => relay.slug);
  const rotationsQ = relayRotationsQuery({
    slug: () => relay.slug,
    id: () => relay.id,
    rotating: () => originBusy(relay),
  });
  const rotations = $derived(
    [...(rotationsQ.data ?? [])].sort((a, b) => b.startedAt.localeCompare(a.startedAt)),
  );
  let cancelId = $state<string | null>(null);
</script>

<div class="space-y-3">
  <p class="text-muted-foreground text-sm">
    Open a run to check progress or see what changed. Finished runs stay here for 90 days.
  </p>
  {#if rotationsQ.isPending}
    <Skeleton class="h-40 w-full" />
  {:else if rotationsQ.error}
    <AdminListState error={rotationsQ.error} onRetry={() => void rotationsQ.refetch()} />
  {:else if rotations.length === 0}
    <AdminListState emptyText="No runs yet. New addresses and replacements will appear here." />
  {:else}
    <ul class="bg-card m-0 list-none divide-y rounded-xl border p-0">
      {#each rotations as r (r.id)}
        <li class="flex flex-wrap items-center gap-2 px-3 py-2">
          <button
            type="button"
            class="hover:bg-muted flex min-w-0 flex-1 basis-64 items-center gap-2 rounded-lg p-1 text-start text-sm [overflow-wrap:anywhere]"
            onclick={() => onOpenRotation(r.id)}
          >
            <span class="min-w-0 flex-1 space-y-1">
              <span class="flex flex-wrap items-center gap-2">
                <b>{ROTATION_KIND_LABELS[r.kind]}</b>
                <StatusBadge kind="phase" value={r.phase} />
                {#if !r.terminal}
                  <span class="text-xs">{r.progress.percent}%</span>
                {/if}
                {#if r.burn}<Badge variant="warning">Blocked</Badge>{/if}
                {#if r.force}<Badge variant="outline">Forced</Badge>{/if}
              </span>
              <span class="block">{rotationOutcomeWords(r)}</span>
              <span class="text-muted-foreground block text-xs">
                {ROTATION_TRIGGER_LABELS[r.trigger]} ·
                <time datetime={r.startedAt} title={new Date(r.startedAt).toLocaleString()}>
                  {relativeTime(r.startedAt)}
                </time>
                · {durationLabel(rotationDurationMs(r))}
              </span>
            </span>
            <ChevronRight
              class="text-muted-foreground size-4 shrink-0 rtl:rotate-180"
              aria-hidden="true"
            />
          </button>
          {#if r.cancellable}
            <Button
              variant="outline"
              size="sm"
              class="max-sm:min-h-11"
              onclick={() => (cancelId = r.id)}
            >
              Cancel
            </Button>
          {:else if r.cancelRequested && !r.terminal}
            <Badge variant="warning">Cancel requested</Badge>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
</div>

{#if cancelId}
  {@const id = cancelId}
  <ActionConfirm
    open={true}
    title="Cancel the running replacement?"
    body="The run stops at its next safe point. A published address or switched backend Host is rolled back, so members end up where they were. A half-built address is destroyed."
    confirmLabel="Cancel replacement"
    danger
    onClose={() => (cancelId = null)}
    run={() =>
      act.mutateAsync({
        run: () => cancelRelayRotation(relay.id),
        success: 'Cancel requested. The run stops at the next safe point.',
        also: (qc) => void qc.invalidateQueries({ queryKey: edgeKeys.rotation(id) }),
        quiet: true,
      })}
  />
{/if}
