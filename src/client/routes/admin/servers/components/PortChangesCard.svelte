<script lang="ts">
  /**
   * Port changes that wait for the nodes' firewalls, and what each node waits
   * on: the node role's report (run the role on it), or an admin's
   * confirmation for a node no role runs (unmanaged or adopted). A change
   * still waiting can be cancelled; nothing was sent yet.
   *
   * Props: slug, profileUuid? (only this profile's changes), canWrite
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import {
    acknowledgePortChange,
    cancelPortChange,
    invalidateServers,
    portChangesQuery,
  } from '@client/lib/serversApi';
  import StatusDot from '../../edges/simple/StatusDot.svelte';
  import { transportIssue, type TransportIssue } from '../lib/transportEdit';
  import TransportNotice from './TransportNotice.svelte';
  import { firewallNodeWords, portChangeTitle, portChangeWords, portLabel } from '../lib/words';

  let {
    slug,
    profileUuid = null,
    canWrite,
  }: { slug: string; profileUuid?: string | null; canWrite: boolean } = $props();
  const qc = useQueryClient();
  const changes = portChangesQuery(() => slug);
  const DAY = 24 * 3600_000;

  // Open changes, and a refused or hand-settled one for a day so the operator sees why.
  let shown = $derived(
    (changes.data?.changes ?? []).filter(
      (c) =>
        (!profileUuid || c.profileUuid === profileUuid) &&
        (c.state === 'waiting' ||
          c.state === 'applying' ||
          ((c.state === 'refused' || c.state === 'recovered') &&
            Date.now() - Date.parse(c.updatedAt) < DAY)),
    ),
  );
  let busy = $state(false);

  let issue = $state<TransportIssue | null>(null);
  async function act(run: () => Promise<unknown>, done: string) {
    if (busy) return;
    busy = true;
    issue = null;
    try {
      await run();
      toast.success(done);
    } catch (e) {
      issue = transportIssue(e, true);
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }
</script>

{#if changes.isError}
  <p role="alert" class="text-sm">
    Could not check port changes. {changes.data ? 'Showing the last known status.' : ''}
    <Button
      variant="outline"
      size="sm"
      disabled={changes.isFetching}
      onclick={() => changes.refetch()}
    >
      Retry
    </Button>
  </p>
{/if}
{#if issue}<TransportNotice {issue} {slug} inSheet={!profileUuid} />{/if}
{#if shown.length > 0}
  <section aria-labelledby="port-changes" class="space-y-3">
    <h2 id="port-changes" class="text-base font-semibold">Port changes</h2>
    {#each shown as c (c.id)}
      {@const w = portChangeWords(c)}
      {@const unknown = c.op?.state === 'outcome_unknown' || c.code === 'servers.op_uncertain'}
      <div class="bg-card space-y-2 rounded-xl border p-4 text-sm [overflow-wrap:anywhere]">
        <p class="flex items-center gap-2 font-medium">
          <StatusDot dot={unknown ? 'red' : w.dot} />
          <span class="break-all">{portChangeTitle(c)}</span>
        </p>
        {#if unknown}
          <TransportNotice
            {slug}
            inSheet={!profileUuid}
            issue={{
              uncertain: true,
              message:
                c.op?.state === 'outcome_unknown'
                  ? 'Port change outcome unknown.'
                  : 'An earlier change is still unresolved.',
            }}
          />
        {:else}
          <p class="text-muted-foreground m-0" role="status">{w.sentence}</p>
        {/if}
        {#if c.state === 'waiting' && c.nodes.length > 0}
          <ul class="list-none divide-y border-y p-0" aria-label="Nodes this change waits for">
            {#each c.nodes as n (n.name)}
              <li class="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                <span class="font-medium break-all">{n.name}</span>
                <span class="text-muted-foreground min-w-0 flex-1 basis-56">
                  {firewallNodeWords(n, portLabel(c.toPort, c.protocol))}
                </span>
                {#if canWrite && n.confirmedBy === 'operator' && n.state === 'waiting'}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy || changes.isError}
                    class="max-sm:min-h-11"
                    aria-label={`Confirm ${n.name} allows ${portLabel(c.toPort, c.protocol)}`}
                    onclick={() =>
                      act(
                        () => acknowledgePortChange(slug, c.id, [n.name]),
                        `${n.name}: confirmed.`,
                      )}
                  >
                    Confirm {portLabel(c.toPort, c.protocol)} is open
                  </Button>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
        {#if canWrite && c.state === 'waiting'}
          <Button
            variant="ghost"
            size="sm"
            class="-ms-2 max-sm:min-h-11"
            disabled={busy || changes.isError}
            onclick={() => act(() => cancelPortChange(slug, c.id), 'Cancelled. Nothing was sent.')}
          >
            Cancel this change
          </Button>
        {/if}
      </div>
    {/each}
  </section>
{/if}
