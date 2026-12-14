<script lang="ts">
  import { useQueryClient } from '@tanstack/svelte-query';
  import { Button } from '@client/components/ui/button';
  import { fetchOps, invalidateServers, observeOp, refreshServer } from '@client/lib/serversApi';
  import { profileResult, type ProfileResult } from '../lib/profileChange';
  import { ago, serverErrorWords } from '../lib/words';
  import { codeOf } from '../lib/run';
  import { cn } from '@client/lib/utils';
  import type { OpView } from '@shared/contracts/servers';

  let {
    slug,
    result = $bindable(),
    busy = $bindable(),
  }: { slug: string; result: ProfileResult; busy: boolean } = $props();
  const qc = useQueryClient();
  let error = $state('');
  let recent = $state<OpView[] | null>(null);
  async function check() {
    if (busy) return;
    busy = true;
    error = '';
    try {
      if (result.opId) result = profileResult(await observeOp(slug, result.opId));
      else {
        // A lost response leaves us without an id. Never match by name or
        // timing alone, and never issue a second write from this screen.
        await refreshServer(slug);
        recent = (await fetchOps(slug)).ops.filter((o) => o.kind === 'profile').slice(0, 5);
      }
    } catch (e) {
      error = serverErrorWords(codeOf(e));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }
</script>

<div
  class={cn(
    'space-y-2 rounded-lg border p-3 text-sm [overflow-wrap:anywhere]',
    result.label === 'Verified'
      ? 'bg-success-soft/50 border-success/40'
      : result.label === 'Failed'
        ? 'bg-destructive/5 border-destructive/40'
        : 'bg-warning-soft/50 border-warning/40',
  )}
>
  <div role="status">
    <strong class="block">{result.label}</strong>
    {result.message}
  </div>
  {#if result.label === 'Outcome unknown'}
    <p>
      Recheck before sending another change. Review Recent changes for this backend under Activity.
    </p>
  {/if}
  {#if result.opId || result.label === 'Outcome unknown'}
    <Button variant="outline" disabled={busy} onclick={check}>
      {busy ? 'Checking…' : 'Recheck'}
    </Button>
  {/if}
  {#if error}<p role="alert">{error}</p>{/if}
  {#if recent}
    <p role="status">
      Backend refreshed. These recent profile changes cannot confirm which request was yours.
    </p>
    {#each recent as op (op.id)}
      <p>{op.label} · {profileResult(op).label} · {ago(Date.now() - Date.parse(op.createdAt))}</p>
    {:else}
      <p>No recent profile changes found.</p>
    {/each}
  {/if}
</div>
