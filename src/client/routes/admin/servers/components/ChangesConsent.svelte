<script lang="ts">
  /**
   * The inline way to turn on changes from here (`servers.manage.enabled`,
   * docs/servers.md "Switches") where an action needs it, such as Set up: one
   * line saying what turning it on allows, and one button. The same call as
   * Settings' switch (`PATCH config`), then the Servers and SNI caches are
   * read again (a send to a backend is held back by this switch).
   *
   * Shows nothing while changes are already on.
   *
   * Props:
   *   class?: string
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import { Button } from '@client/components/ui/button';
  import { invalidateServers, patchServerConfig, serverSummaryQuery } from '@client/lib/serversApi';
  import { invalidateSni } from '@client/lib/sniApi';
  import { cn } from '@client/lib/utils';
  import { codeOf } from '../lib/run';
  import { CONSENT_WORDS } from '../lib/nodesPageWords';
  import { serverErrorWords } from '../lib/words';

  let { class: className }: { class?: string } = $props();
  const qc = useQueryClient();
  const summary = serverSummaryQuery();
  const off = $derived(summary.data ? !summary.data.config['manage.enabled'] : false);
  let saving = $state(false);
  let problem = $state<string | null>(null);

  async function turnOn() {
    saving = true;
    problem = null;
    try {
      await patchServerConfig({ 'manage.enabled': true });
      toast.success(CONSENT_WORDS.done);
    } catch (e) {
      problem = serverErrorWords(codeOf(e));
    } finally {
      saving = false;
      invalidateServers(qc);
      invalidateSni(qc);
    }
  }
</script>

{#if off}
  <div
    class={cn(
      'bg-info-soft flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg px-3 py-2.5 text-[13px]',
      className,
    )}
    role="status"
    data-slot="changes-consent"
  >
    <ShieldCheck class="text-info size-4 shrink-0" aria-hidden="true" />
    <span class="min-w-0 flex-1 basis-56">
      <strong class="block">Read only</strong>Allow FCP to set up modes, add nodes and change
      transports across supported backends.
    </span>
    <Button size="sm" variant="outline" disabled={saving} onclick={turnOn}>Allow changes</Button>
    {#if problem}<p class="text-destructive w-full" role="alert">{problem}</p>{/if}
  </div>
{/if}
