<script lang="ts">
  /**
   * Node logging privacy: enforce the no-client-IP-logging Xray posture on
   * every Remnawave config profile (docs/privacy.md §5). Check is a dry run
   * (read-only); Apply writes the log/policy block and restarts the affected
   * nodes. The hourly `logging-privacy` cron does the same as Apply on its own;
   * the newest check (whoever ran it) is the card's pill and its last line.
   * Lives on Settings -> Backends, under "For every backend"; its copy is in
   * ../lib/backendSettingsWords.ts (one sentence shows, the rest under More).
   */
  import type { z } from 'zod';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ShieldCheck from '@lucide/svelte/icons/shield-check';
  import { Button } from '@client/components/ui/button';
  import { apiClient } from '@client/lib/api';
  import { apiErrorMessage } from '@client/lib/errors';
  import { adminLoggingLastCheckQuery, queryKeys } from '@client/lib/queries';
  import { RemnawaveLoggingReport, type RemnawaveLoggingLastCheck } from '@shared/contracts/admin';
  import { ago } from '../lib/words';
  import { LOGGING_ABOUT, loggingStatus } from '../lib/backendSettingsWords';
  import Card from '../ui/Card.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import MoreText from '../../edges/components/MoreText.svelte';

  const qc = useQueryClient();
  const lastCheck = adminLoggingLastCheckQuery();
  const refreshLastCheck = () =>
    void qc.invalidateQueries({ queryKey: queryKeys.adminLoggingLastCheck });

  // Keeps "12 minutes ago" moving while the page stays open.
  let now = $state(Date.now());
  $effect(() => {
    const timer = setInterval(() => (now = Date.now()), 60_000);
    return () => clearInterval(timer);
  });

  const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

  /** "Last checked 12 minutes ago (automatic): 4 profiles, no logging." */
  function lastCheckLine(c: RemnawaveLoggingLastCheck, at: number): string {
    const who = c.source === 'automatic' ? 'automatic' : 'by an admin';
    const head = `Last checked ${ago(Math.max(0, at - c.at))} (${who})`;
    if (c.panels === 0) return `${head}: no Remnawave panels to check.`;
    const notes: string[] = [];
    if (c.profilesTurnedOff > 0)
      notes.push(`turned logging off on ${count(c.profilesTurnedOff, 'profile', 'profiles')}`);
    const stillLogging = c.profilesLogging - c.profilesTurnedOff;
    if (stillLogging > 0)
      notes.push(`${count(stillLogging, 'profile is', 'profiles are')} logging`);
    if (c.panelsUnreadable > 0)
      notes.push(`${count(c.panelsUnreadable, 'backend', 'backends')} could not be read`);
    if (c.panelsBusy > 0)
      notes.push(
        `${count(c.panelsBusy, 'backend was', 'backends were')} only read while a server change runs there`,
      );
    if (c.profilesSkipped > 0)
      notes.push(`${count(c.profilesSkipped, 'profile', 'profiles')} could not be checked`);
    if (notes.length === 0)
      return `${head}: ${count(c.profiles, 'profile', 'profiles')}, no logging.`;
    return `${head}: ${notes.join(', ')}.`;
  }

  let logReport = $state<z.infer<typeof RemnawaveLoggingReport> | null>(null);
  let armApply = $state(false);
  const checkLogging = createMutation(() => ({
    mutationFn: () =>
      apiClient.get('/api/v1/admin/remnawave/logging-status', RemnawaveLoggingReport),
    onSuccess: (r) => {
      logReport = r;
      refreshLastCheck();
    },
    onError: (err) =>
      toast.error('Could not read logging status', { description: apiErrorMessage(err) }),
  }));
  const applyLogging = createMutation(() => ({
    mutationFn: () =>
      apiClient.post('/api/v1/admin/remnawave/harden-logging', {}, RemnawaveLoggingReport),
    onSuccess: (r) => {
      logReport = r;
      refreshLastCheck();
      const changed = r.instances.reduce(
        (n, i) => n + i.profiles.filter((p) => p.changed).length,
        0,
      );
      toast.success(
        changed > 0 ? `Disabled IP logging on ${changed} profile(s)` : 'Logging check finished',
      );
    },
    onError: (err) => {
      refreshLastCheck();
      toast.error('Could not update logging', { description: apiErrorMessage(err) });
    },
  }));
</script>

<Card label="Node logging privacy" icon={ShieldCheck} class="[&_[data-slot=card-head]]:flex-wrap">
  {#snippet right()}
    {#if lastCheck.data}
      {@const pill = loggingStatus(lastCheck.data.lastCheck)}
      <StatusPill class="min-w-max" kind={pill.kind} label={pill.label} />
    {/if}
  {/snippet}
  <div class="flex flex-col gap-3 px-4 pb-4 text-sm sm:px-[18px]">
    <p class="text-muted-foreground m-0"><MoreText text={LOGGING_ABOUT} /></p>
    {#if armApply}
      <p role="alert" class="text-warning m-0">
        Disabling logging on all Remnawave profiles restarts affected nodes and may briefly
        interrupt connections.
      </p>
    {:else}
      <p class="m-0 text-xs">
        Checking only reads profiles. Disabling logging restarts affected nodes.
      </p>
    {/if}
    <div class="flex flex-wrap gap-2 [&_button]:max-sm:min-h-11">
      <Button
        size="sm"
        variant="default"
        onclick={() => {
          // A fresh check disarms a pending apply: the admin should re-arm
          // against the NEW report, not fire on a stale one.
          armApply = false;
          applyLogging.reset();
          checkLogging.mutate();
        }}
        disabled={checkLogging.isPending || applyLogging.isPending}
      >
        {checkLogging.isPending ? 'Checking…' : 'Check current logging'}
      </Button>
      <Button
        size="sm"
        variant={armApply ? 'destructive' : 'outline'}
        disabled={applyLogging.isPending || checkLogging.isPending}
        onclick={() => {
          if (armApply) {
            armApply = false;
            checkLogging.reset();
            applyLogging.mutate();
          } else {
            armApply = true;
          }
        }}
      >
        {applyLogging.isPending
          ? 'Applying…'
          : armApply
            ? 'Confirm restart'
            : 'Disable IP logging on all nodes'}
      </Button>
      {#if armApply}<Button variant="ghost" size="sm" onclick={() => (armApply = false)}>
          Cancel
        </Button>{/if}
    </div>
    {#if checkLogging.isError || applyLogging.isError}
      <p role="alert" class="text-destructive m-0">
        {apiErrorMessage(checkLogging.error ?? applyLogging.error)} Check current logging again before
        making changes.
      </p>
    {/if}
  </div>
  {#if logReport}
    {#if logReport.instances.length === 0}
      <p
        class="text-muted-foreground border-border/70 m-0 border-t px-4 py-2.5 text-[13px] sm:px-[18px]"
      >
        No active Remnawave backends to configure.
      </p>
    {/if}
    {#each logReport.instances as inst (inst.serverId)}
      <div class="border-border/70 space-y-1 border-t px-4 py-2.5 text-[13px] sm:px-[18px]">
        <div class="font-medium">{inst.name}</div>
        {#if !inst.ok}
          <p class="text-destructive m-0 text-xs">Couldn't reach this backend: {inst.error}</p>
        {:else if inst.profiles.length === 0}
          <p class="text-muted-foreground m-0 text-xs">No config profiles.</p>
        {:else}
          {#each inst.profiles as p (p.uuid)}
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="min-w-0 [overflow-wrap:anywhere]">{p.name}</span>
              {#if p.error}
                <span title={p.error}><StatusPill kind="muted" label="Skipped" /></span>
              {:else if p.hardened}
                <StatusPill kind="ok" label={p.changed ? 'Turned off now' : 'No logging'} />
              {:else}
                <StatusPill kind="warn" label="Logs IPs" />
              {/if}
            </div>
          {/each}
        {/if}
      </div>
    {/each}
  {/if}
  {#snippet foot()}
    {#if lastCheck.data}
      {lastCheck.data.lastCheck
        ? lastCheckLine(lastCheck.data.lastCheck, now)
        : 'Not checked yet. The first automatic check runs within the hour.'}
    {:else if lastCheck.isError}
      Could not load the last check. <button
        type="button"
        class="underline min-h-11"
        onclick={() => lastCheck.refetch()}
      >
        Retry
      </button>
    {:else}
      Loading the last check.
    {/if}
  {/snippet}
</Card>
