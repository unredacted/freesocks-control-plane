<script lang="ts">
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import History from '@lucide/svelte/icons/history';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { Button } from '@client/components/ui/button';
  import { ApiCallError } from '@client/lib/api';
  import { refreshServer, serverKeys } from '@client/lib/serversApi';
  import { cn } from '@client/lib/utils';
  import type { ServerSummary } from '@shared/contracts/servers';
  import { ago, serverErrorWords } from '../lib/words';
  import { codeOf } from '../lib/run';
  import StatusPill from '../ui/StatusPill.svelte';
  import type { Observation, observationSummary } from './dataAge';
  import type { Verdict, Stat } from './fleetModel';

  interface Props {
    hasHistory: boolean;
    historyOpen: boolean;
    verdict: Verdict;
    stats: readonly Stat[];
    now: number;
    age: ReturnType<typeof observationSummary>;
    observations: Observation[];
    servers: ServerSummary;
    providerCheck: string | null;
    loadedAt: number;
    onReload: () => Promise<unknown>;
  }
  let {
    hasHistory,
    historyOpen = $bindable(),
    verdict,
    stats,
    now,
    age,
    observations,
    servers,
    providerCheck,
    loadedAt,
    onReload,
  }: Props = $props();

  const uid = $props.id();
  const qc = useQueryClient();
  const excluded = $derived(servers.instances.filter((i) => !i.isActive || !i.observable));
  const warning = $derived(age.stale || age.partial);
  const when = (ms: number) =>
    new Date(ms).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' });
  const headline = $derived(
    age.oldest
      ? `Oldest backend data · ${ago(now - age.oldest)}`
      : observations.length
        ? 'Backend data unavailable'
        : 'No active backend observations',
  );
  let open = $state(false);
  let loading = $state(false);
  let refreshing = $state<string | null>(null);
  let result = $state<{ slug: string; message: string; denied: boolean } | null>(null);

  async function reload() {
    if (loading || refreshing) return;
    loading = true;
    try {
      await onReload();
    } finally {
      loading = false;
    }
  }

  // POST refresh uses the same servers:read permission as GET tree. Neither
  // management writes nor scheduled observation are prerequisites.
  async function refresh(source: Observation) {
    if (loading || refreshing || !source.canRefresh) return;
    const { slug } = source;
    refreshing = slug;
    result = null;
    try {
      const tree = await refreshServer(slug);
      await qc.cancelQueries({ queryKey: serverKeys.tree(slug) });
      qc.setQueryData(serverKeys.tree(slug), tree);
      void qc.invalidateQueries({ queryKey: serverKeys.summary });
      result = { slug, message: 'Backend refreshed.', denied: false };
    } catch (e) {
      const denied = e instanceof ApiCallError && [401, 403].includes(e.status);
      result = {
        slug,
        denied,
        message: denied
          ? 'Server read access is required.'
          : 'Refresh failed. ' + serverErrorWords(codeOf(e)),
      };
      // The backend may have recorded a failed attempt while keeping its snapshot.
      if (!denied) void qc.invalidateQueries({ queryKey: serverKeys.tree(slug) });
    } finally {
      refreshing = null;
    }
  }
</script>

<header class="space-y-3">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <span role="status"><StatusPill kind={verdict.tone} label={verdict.label} size="lg" /></span>
    <div class="ms-auto flex flex-wrap items-center justify-end gap-1">
      {#if hasHistory}
        <Button
          variant="ghost"
          size="sm"
          title="24 h history"
          aria-label="24 h history"
          aria-pressed={historyOpen}
          class="text-muted-foreground aria-pressed:bg-primary/10 aria-pressed:text-primary"
          onclick={() => (historyOpen = !historyOpen)}
        >
          <History class="size-3.5" aria-hidden="true" /><span class="hidden sm:inline">
            24 h history
          </span>
        </Button>
      {/if}
      <Button
        variant="outline"
        size="sm"
        aria-disabled={loading || !!refreshing}
        class="bg-popover rounded-lg border aria-disabled:opacity-50"
        onclick={reload}
        title="Read the cached overview without contacting backends"
      >
        <RefreshCw
          class={cn('hidden size-3.5 sm:block', loading && 'animate-spin')}
          aria-hidden="true"
        />
        {loading ? 'Reloading…' : 'Reload overview'}
      </Button>
    </div>
  </div>
  <div
    class={cn(
      'rounded-xl text-sm',
      warning && 'border border-warning/40 bg-warning-soft',
      open && !warning && 'border bg-popover',
    )}
  >
    <button
      type="button"
      aria-expanded={open}
      aria-controls={uid}
      class={cn(
        'focus-visible:ring-ring flex w-full flex-wrap items-center justify-between gap-x-3 gap-y-1 rounded-xl text-start outline-none focus-visible:ring-2',
        warning || open ? 'px-4 py-3' : 'min-h-10',
      )}
      onclick={() => (open = !open)}
    >
      <span>
        <span class={warning ? 'font-semibold' : 'text-muted-foreground'}>{headline}</span>
        {#if warning && age.oldest}
          <span class="text-muted-foreground mt-1 block text-[13px]">
            {#if age.partial}
              {observations.filter((s) => s.problem).length} of {observations.length}
              {observations.length === 1 ? 'backend' : 'backends'} incomplete. Oldest reading {when(
                age.oldest,
              )}.
            {:else}
              Last known figures from {when(age.oldest)}.
            {/if}
          </span>
        {:else if age.partial}
          <span class="text-muted-foreground mt-1 block text-[13px]">
            No successful observation available.
          </span>
        {/if}
      </span>
      <span class="text-primary inline-flex min-h-7 items-center gap-1 font-medium">
        {open ? 'Hide sources' : 'Data sources'}<ChevronDown
          class={cn('size-4', open && 'rotate-180')}
          aria-hidden="true"
        />
      </span>
    </button>
    <div id={uid} hidden={!open} class="bg-popover divide-y rounded-b-xl border-t px-4">
      {#if open}
        <p class="text-muted-foreground py-3 text-[13px]">
          Reload overview reads saved data. Refresh backend contacts only the selected backend.
          {#if !servers.config['manage.observe']}Scheduled reads are off.{/if}
        </p>
        {#each observations as source (source.slug)}
          {@const message = result?.slug === source.slug ? result : null}
          <div class="flex flex-wrap items-center justify-between gap-2 py-3">
            <div class="min-w-[min(100%,13rem)] flex-1 space-y-0.5 text-[13px] wrap-anywhere">
              <strong class="text-sm">{source.name}</strong>
              {#if source.problem === 'reload'}<p class="text-destructive">
                  Could not reload saved data.
                </p>
              {:else if source.problem === 'failed'}<p class="text-destructive">
                  Observation failed{source.attemptedAt ? ' · ' + when(source.attemptedAt) : ''}
                </p>{/if}
              <p>
                {source.observedAt
                  ? 'Observed ' + ago(now - source.observedAt) + ' · ' + when(source.observedAt)
                  : 'No observation available'}
              </p>
              {#if source.statsAt}<p class="text-muted-foreground">
                  Oldest people count · {when(source.statsAt)}
                </p>{/if}
              {#if source.trafficAt}<p class="text-muted-foreground">
                  Oldest traffic reading · {when(source.trafficAt)}
                </p>{/if}
              {#if message}<p role="status">{message.message}</p>{/if}
            </div>
            {#if source.canRefresh && !message?.denied}
              <Button
                size="sm"
                variant="outline"
                aria-disabled={!!refreshing || loading}
                class="rounded-lg border aria-disabled:opacity-50"
                aria-label={'Refresh backend ' + source.name}
                onclick={() => refresh(source)}
              >
                {refreshing === source.slug ? 'Refreshing…' : 'Refresh backend'}
              </Button>
            {/if}
          </div>
        {/each}
        {#each excluded as i (i.slug)}
          <p class="text-muted-foreground py-2 text-[13px] wrap-anywhere">
            {i.name} · {i.isActive
              ? 'No backend observations'
              : 'Switched off, excluded from totals'}
          </p>
        {/each}
        <div class="text-muted-foreground space-y-1 py-3 text-[13px]">
          {#if providerCheck}<p>{providerCheck}</p>{/if}
          {#if loadedAt}<p>Oldest cache read · {when(loadedAt)}</p>{/if}
        </div>
      {/if}
    </div>
  </div>
  <dl class="bg-border flex flex-wrap gap-px overflow-hidden rounded-xl border">
    {#each stats as stat (stat.label)}
      <div
        class={cn(
          'bg-popover flex min-w-0 flex-col-reverse justify-end gap-1 px-2.5 py-3 sm:flex-1 sm:px-4',
          stats.length === 4 ? 'flex-[1_0_48%]' : 'flex-[1_0_32%]',
        )}
        title={stat.sub}
      >
        <dt class="text-muted-foreground text-[13px] leading-snug">
          {stat.label}
          {#if stat.qualifier && stat.value !== null}
            <span class="text-warning block text-xs font-medium">{stat.qualifier}</span>
          {/if}
        </dt>
        <dd
          class="font-display flex flex-wrap items-baseline gap-x-1.5 text-xl wrap-anywhere leading-tight font-semibold tracking-tight tabular-nums sm:text-2xl"
        >
          {#if stat.value !== null}
            {typeof stat.value === 'number' ? stat.value.toLocaleString('en') : stat.value}
            {#if stat.unit}<span class="text-muted-foreground text-sm font-medium tracking-normal">
                {stat.unit}
              </span>{/if}
          {:else}<span class="text-muted-foreground text-sm font-medium tracking-normal">
              Unknown
            </span>{/if}
        </dd>
      </div>
    {/each}
  </dl>
</header>
