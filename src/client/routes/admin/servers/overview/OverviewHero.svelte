<script lang="ts">
  /** Live fleet numbers, current status, refresh and the history toggle. */

  import History from '@lucide/svelte/icons/history';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import StatusPill from '../ui/StatusPill.svelte';
  import { cn } from '@client/lib/utils';

  import { ago } from '../lib/words';
  import type { Verdict, Stat } from './fleetModel';

  interface Props {
    hasHistory: boolean;
    historyOpen: boolean;
    verdict: Verdict;
    stats: readonly Stat[];
    updatedAt: number;
    onRefresh: () => Promise<unknown>;
  }
  let {
    hasHistory,
    historyOpen = $bindable(),
    verdict,
    stats,
    updatedAt,
    onRefresh,
  }: Props = $props();

  let now = $state(Date.now());
  $effect(() => {
    const timer = setInterval(() => (now = Date.now()), 15_000);
    return () => clearInterval(timer);
  });
  const checked = $derived(updatedAt > 0 ? ago(Math.max(0, now - updatedAt)) : null);

  let refreshing = $state(false);
  async function refresh() {
    if (refreshing) return;
    refreshing = true;
    try {
      await onRefresh();
    } finally {
      refreshing = false;
      now = Date.now();
    }
  }
</script>

<header class="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
  <dl class="grid min-w-0 flex-1 grid-cols-2 gap-x-3 gap-y-4 sm:flex sm:flex-wrap sm:gap-x-8">
    {#each stats as stat (stat.label)}
      <div title={stat.sub}>
        <dt class="text-muted-foreground text-[13px] font-medium">{stat.label}</dt>
        {#if stat.value !== null}
          <dd
            class="font-display mt-1 flex items-baseline gap-2 text-3xl leading-none font-semibold tracking-tight tabular-nums"
          >
            {typeof stat.value === 'number' ? stat.value.toLocaleString('en') : stat.value}
            {#if stat.unit}<span
                class="text-muted-foreground text-base font-normal tracking-normal"
              >
                {stat.unit}
              </span>{/if}
          </dd>
        {:else}<dd class="sr-only">Unavailable</dd>{/if}
      </div>
    {/each}
  </dl>
  <div
    class="flex w-full flex-wrap items-center justify-between gap-x-3 sm:w-auto sm:flex-col sm:items-end"
  >
    <span role="status"><StatusPill kind={verdict.tone} label={verdict.label} size="lg" /></span>
    <div class="flex flex-wrap items-center gap-x-1">
      {#if hasHistory}
        <button
          type="button"
          aria-pressed={historyOpen}
          class="text-muted-foreground hover:bg-accent aria-pressed:bg-primary/10 aria-pressed:text-primary inline-flex min-h-8 items-center gap-1.5 rounded-lg px-2 text-xs font-medium"
          onclick={() => (historyOpen = !historyOpen)}
        >
          <History class="size-3.5" aria-hidden="true" />24 h history
        </button>
      {/if}
      {#if checked}
        <button
          type="button"
          class="text-muted-foreground hover:text-foreground hover:bg-accent focus-visible:ring-ring/50 inline-flex min-h-8 items-center gap-2 rounded-md px-2 text-xs outline-none focus-visible:ring-3"
          aria-label={`Check again now, last checked ${checked}`}
          title="Check again now"
          disabled={refreshing}
          onclick={refresh}
        >
          <RefreshCw class={cn('size-3.5', refreshing && 'animate-spin')} aria-hidden="true" />
          {refreshing ? 'Checking…' : `Checked ${checked}`}
        </button>
      {/if}
    </div>
  </div>
</header>
