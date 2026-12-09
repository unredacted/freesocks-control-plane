<script lang="ts">
  /**
   * The Overview's top: the hero card (the verdict, "Works, with 1 warning ·
   * checked 2 min ago"; the headline, "9 nodes online · 1,284 people
   * connected"; up to three stats) and beside it (below it on a narrow screen)
   * the Action needed card, worst first, with the automation line at its foot.
   * Each card is as tall as what it holds: a long Action needed list never
   * stretches the hero into an empty box. fleetModel.ts words all of it.
   *
   * Props:
   *   verdict: Verdict
   *   headline: { lead: string; people: string | null }
   *   stats: Stat[]                 a stat not known is already left out
   *   updatedAt: number             the oldest read behind the page (ms; 0: none yet)
   *   onRefresh?: () => Promise<unknown>
   *   actionCount: number           lines in Action needed (For later left out)
   *   actionTone: 'muted' | 'warn' | 'bad'
   *   panel: Snippet                the Action needed list (ActionNeeded variant="panel")
   *   foot?: Snippet                the automation line
   */
  import type { Snippet } from 'svelte';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import { cn } from '@client/lib/utils';
  import CardHead from '../ui/CardHead.svelte';
  import StatTiles, { type Stat } from '../ui/StatTiles.svelte';
  import { ago } from '../lib/words';
  import type { Verdict } from './fleetModel';

  interface Props {
    verdict: Verdict;
    headline: { lead: string; people: string | null };
    stats: readonly Stat[];
    updatedAt: number;
    onRefresh?: () => Promise<unknown>;
    actionCount: number;
    actionTone: 'muted' | 'warn' | 'bad';
    panel: Snippet;
    foot?: Snippet;
  }
  let {
    verdict,
    headline,
    stats,
    updatedAt,
    onRefresh,
    actionCount,
    actionTone,
    panel,
    foot,
  }: Props = $props();

  const uid = $props.id();
  let now = $state(Date.now());
  $effect(() => {
    const timer = setInterval(() => (now = Date.now()), 15_000);
    return () => clearInterval(timer);
  });
  const checked = $derived(updatedAt > 0 ? ago(Math.max(0, now - updatedAt)) : null);

  let refreshing = $state(false);
  async function refresh() {
    if (!onRefresh || refreshing) return;
    refreshing = true;
    try {
      await onRefresh();
    } finally {
      refreshing = false;
      now = Date.now();
    }
  }

  const DOT = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  } as const;
</script>

<div class="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,460px)]">
  <section
    class="bg-card text-card-foreground min-w-0 overflow-hidden rounded-xl border pt-4 pb-1"
    aria-labelledby={`${uid}-headline`}
  >
    <div class="flex flex-col gap-1 px-4 pb-3.5 sm:px-[18px]">
      <p
        class="text-muted-foreground m-0 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]"
        role="status"
      >
        <span class={cn('size-2 shrink-0 rounded-full', DOT[verdict.tone])} aria-hidden="true"
        ></span>
        <b class="text-foreground font-semibold">{verdict.label}</b>
        {#if checked}
          <span aria-hidden="true">·</span>
          <span class="inline-flex items-center gap-1 whitespace-nowrap">
            checked {checked}
            {#if onRefresh}
              <button
                type="button"
                class="hover:text-foreground hover:bg-accent focus-visible:ring-ring/50 -my-1 inline-flex size-6 items-center justify-center rounded-md outline-none focus-visible:ring-3"
                aria-label="Check again now"
                title="Check again now"
                onclick={refresh}
              >
                <RefreshCw class={cn('size-3', refreshing && 'animate-spin')} aria-hidden="true" />
              </button>
            {/if}
          </span>
        {/if}
      </p>
      <h1
        id={`${uid}-headline`}
        class="font-display m-0 text-[22px] leading-tight font-bold sm:text-[26px]"
      >
        {headline.lead}
        {#if headline.people}
          <span class="text-muted-foreground font-semibold">· {headline.people}</span>
        {/if}
      </h1>
    </div>
    {#if stats.length > 0}<StatTiles {stats} />{/if}
  </section>
  <section
    class="bg-card text-card-foreground flex min-w-0 flex-col overflow-hidden rounded-xl border"
    aria-label="Action needed"
  >
    <CardHead
      label="Action needed"
      icon={TriangleAlert}
      count={actionCount > 0 ? actionCount : null}
      countTone={actionTone}
    />
    <div class="min-w-0 flex-1">{@render panel()}</div>
    {#if foot}
      <div
        class="text-muted-foreground border-border/70 space-y-1 border-t px-4 py-2.5 text-[12.5px] sm:px-[18px]"
      >
        {@render foot()}
      </div>
    {/if}
  </section>
</div>
