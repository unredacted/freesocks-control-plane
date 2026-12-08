<script lang="ts">
  /**
   * Reachability's sources as master and detail: every outside source in use
   * on the left (its name and a pill), the picked one's facts on the right
   * (`?source=`; the first failing one, else the first, when none is picked).
   * Below 768px the list sits above the facts. A source that fails never reads
   * as a block: the countries it alone covers read "not known".
   */
  import Radar from '@lucide/svelte/icons/radar';
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { cn } from '@client/lib/utils';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { probeSourcesQuery } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { edgesPaths } from '../lib/routes';
  import { probeFailureWords, sourceWords } from '../lib/statusWords';
  import { relativeTime } from '../lib/time';
  import { PROBE_SOURCE_LABELS } from './matrix';
  import { SOURCES_EMPTY, SOURCE_NOTE, sourcePill } from './reachWords';

  const sources = probeSourcesQuery();
  const picked = searchParam('source');
  let now = $state(Date.now());
  $effect(() => {
    const t = setInterval(() => (now = Date.now()), 30_000);
    return () => clearInterval(t);
  });

  const rows = $derived(
    (sources.data?.sources ?? []).map((h) => {
      const words = sourceWords(h, now);
      return { h, words, pill: sourcePill(words), name: PROBE_SOURCE_LABELS[h.source] ?? h.source };
    }),
  );
  const current = $derived(
    rows.find((r) => r.h.source === picked.value) ??
      rows.find((r) => r.h.failing) ??
      rows[0] ??
      null,
  );
  const settingsHref = edgesPaths.settings({ section: 'probes' });
</script>

<Card label="Sources" icon={Radar} count={rows.length || null}>
  {#snippet right()}
    <Link href={settingsHref} class="hover:text-foreground underline underline-offset-2">
      Reachability settings
    </Link>
  {/snippet}
  {#if sources.isPending}
    <div class="px-4 pb-4 sm:px-[18px]"><Skeleton class="h-20 w-full" /></div>
  {:else if sources.isError}
    <div class="px-4 pb-4 sm:px-[18px]">
      <AdminListState error={sources.error} onRetry={() => void sources.refetch()} />
    </div>
  {:else if rows.length === 0}
    <p class="text-muted-foreground border-border/70 border-t px-4 py-4 text-sm sm:px-[18px]">
      {SOURCES_EMPTY}
    </p>
  {:else}
    <div class="border-border/70 grid border-t md:grid-cols-[240px_minmax(0,1fr)]">
      <ul
        class="border-border/70 flex gap-1 overflow-x-auto p-2 max-md:border-b md:flex-col md:border-e"
        aria-label="Sources"
      >
        {#each rows as r (r.h.source)}
          {@const on = current?.h.source === r.h.source}
          <li class="shrink-0">
            <button
              type="button"
              aria-current={on ? 'true' : undefined}
              onclick={() => (picked.value = r.h.source)}
              class={cn(
                'focus-visible:ring-ring/50 flex min-h-11 w-full flex-col items-start gap-1 rounded-lg px-3 py-2 text-start text-sm outline-none focus-visible:ring-3',
                on ? 'bg-accent text-accent-foreground' : 'hover:bg-accent/50',
              )}
            >
              <span class="font-medium whitespace-nowrap">{r.name}</span>
              <StatusPill kind={r.pill.kind} label={r.pill.label} />
            </button>
          </li>
        {/each}
      </ul>
      {#if current}
        {@const h = current.h}
        <div class="min-w-0" aria-live="polite">
          <div class="px-4 pt-3 pb-2 sm:px-[18px]">
            <div class="flex flex-wrap items-center gap-2">
              <h3 class="m-0 text-[15px] font-semibold">{current.name}</h3>
              <StatusPill kind={current.pill.kind} label={current.words.label} />
            </div>
            <p class="text-muted-foreground mt-1 text-[13px]">{current.words.detail}</p>
          </div>
          <KvRow label="Recent runs">
            <span class="tabular-nums">{h.withEvidence} of {h.runs} brought evidence</span>
          </KvRow>
          <KvRow label="Last good run">
            {h.lastOkAt ? relativeTime(h.lastOkAt, now) : 'None yet'}
          </KvRow>
          {#if h.lastFailAt}
            <KvRow label="Last failure">
              {probeFailureWords(h.lastError).label}, {relativeTime(h.lastFailAt, now)}
            </KvRow>
          {/if}
          {#if h.cap}
            <KvRow label="Hourly cap">
              <span class="tabular-nums">
                {h.cap.used} of {h.cap.perHour} tests in the last hour · {h.cap.perRun} a run
              </span>
            </KvRow>
          {/if}
          {#if current.words.account}
            <KvRow label="Account">{current.words.account}</KvRow>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
  {#snippet foot()}{SOURCE_NOTE}{/snippet}
</Card>
