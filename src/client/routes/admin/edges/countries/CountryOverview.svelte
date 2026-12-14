<script lang="ts">
  /**
   * The country page's Overview tab: affected addresses first, then
   * check history and links to country-specific delivery settings and evidence.
   *
   * Props:
   *   code: string
   *   view: CountryViewResponse
   *   bars: CheckState[] | null
   *   now: number
   */
  import Activity from '@lucide/svelte/icons/activity';
  import CircleAlert from '@lucide/svelte/icons/circle-alert';
  import Info from '@lucide/svelte/icons/info';

  import Link from '@client/components/Link.svelte';
  import type { CountryViewResponse } from '@shared/contracts/edges';
  import Card from '../../servers/ui/Card.svelte';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import ProblemRow from '../../servers/ui/ProblemRow.svelte';
  import type { CheckState } from '../../servers/ui/parts';
  import { searchParam } from '@client/lib/urlState.svelte';

  import { countryRuns, countrySection } from './countryLinks';
  import { countryOverview } from './countryWords';
  import type { CountryTab } from './sections';

  interface Props {
    code: string;
    view: CountryViewResponse;
    bars: readonly CheckState[] | null;
    now: number;
  }
  let { code, view, bars, now }: Props = $props();

  const o = $derived(countryOverview(view, now));
  const all = searchParam('all');
  const tab = (id: CountryTab) => countrySection(code, id, all.value === '1');
</script>

<div class="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)]">
  <div class="min-w-0 space-y-4">
    <Card
      class="[overflow-wrap:anywhere] max-sm:[&_button]:size-11"
      label="Addresses and checks"
      icon={CircleAlert}
      count={o.problems.length || null}
      countTone={view.totals.originsAtRisk
        ? 'bad'
        : view.totals.addresses.blocked
          ? 'warn'
          : 'muted'}
    >
      {#if o.problems.length === 0}
        <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-sm sm:px-[18px]">
          {view.totals.addresses.proven
            ? 'All published addresses have evidence of reachability.'
            : 'No published addresses to check yet.'}
        </p>
      {:else}
        {#each o.problems as p (p.id)}
          <ProblemRow severity={p.severity} title={p.title} subject={p.subject} fact={p.fact}>
            {#snippet action()}
              {#if p.target}
                <Link
                  href={countryRuns(code, p.target, all.value === '1')}
                  class="text-primary inline-flex min-h-11 items-center text-[13px] font-medium hover:underline"
                >
                  Run history
                </Link>
              {:else if p.tab}
                <Link
                  href={tab(p.tab)}
                  class="text-primary inline-flex min-h-11 items-center text-[13px] font-medium hover:underline"
                >
                  {p.tabLabel}
                </Link>
              {/if}
            {/snippet}
            {#snippet body()}
              <div class="space-y-2 text-[13px]">
                {#each p.why as line (line)}<p class="m-0">{line}</p>{/each}
                {#if p.tab && p.target}
                  <Link
                    href={tab(p.tab)}
                    class="text-primary font-medium underline-offset-2 hover:underline"
                  >
                    {p.tabLabel}
                  </Link>
                {/if}
              </div>
            {/snippet}
          </ProblemRow>
        {/each}
      {/if}
    </Card>

    {#if bars}
      <Card label="Last 24 hours" icon={Activity}>
        {#snippet right()}<span>30 minutes per bar</span>{/snippet}
        <div class="px-4 pb-4 sm:px-[18px]"><CheckBars states={bars} height={34} axis /></div>
      </Card>
    {/if}
  </div>
  <Card label="Country details" icon={Info}>
    {#each o.about as row (row.id)}
      <KvRow label={row.label} keyWidth="112px">
        {#if row.tab}
          <Link
            href={tab(row.tab)}
            class="text-primary inline-flex min-h-11 items-center text-[13px] font-medium hover:underline"
          >
            {row.line} →
          </Link>
        {:else}
          <span class="text-[13px]">{row.line}</span>
        {/if}
      </KvRow>
    {/each}
  </Card>
</div>
