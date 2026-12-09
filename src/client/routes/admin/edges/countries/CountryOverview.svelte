<script lang="ts">
  /**
   * The country page's Overview tab: four numbers (ways in reachable, blocked,
   * networks checked, keys set to it), the country's 24-hour bars (hidden when
   * nothing was checked from here today), then two columns: what fails here
   * (each blocked way in opens into why; a node with no working way in left;
   * what is switched off; outside checks that fall short) and one line per
   * other tab, each a link.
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
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Link from '@client/components/Link.svelte';
  import type { CountryViewResponse } from '@shared/contracts/edges';
  import Card from '../../servers/ui/Card.svelte';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import ProblemRow from '../../servers/ui/ProblemRow.svelte';
  import StatTiles from '../../servers/ui/StatTiles.svelte';
  import type { CheckState } from '../../servers/ui/parts';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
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
  const tab = (id: CountryTab) => edgesPaths.country(code, { tab: id });
</script>

<StatTiles stats={o.stats} />

{#if bars}
  <div class="mt-4">
    <Card label="Last 24 hours" icon={Activity}>
      {#snippet right()}<span>every check from here, half an hour a bar</span>{/snippet}
      <div class="px-4 pb-4 sm:px-[18px]">
        <CheckBars states={bars} height={34} axis />
      </div>
    </Card>
  </div>
{/if}

<div class="mt-4 grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)]">
  <Card
    label="What fails here"
    icon={CircleAlert}
    count={o.problems.length || null}
    countTone={o.problems.some((p) => p.severity === 'critical') ? 'bad' : 'warn'}
  >
    {#if o.problems.length === 0}
      <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-sm sm:px-[18px]">
        Nothing fails here.
      </p>
    {:else}
      {#each o.problems as p (p.id)}
        <ProblemRow severity={p.severity} title={p.title} subject={p.subject} fact={p.fact}>
          {#snippet body()}
            <div class="space-y-2 text-[13px]">
              {#each p.why as line (line)}<p class="m-0">{line}</p>{/each}
              {#if p.tab}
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

  <Card label="About this country" icon={Info}>
    {#each o.about as row (row.id)}
      <KvRow label={row.label} keyWidth="112px">
        <span class="text-[13px]">{row.line}</span>
        {#snippet right()}
          {#if row.tab}
            <Link
              href={tab(row.tab)}
              class="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 inline-flex size-7 items-center justify-center rounded-md outline-none focus-visible:ring-3"
              aria-label={`Open ${row.label}`}
            >
              <ChevronRight class="size-4 rtl:rotate-180" aria-hidden="true" />
            </Link>
          {/if}
        {/snippet}
      </KvRow>
    {/each}
    {#snippet foot()}
      {view.totals.lastEvidenceAt
        ? `Newest evidence from here ${relativeTime(view.totals.lastEvidenceAt, now)}.`
        : 'No evidence from here yet.'}
    {/snippet}
  </Card>
</div>
