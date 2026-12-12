<script lang="ts">
  /**
   * Countries -> Reachability (`/admin/servers/countries/reachability`), the
   * old Probes page: the checks from outside. Vantages of outside sources in
   * each country try every address FCP watches; only a way in's result can
   * start a replacement. No member data is involved anywhere here.
   *
   *   header        one line (sources, addresses, countries); More: settings
   *   matrix        countries against addresses, worst first; tick rows and
   *                 Probe now (ReachMatrix); a row's address opens its runs
   *   Run history   the picked row's bars and rounds (`?target=`, RunHistory)
   *   Sources       master and detail (`?source=`, SourcesPanel)
   *   Results over time, Custom targets, Recent activity
   *
   * Old addresses (`/admin/servers/probes`, `/admin/edges/probes`,
   * `/admin/telemetry/probes`) redirect here (servers/lib/legacyRoutes.ts).
   * Settings for the checks live under Settings (group "Reachability").
   */
  import Activity from '@lucide/svelte/icons/activity';
  import Crosshair from '@lucide/svelte/icons/crosshair';
  import Link from '@client/components/Link.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { router } from '@client/stores/router.svelte';
  import { searchParam } from '@client/lib/urlState.svelte';
  import { edgeConfigQuery, probeAuditQuery, probeMatrixQuery } from '@client/lib/edgesApi';
  import AdminListState from '../../AdminListState.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import ProbeTimeChart from '../components/ProbeTimeChart.svelte';
  import Timeline from '../components/Timeline.svelte';
  import CountriesNav from '../countries/CountriesNav.svelte';
  import { edgesPaths } from '../lib/routes';
  import CustomTargets from './CustomTargets.svelte';
  import ReachMatrix from './ReachMatrix.svelte';
  import RunHistory from './RunHistory.svelte';
  import SourcesPanel from './SourcesPanel.svelte';
  import { decodeProbeRange, encodeProbeRange } from './rangeParam';
  import { REACH_LEAD, REACH_OFF, reachMeta } from './reachWords';

  const target = searchParam('target');
  const rangeParam = searchParam('range');
  const range = $derived(decodeProbeRange(rangeParam.value));
  const cfg = edgeConfigQuery();
  const matrix = probeMatrixQuery();
  const audit = probeAuditQuery();
  const settingsHref = edgesPaths.settings({ section: 'probes' });
  const off = $derived(cfg.data ? cfg.data.config.probe.enabled === false : false);
</script>

<CountriesNav current="reachability" />

<PageHeader
  title="Reachability"
  updatedAt={matrix.dataUpdatedAt}
  onRefresh={() => matrix.refetch()}
>
  {#snippet meta()}
    <span>{matrix.data ? reachMeta(matrix.data) : REACH_LEAD}</span>
  {/snippet}
  {#snippet menu()}
    <DropdownMenu.Item onSelect={() => router.navigate(settingsHref)}>
      Reachability settings
    </DropdownMenu.Item>
    <DropdownMenu.Item onSelect={() => document.getElementById('custom-targets')?.scrollIntoView()}>
      Custom targets
    </DropdownMenu.Item>
  {/snippet}
</PageHeader>

<div class="space-y-4">
  {#if off}
    <p class="border-warning/40 bg-warning-soft rounded-xl border px-4 py-2.5 text-sm">
      {REACH_OFF}
      <Link href={settingsHref} class="font-medium underline underline-offset-2">Turn them on</Link>
    </p>
  {/if}

  <p class="text-muted-foreground text-sm">
    Outside checks show which networks reached an address. Compare failures with the app check
    before treating them as a block.
  </p>
  {#if matrix.data?.sources.some((s) => s.failing)}
    <p class="text-warning text-sm">
      A source is failing. It may leave gaps in the results.
      <button
        class="font-medium underline max-sm:min-h-11"
        onclick={() => document.getElementById('check-sources')?.focus()}
      >
        Review sources
      </button>
    </p>
  {/if}
  <div
    class={target.value
      ? 'grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,24rem)]'
      : ''}
  >
    <ReachMatrix openTarget={target.value || null} onOpenTarget={(k) => (target.value = k ?? '')} />
    <RunHistory targetKey={target.value || null} onClose={() => (target.value = '')} />
  </div>

  <div id="check-sources" tabindex="-1" class="scroll-mt-4"><SourcesPanel /></div>

  <ProbeTimeChart bind:range={() => range, (r) => (rangeParam.value = encodeProbeRange(r))} />

  <div id="custom-targets" class="scroll-mt-4">
    <Card label="Custom targets" icon={Crosshair}>
      <div class="border-border/70 border-t px-4 py-3 sm:px-[18px]">
        <p class="text-muted-foreground mb-3 text-[13px]">
          Any public host and port to watch from the same countries, like a cover site. Checked
          every round when on, else only on demand.
        </p>
        <CustomTargets />
      </div>
    </Card>
  </div>

  <Card label="Recent activity" icon={Activity}>
    <div class="border-border/70 border-t px-4 py-3 sm:px-[18px]">
      {#if audit.isPending}
        <Skeleton class="h-16 w-full" />
      {:else if audit.isError}
        <AdminListState error={audit.error} onRetry={() => void audit.refetch()} />
      {:else}
        <Timeline
          entries={audit.data?.entries ?? []}
          max={10}
          label="Recent activity"
          emptyText="No check activity yet. Probe now asks for the first round."
          hrefFor={(e) =>
            e.targetId && /^(edge|relay|custom):/.test(e.targetId)
              ? edgesPaths.reachability({ target: e.targetId })
              : null}
        />
      {/if}
    </div>
  </Card>
</div>
