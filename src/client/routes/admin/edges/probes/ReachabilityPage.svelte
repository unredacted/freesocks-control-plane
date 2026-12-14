<script lang="ts">
  /**
   * Countries -> Reachability (`/admin/servers/countries/reachability`), the
   * old Probes page: the checks from outside. Vantages of outside sources in
   * each country try every address FCP watches; only a way in's result can
   * start a replacement. No member data is involved anywhere here.
   *
   * Missing requirements and the selected result come first. A country cell
   * opens that address's run history with country and source filters. Then the
   * matrix, trends, source configuration, custom targets and activity.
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
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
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
  import { relativeTime } from '../lib/time';
  import { INTERNAL_COUNTRY } from './matrix';
  import { decodeProbeRange, encodeProbeRange } from './rangeParam';
  import { REACH_LEAD, reachMeta } from './reachWords';

  const target = searchParam('target');
  const country = searchParam('country');

  const rangeParam = searchParam('range');
  const range = $derived(decodeProbeRange(rangeParam.value));
  const cfg = edgeConfigQuery();
  const matrix = probeMatrixQuery();
  const selected = $derived(matrix.data?.countries.find((c) => c === country.value) ?? null);
  const source = searchParam('source');
  const audit = probeAuditQuery();
  const settingsHref = edgesPaths.settings({ section: 'probes' });
  const off = $derived(cfg.data?.config.probe.enabled === false);
  const failures = $derived(matrix.data?.sources.filter((s) => s.failing) ?? []);
  const latest = $derived(
    Math.max(
      0,
      ...(matrix.data?.targets.flatMap((t) =>
        t.reachability.byCountry
          .filter((c) => c.country !== INTERNAL_COUNTRY)
          .map((c) => Date.parse(c.lastAt)),
      ) ?? []),
    ),
  );
  function jump(id: string) {
    const section = document.getElementById(id);
    const details = section?.closest('details');
    if (details) details.open = true;
    section?.focus();
    section?.scrollIntoView({ block: 'start' });
  }
</script>

<CountriesNav current="reachability" />

<PageHeader
  title="Reachability"
  updatedAt={matrix.dataUpdatedAt}
  onRefresh={() => Promise.all([matrix.refetch(), cfg.refetch()])}
>
  {#snippet meta()}
    <span>{matrix.data ? reachMeta(matrix.data) : REACH_LEAD}</span>
  {/snippet}
  {#snippet menu()}
    <DropdownMenu.Item onSelect={() => router.navigate(settingsHref)}>
      Reachability settings
    </DropdownMenu.Item>
    <DropdownMenu.Item onSelect={() => jump('custom-targets')}>Custom targets</DropdownMenu.Item>
  {/snippet}
</PageHeader>

<div class="space-y-4">
  {#if cfg.isError}
    <p role="alert">
      Could not read the check settings. <button class="underline" onclick={() => cfg.refetch()}>
        Try again
      </button>
    </p>
  {/if}
  {#if matrix.data && (off || !matrix.data.targets.length || !matrix.data.countries.length || (cfg.data && !matrix.data.sources.length) || failures.length)}
    <section
      class="border-warning/40 bg-warning-soft space-y-1 rounded-xl border px-4 py-3 text-sm"
    >
      <h2 class="font-semibold">Check requirements</h2>
      {#if off}
        <p>
          Scheduled checks are off. <Link
            href={edgesPaths.settings({ field: 'probe.enabled' })}
            class="font-medium underline"
          >
            Review schedule
          </Link>
        </p>
      {:else if cfg.data && !matrix.data.sources.length}
        <p>
          No outside source is available. <Link href={settingsHref} class="font-medium underline">
            Configure sources
          </Link>
        </p>
      {:else if failures.length}
        <p>
          {failures.length === 1
            ? 'One source is unavailable.'
            : `${failures.length} sources are unavailable.`} Missing answers do not establish a block.
          <button class="font-medium underline" onclick={() => jump('check-sources')}>
            Review sources
          </button>
        </p>
      {/if}
      {#if !matrix.data.countries.length}
        <p>
          No countries selected. <Link
            class="font-medium underline"
            href={edgesPaths.settings({ group: 'countries' })}
          >
            Choose countries
          </Link>
        </p>
      {/if}
      {#if !matrix.data.targets.length}
        <p>
          No targets. Choose a node to check or <button
            class="font-medium underline"
            onclick={() => jump('custom-targets')}
          >
            add a custom target
          </button>.
        </p>
      {/if}
    </section>
  {/if}

  <RunHistory
    targetKey={target.value || null}
    country={selected}
    onClose={() => (target.value = '')}
  />
  {#if !matrix.data || matrix.data.targets.length}
    <p class="text-muted-foreground text-[13px]">
      {latest ? 'Latest outside result ' + relativeTime(latest) + '.' : 'No outside results yet.'}
      Compare failures with the app check before marking a block.
    </p>
    <ReachMatrix
      openTarget={target.value || null}
      onOpenTarget={(key, code) => setSearchParams({ target: key, country: code })}
    />
  {/if}

  <details class="bg-card rounded-xl border" open={!!rangeParam.value}>
    <summary class="cursor-pointer px-4 py-3 text-sm font-medium">
      Trends and recent activity
    </summary>
    <ProbeTimeChart bind:range={() => range, (r) => (rangeParam.value = encodeProbeRange(r))} />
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
            emptyText="No check activity yet."
            hrefFor={(e) =>
              e.targetId && /^(edge|relay|custom):/.test(e.targetId)
                ? edgesPaths.reachability({ target: e.targetId })
                : null}
          />
        {/if}
      </div>
    </Card>
  </details>
  <details class="bg-card rounded-xl border" open={!!source.value || !!failures.length}>
    <summary class="cursor-pointer px-4 py-3 text-sm font-medium">
      Sources and custom targets
    </summary>
    <div id="check-sources" tabindex="-1" class="scroll-mt-4"><SourcesPanel /></div>

    <div id="custom-targets" tabindex="-1" class="scroll-mt-4">
      <Card label="Custom targets" icon={Crosshair}>
        <div class="border-border/70 border-t px-4 py-3 sm:px-[18px]">
          <p class="text-muted-foreground mb-3 text-[13px]">
            Enabled targets run every round. Others run on demand.
          </p>
          <CustomTargets />
        </div>
      </Card>
    </div>
  </details>
</div>
