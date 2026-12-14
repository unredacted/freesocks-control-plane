<script lang="ts">
  // Search and the shared issue count. Overview already presents its own queue.
  import Search from '@lucide/svelte/icons/search';
  import { serverSummaryQuery } from '@client/lib/serversApi';
  import FleetChip from '../ui/FleetChip.svelte';
  import BackendFeed, { type BackendReport } from '../overview/BackendFeed.svelte';
  import { fleetChipWords, fleetTones, reviewTones } from '../overview/fleetModel';
  import { actionNeededReader } from '../lib/actionNeeded.svelte';
  import { fleetReader } from '../lib/fleet.svelte';
  import { serversPaths } from '../lib/routes';
  import FleetSearch from './FleetSearch.svelte';

  let { overview = false }: { overview?: boolean } = $props();
  const fleet = fleetReader();
  const tones = $derived(fleetTones(fleet.rows));

  const servers = serverSummaryQuery();
  const feedBackends = $derived(
    (servers.data?.instances ?? []).filter((i) => i.observable && i.isActive),
  );
  const reports = $state<Record<string, BackendReport>>({});
  function onBackendReport(slug: string, report: BackendReport | null) {
    if (report) reports[slug] = report;
    else delete reports[slug];
  }
  const backendReports = $derived(
    feedBackends.map((i) => reports[i.slug]).filter((r): r is BackendReport => !!r),
  );
  const action = actionNeededReader(
    () => backendReports,
    () => feedBackends.length,
    () => !!servers.data && !servers.isError && !servers.isFetching,
  );
  const words = $derived(
    fleetChipWords(
      action.summary,
      reviewTones(fleet.rows),
      action.incomplete,
      action.acknowledged[0]?.severity,
    ),
  );

  let trigger = $state<HTMLButtonElement>();
  let open = $state(false);
  const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

  function onKey(e: KeyboardEvent) {
    if (
      e.defaultPrevented ||
      !(e.metaKey || e.ctrlKey) ||
      e.altKey ||
      e.shiftKey ||
      e.key.toLowerCase() !== 'k'
    )
      return;
    // Don't move focus away from a drawer or an unfinished confirmation.
    if (
      document.querySelector(
        '[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]',
      )
    )
      return;
    e.preventDefault();
    open = true;
  }
</script>

<svelte:window onkeydown={onKey} />

{#each feedBackends as b (b.slug)}
  <BackendFeed
    slug={b.slug}
    name={b.name}
    writable={b.writable}
    setUp={b.setUp}
    manageOn={servers.data?.config['manage.enabled'] ?? false}
    onReport={onBackendReport}
  />
{/each}

<span class="text-muted-foreground text-sm font-semibold lg:hidden">Servers</span>
<div class="ms-auto flex items-center sm:gap-3 lg:flex-1 lg:justify-between">
  <button
    type="button"
    aria-label="Search nodes, countries, addresses"
    class="text-muted-foreground hover:text-foreground focus-visible:ring-ring inline-flex min-h-11 min-w-11 items-center justify-center gap-2 rounded-md text-sm focus-visible:ring-2"
    bind:this={trigger}
    aria-haspopup="dialog"
    aria-keyshortcuts={mac ? 'Meta+K' : 'Control+K'}
    onclick={() => (open = true)}
  >
    <Search class="size-5 sm:size-4" aria-hidden="true" />
    <span class="hidden sm:inline">Search servers</span>
    <kbd class="hidden rounded border px-1.5 font-mono text-xs sm:inline">
      {mac ? '⌘K' : 'Ctrl K'}
    </kbd>
  </button>
  {#if !overview && !fleet.pending && action.ready && fleet.rows.length > 0}
    <FleetChip
      {tones}
      {words}
      compactCount={action.summary.total}
      href={action.summary.total > 0 || action.summary.notes > 0 || action.acknowledged.length > 0
        ? serversPaths.overview()
        : serversPaths.nodes()}
      class="max-sm:min-h-11 max-sm:min-w-11 max-sm:justify-center max-sm:border-none max-sm:px-1"
    />
  {/if}
</div>

<FleetSearch bind:open {fleet} {trigger} />
