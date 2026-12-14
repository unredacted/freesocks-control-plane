<script lang="ts">
  /**
   * The Servers top bar, above the tab bar on every Servers page: a search box
   * (nodes, censored countries, addresses; ⌘K or Ctrl+K opens it from
   * anywhere in the section) and, outside Overview, the fleet chip (one dot per node, then the
   * Action needed count, "3 issues", or "All working"), which opens the
   * Overview when something is listed, else the Nodes tab.
   *
   * Reads the fleet through lib/fleet.svelte.ts and the Action needed list
   * through lib/actionNeeded.svelte.ts, with one BackendFeed per backend: the
   * queries the Overview and Nodes tabs read anyway. The count is the
   * Overview's own issue count, never a second
   * way of counting.
   */
  import Search from '@lucide/svelte/icons/search';
  import { serverSummaryQuery } from '@client/lib/serversApi';
  import FleetChip from '../ui/FleetChip.svelte';
  import BackendFeed, { type BackendReport } from '../overview/BackendFeed.svelte';
  import { fleetChipWords, fleetTones } from '../overview/fleetModel';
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
  );
  const words = $derived(fleetChipWords(action.summary, tones, action.incomplete));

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

<div
  class={overview
    ? 'mb-2 flex items-center justify-between gap-4'
    : 'border-border/70 mb-3 flex items-center gap-2.5 border-b pb-2.5'}
>
  {#if overview}<h1 class="font-display text-3xl font-bold tracking-tight">Servers</h1>{/if}
  <button
    class:overview
    type="button"
    class="bg-muted/40 text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 flex min-h-9 max-w-[380px] min-w-0 flex-1 items-center gap-2 rounded-lg border px-2.5 text-[13px] outline-none focus-visible:ring-3"
    bind:this={trigger}
    aria-haspopup="dialog"
    aria-keyshortcuts={mac ? 'Meta+K' : 'Control+K'}
    onclick={() => (open = true)}
  >
    <Search class="size-3.5 shrink-0" aria-hidden="true" />
    {#if overview}<span class="sm:hidden">Search</span>{/if}
    <span class={overview ? 'hidden truncate sm:inline' : 'truncate'}>
      Search nodes, countries, addresses
    </span>
    <kbd
      class="text-muted-foreground ms-auto hidden rounded border px-1.5 font-mono text-[11px] sm:inline"
    >
      {mac ? '⌘K' : 'Ctrl K'}
    </kbd>
  </button>
  {#if !overview && !fleet.pending && action.ready && fleet.rows.length > 0}
    <FleetChip
      {tones}
      {words}
      href={action.summary.total > 0 || action.summary.notes > 0
        ? serversPaths.overview()
        : serversPaths.nodes()}
      class="ms-auto"
    />
  {/if}
</div>

<FleetSearch bind:open {fleet} {trigger} />

<style>
  button.overview {
    flex: 0 1 auto;
    background: var(--popover);
  }
  @media (min-width: 40rem) {
    button.overview {
      width: 20rem;
    }
  }
</style>
