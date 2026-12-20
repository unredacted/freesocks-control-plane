<script lang="ts">
  /**
   * Admin -> Servers pages: the admin chrome (its sidebar holds the Servers
   * group, AdminLayout.svelte), the top bar (search and fleet chip,
   * components/ServersTopbar.svelte) and the page. AdminRouter lazy-imports this
   * file for every `/admin/servers` path (and first replaces any moved address,
   * lib/legacyRoutes.ts), so the section is one chunk outside the main admin
   * bundle. The section's own pages are picked here; the pages that came from
   * the old Edges section are picked by ../edges/EdgesPages.svelte.
   * Routes: lib/routes.ts and ../edges/lib/routes.ts.
   */
  import { serverSummaryQuery } from '@client/lib/serversApi';
  import { router } from '@client/stores/router.svelte';
  import AdminLayout from '../AdminLayout.svelte';
  import EdgesPages from '../edges/EdgesPages.svelte';
  import BackendsSettings from './BackendsSettings.svelte';
  import NodePage from './NodePage.svelte';
  import ServersHome from './ServersHome.svelte';
  import ServersTopbar from './components/ServersTopbar.svelte';
  import { backendOf, resolveSectionRoute, serversPaths, tabOf } from './lib/routes';
  import { provideAcknowledgments } from './lib/acknowledgments.svelte';
  import { resultsBack } from './lib/nodeFilter.svelte';

  let { preferenceScope }: { preferenceScope?: string } = $props();
  provideAcknowledgments(() => preferenceScope);
  const section = $derived(resolveSectionRoute(router.pathname));
  const current = $derived(tabOf(section));
  const summary = serverSummaryQuery();
  // The sidebar's Nodes link keeps the backend server the URL names (none: every
  // backend). Only a visit from the Nodes results has a history entry to go back to.
  const backend = $derived(backendOf(router.search, summary.data?.instances ?? []) ?? undefined);
  const back = resultsBack();
  const nodesLink = $derived({
    href: back?.href ?? serversPaths.nodes({ backend }),
    onclick: back?.onclick,
  });
  // Dev only: the shared building blocks (ui/Gallery.svelte). Vite turns the
  // test into `false` in a production build, which then leaves the page out.
  const gallery = import.meta.env.DEV ? () => import('./ui/Gallery.svelte') : null;
</script>

<AdminLayout {nodesLink}>
  {#snippet toolbar()}
    <ServersTopbar overview={current === 'overview'} />
  {/snippet}
  {#if current === 'overview'}
    <h1 class="font-display text-3xl font-bold tracking-tight mb-4">Servers</h1>
  {/if}
  <!-- Every control 44px tall on a phone (globals.css `.touch-44`). -->
  <div class="touch-44">
    {#if gallery && router.pathname === '/admin/servers/ui'}
      {#await gallery() then mod}<mod.default />{/await}
    {:else if section.from === 'edges'}
      <EdgesPages route={section.route} />
    {:else if section.route.page === 'node'}
      <NodePage uuid={section.route.uuid} />
    {:else if section.route.page === 'backends'}
      <BackendsSettings />
    {:else}
      <ServersHome />
    {/if}
  </div>
</AdminLayout>

<style>
  /* Leave keyboard focus and deep-link targets clear of the compact toolbar. */
  @media (width < 64rem) {
    .touch-44 :global(:is(:focus, [id])) {
      scroll-margin-top: 3.5rem;
    }
  }
</style>
