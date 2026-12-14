<script lang="ts">
  /**
   * Admin -> Servers section shell: the admin chrome, the top bar (search and
   * fleet chip, components/ServersTopbar.svelte), the sidebar
   * (components/ServersNav.svelte) and the page. AdminRouter lazy-imports this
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
  import BackendsPage from './BackendsPage.svelte';
  import NodePage from './NodePage.svelte';
  import PoolsPage from './PoolsPage.svelte';
  import ServersHome from './ServersHome.svelte';
  import ServersNav from './components/ServersNav.svelte';
  import ServersTopbar from './components/ServersTopbar.svelte';
  import { backendOf, resolveSectionRoute, tabOf } from './lib/routes';
  import { provideAcknowledgments } from './lib/acknowledgments.svelte';

  let { preferenceScope }: { preferenceScope?: string } = $props();
  provideAcknowledgments(() => preferenceScope);
  const section = $derived(resolveSectionRoute(router.pathname));
  const current = $derived(tabOf(section));
  const summary = serverSummaryQuery();
  // The Nodes link keeps the backend server the URL names (none: every backend).
  const backend = $derived(backendOf(router.search, summary.data?.instances ?? []) ?? undefined);
  // Dev only: the shared building blocks (ui/Gallery.svelte). Vite turns the
  // test into `false` in a production build, which then leaves the page out.
  const gallery = import.meta.env.DEV ? () => import('./ui/Gallery.svelte') : null;
</script>

<div class="servers-shell">
  <AdminLayout>
    {#snippet toolbar()}
      <ServersTopbar overview={current === 'overview'} />
    {/snippet}
    {#snippet servers(onNavigate)}
      <ServersNav {current} {backend} {onNavigate} />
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
        <BackendsPage />
      {:else if section.route.page === 'pools'}
        <PoolsPage />
      {:else}
        <ServersHome />
      {/if}
    </div>
  </AdminLayout>
</div>

<style>
  /* Leave keyboard focus and deep-link targets clear of the compact toolbar. */
  @media (width < 64rem) {
    .touch-44 :global(:is(:focus, [id])) {
      scroll-margin-top: 3.5rem;
    }
  }
</style>
