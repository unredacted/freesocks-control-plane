<script lang="ts">
  /**
   * Settings -> Backends (`/admin/servers/settings/backends[?tab=]`): what FCP
   * knows about the backends keys are issued on, in four tabs (lib/routes.ts
   * BACKENDS_TABS):
   *
   *   Backends         the backend servers (BackendsPage.svelte; `?backend=` marks one)
   *   Mode pools       which mode groups each connection mode issues into (PoolsPage.svelte; `?mode=`)
   *   Logging privacy  the node logging check, for every backend (components/LoggingPrivacyCard.svelte)
   *   Egress routes    sites sent out through WARP, for every backend (components/EgressRoutesCard.svelte)
   *   Node DNS         members' DNS on each node's own resolver, per backend (components/NodeResolverCard.svelte)
   *
   * A tab is `?tab=` on the same page, so switching keeps the page mounted, and
   * Egress routes stays mounted (hidden) so an unsaved sites list survives a tab
   * switch. The
   * old `/settings/mode-pools` and `?tools=global` addresses redirect here
   * (lib/legacyRoutes.ts).
   */
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import TabBar from './ui/TabBar.svelte';
  import BackendsPage from './BackendsPage.svelte';
  import PoolsPage from './PoolsPage.svelte';
  import LoggingPrivacyCard from './components/LoggingPrivacyCard.svelte';
  import EgressRoutesCard from './components/EgressRoutesCard.svelte';
  import NodeResolverCard from './components/NodeResolverCard.svelte';
  import { BACKENDS_TABS_WORDS } from './lib/backendSettingsWords';
  import { BACKENDS_TABS, parseBackendsTab, serversPaths, type BackendsTab } from './lib/routes';

  const tabParam = searchParam('tab');
  const tab = $derived(parseBackendsTab(tabParam.value));
  const tabs = BACKENDS_TABS.map((id) => ({ id, label: BACKENDS_TABS_WORDS[id].label }));

  // A tab keeps nothing of another tab's query (`backend`, `mode`).
  const hrefOf = (t: BackendsTab) => serversPaths.backends({ tab: t });
  const pick = (t: BackendsTab) =>
    setSearchParams({ tab: t === 'backends' ? null : t, backend: null, mode: null });
</script>

<PageHeader title="Backends">
  {#snippet meta()}<span>{BACKENDS_TABS_WORDS[tab].meta}</span>{/snippet}
</PageHeader>
<TabBar {tabs} current={tab} {hrefOf} onPick={pick} label="Backends" testid="backends-tabs" />

{#if tab === 'pools'}
  <PoolsPage />
{:else if tab === 'logging'}
  <LoggingPrivacyCard />
{:else if tab === 'resolver'}
  <NodeResolverCard />
{:else if tab === 'backends'}
  <BackendsPage />
{/if}
<!-- Kept mounted: its sites list is a local draft with no leave guard, so another tab must not drop it. -->
<div hidden={tab !== 'egress'}><EgressRoutesCard /></div>
