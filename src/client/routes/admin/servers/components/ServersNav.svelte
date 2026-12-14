<script lang="ts">
  import LayoutGrid from '@lucide/svelte/icons/layout-grid';
  import Server from '@lucide/svelte/icons/server';
  import Globe from '@lucide/svelte/icons/globe';
  import GlobeLock from '@lucide/svelte/icons/globe-lock';
  import Cloud from '@lucide/svelte/icons/cloud';
  import Settings from '@lucide/svelte/icons/settings';
  import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
  import Database from '@lucide/svelte/icons/database';
  import Network from '@lucide/svelte/icons/network';
  import AdminNavLink from '../../AdminNavLink.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import { resultsBack } from '../lib/nodeFilter.svelte';
  import { serversPaths, type ServersTab } from '../lib/routes';

  interface Props {
    current: ServersTab | undefined;
    backend?: string;
    onNavigate: (event: MouseEvent) => void;
  }
  let { current, backend, onNavigate }: Props = $props();

  // Only a visit from this tab's inventory has an associated history entry.
  const back = resultsBack();
  const links = $derived([
    { id: 'overview', label: 'Overview', icon: LayoutGrid, href: serversPaths.overview() },
    {
      id: 'nodes',
      label: 'Nodes',
      icon: Server,
      href: back?.href ?? serversPaths.nodes({ backend }),
    },
    { id: 'countries', label: 'Countries', icon: Globe, href: edgesPaths.countries() },
    { id: 'snis', label: 'SNIs', icon: GlobeLock, href: edgesPaths.names() },
    { id: 'providers', label: 'Providers', icon: Cloud, href: edgesPaths.providers() },
  ] as const);
  const settings = [
    { id: 'settings', label: 'Everyday', icon: Settings, href: edgesPaths.settings() },
    {
      id: 'advanced',
      label: 'Advanced',
      icon: SlidersHorizontal,
      href: edgesPaths.advancedSettings(),
    },
    { id: 'backends', label: 'Backends', icon: Database, href: serversPaths.backends() },
    { id: 'pools', label: 'Mode pools', icon: Network, href: serversPaths.pools() },
  ] as const;
</script>

{#each [{ title: 'Servers', items: links }, { title: 'Server settings', items: settings }] as group (group.title)}
  <nav aria-label={group.title} class="mb-4 space-y-0.5">
    <h2 class="text-muted-foreground px-2 pb-1 text-xs font-semibold uppercase tracking-wider">
      {group.title}
    </h2>
    {#each group.items as link (link.id)}
      <AdminNavLink
        href={link.href}
        label={link.label}
        icon={link.icon}
        active={current === link.id}
        onclick={(event) => {
          onNavigate(event);
          if (link.id === 'nodes') back?.onclick(event);
        }}
      />
    {/each}
  </nav>
{/each}
