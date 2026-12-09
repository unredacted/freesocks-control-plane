<script lang="ts">
  /**
   * The pages that came from the old Edges section, picked by their route
   * (../servers/ServersSection.svelte resolves it and draws the tab bar).
   * App.svelte keys the route on the pathname, so a path change remounts the
   * page and a search-only change (`?tab=`, `?edge=`) does not: pages keep
   * their view state in the query string through `searchParam`
   * (lib/urlState.svelte.ts). Routes: EDGES_ROUTES in ./lib/routes.ts.
   */
  import Link from '../../../components/Link.svelte';
  import * as Card from '@client/components/ui/card';
  import { edgesPaths, type EdgesRoute } from './lib/routes';
  import SettingsNav from '../servers/components/SettingsNav.svelte';
  import EdgesHome from './simple/EdgesHome.svelte';
  import NodePage from './simple/NodePage.svelte';
  import RelayPage from './RelayPage.svelte';
  import EdgesProviders from './EdgesProviders.svelte';
  import ProviderAccountPage from './ProviderAccountPage.svelte';
  import EdgesTemplates from './EdgesTemplates.svelte';
  import ReachabilityPage from './probes/ReachabilityPage.svelte';
  import EdgesSettings from './EdgesSettings.svelte';
  import EverydaySettings from './settings/EverydaySettings.svelte';
  import SnisPage from './names/SnisPage.svelte';
  import SniListsPage from './names/SniListsPage.svelte';
  import FamilyPage from './names/FamilyPage.svelte';
  import CountriesPage from './countries/CountriesPage.svelte';
  import CountryPage from './countries/CountryPage.svelte';
  import ListsPage from './countries/ListsPage.svelte';
  import ListPage from './countries/ListPage.svelte';

  interface Props {
    route: EdgesRoute;
  }
  let { route }: Props = $props();
</script>

{#if route.page === 'home'}
  <EdgesHome />
{:else if route.page === 'node'}
  <NodePage slug={route.slug} />
{:else if route.page === 'relay'}
  <RelayPage slug={route.slug} />
{:else if route.page === 'providers'}
  <EdgesProviders />
{:else if route.page === 'provider'}
  <ProviderAccountPage id={route.id} />
{:else if route.page === 'templates'}
  <EdgesTemplates />
{:else if route.page === 'reachability'}
  <ReachabilityPage />
{:else if route.page === 'settings'}
  <SettingsNav current="everyday" />
  <EverydaySettings />
{:else if route.page === 'settingsAdvanced'}
  <SettingsNav current="advanced" />
  <EdgesSettings />
{:else if route.page === 'names'}
  <SnisPage />
{:else if route.page === 'sniLists'}
  <SniListsPage />
{:else if route.page === 'family'}
  {#key route.slug}<FamilyPage slug={route.slug} />{/key}
{:else if route.page === 'countries'}
  <CountriesPage />
{:else if route.page === 'country'}
  {#key route.code}<CountryPage code={route.code} />{/key}
{:else if route.page === 'lists'}
  <ListsPage />
{:else if route.page === 'list'}
  {#key route.id}<ListPage id={route.id} />{/key}
{:else}
  <Card.Root class="mx-auto mt-10 max-w-md">
    <Card.Header>
      <Card.Title>Page not found</Card.Title>
      <Card.Description>
        There is no Servers page at this address. It may have moved, or the link is incomplete.
      </Card.Description>
    </Card.Header>
    <Card.Content>
      <Link href={edgesPaths.home()} class="text-primary text-sm underline underline-offset-4">
        Back to Overview
      </Link>
    </Card.Content>
  </Card.Root>
{/if}
