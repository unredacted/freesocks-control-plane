<script lang="ts">
  // Both views share the same entry points, including network discovery before a list exists.
  import Plus from '@lucide/svelte/icons/plus';
  import Search from '@lucide/svelte/icons/search';
  import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import Link from '@client/components/Link.svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { familiesQuery, huntQuery } from '@client/lib/sniApi';
  import { cn } from '@client/lib/utils';
  import EmptyState from '../../servers/ui/EmptyState.svelte';
  import CountBadge from '../../servers/ui/CountBadge.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import { edgesPaths } from '../lib/routes';
  import AddSniListDialog from './AddSniListDialog.svelte';
  import AddSnisDialog from './AddSnisDialog.svelte';
  import FindMoreDialog from './FindMoreDialog.svelte';

  let { current }: { current: 'snis' | 'lists' } = $props();

  const families = familiesQuery();
  const hunt = huntQuery();
  let lists = $derived(
    (families.data?.families ?? []).map((f) => ({
      slug: f.slug,
      label: f.label,
      cover: `${f.target.address}:${f.target.port}`,
    })),
  );
  let empty = $derived(families.isSuccess && lists.length === 0);
  let count = $derived(
    families.data?.families.reduce((total, f) => total + f.counts.total, 0) ?? 0,
  );

  const find = searchParam('find');
  let addOpen = $state(false);
  let listOpen = $state(false);

  const VIEWS = [
    { id: 'snis', label: 'SNIs', href: edgesPaths.names() },
    { id: 'lists', label: 'SNI lists', href: edgesPaths.sniLists() },
  ] as const;
  const TITLE = { snis: 'SNIs', lists: 'SNI lists' } as const;
</script>

<PageHeader
  title={TITLE[current]}
  class="mb-3 max-sm:[&_button]:min-h-11"
  primary={lists.length ? actions : undefined}
  menu={lists.length && current === 'lists' ? more : undefined}
>
  {#snippet meta()}
    {#if !empty}
      <span>
        {current === 'lists'
          ? 'Each list groups names by cover site. Changes apply to every transport using the list.'
          : 'Choose which server names members get first in each country.'}
      </span>
    {/if}
  {/snippet}
</PageHeader>

{#snippet actions()}
  {#if current === 'lists'}
    <Button size="sm" class="max-sm:min-h-11" onclick={() => (listOpen = true)}>
      <Plus aria-hidden="true" /> New SNI list
    </Button>
  {:else}
    <Button size="sm" class="max-sm:min-h-11" onclick={() => (addOpen = true)}>
      <Plus aria-hidden="true" /> Add SNIs
    </Button>
    <Button variant="outline" size="sm" class="max-sm:min-h-11" onclick={() => (find.value = '1')}>
      <Search aria-hidden="true" /> Find more SNIs
    </Button>
  {/if}
{/snippet}
{#snippet more()}
  <DropdownMenu.Item onSelect={() => (addOpen = true)}>Add SNIs</DropdownMenu.Item>
  <DropdownMenu.Item onSelect={() => (find.value = '1')}>Find more SNIs</DropdownMenu.Item>
{/snippet}

<div class="mb-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
  <nav aria-label="SNIs" class="bg-muted/60 inline-flex rounded-lg p-1">
    {#each VIEWS as v (v.id)}
      <Link
        href={v.href}
        aria-current={current === v.id ? 'page' : undefined}
        class={cn(
          'focus-visible:ring-ring/50 inline-flex min-h-8 max-sm:min-h-11 items-center gap-1.5 rounded-md px-2.5 text-sm outline-none focus-visible:ring-3',
          current === v.id
            ? 'bg-background text-foreground font-medium shadow-sm'
            : 'text-muted-foreground hover:text-foreground',
        )}
      >
        {v.label}
        {#if v.id === 'snis' && count > 0}
          <CountBadge {count} label={`${count} SNIs`} />
        {:else if v.id === 'lists' && lists.length > 0}
          <CountBadge count={lists.length} label={`${lists.length} SNI lists`} />
        {/if}
      </Link>
    {/each}
  </nav>
  <Link
    href={edgesPaths.settings({ group: 'snis' })}
    class="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 inline-flex max-sm:min-h-11 items-center gap-1.5 rounded-sm text-xs outline-none focus-visible:ring-3"
  >
    <SlidersHorizontal class="size-3.5" aria-hidden="true" />
    SNI settings
  </Link>
</div>

{#if empty}
  <div class="bg-card rounded-xl border">
    <EmptyState
      class="border-0 pb-6 max-sm:[&_button]:min-h-11"
      title="Create your first SNI list"
      body="A REALITY transport uses a list of server names (SNIs) that share a cover site. Start with that site, then paste names you know or search for names it serves."
      action={{ label: 'New SNI list', onclick: () => (listOpen = true) }}
    />
    {#if hunt.data?.networks.length}
      <div class="flex justify-center pb-6">
        <Button variant="link" class="max-sm:min-h-11" onclick={() => (find.value = '1')}>
          Find a cover site on a network
        </Button>
      </div>
    {/if}
  </div>
{/if}
<AddSnisDialog bind:open={addOpen} {lists} listsHref={edgesPaths.sniLists()} />
<AddSniListDialog bind:open={listOpen} />
<FindMoreDialog
  open={find.value === '1'}
  onClose={() => {
    setSearchParams({ find: null, list: null, network: null });
  }}
/>
