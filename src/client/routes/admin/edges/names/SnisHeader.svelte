<script lang="ts">
  /**
   * The SNIs tab's header, over both of its views: the view's title and one
   * line under it, its buttons, and the two views as links (SNIs, SNI lists)
   * with their counts. The SNIs count is the problems to look at, the same
   * number as the Action needed card (one reader, lib/snisReader.svelte.ts).
   *
   * It also holds what opens over either view: Find more SNIs (`?find=1`, a
   * guided dialog), the SNI settings sheet (`?settings=1`), Add SNIs and a new
   * SNI list. The settings are one quiet line under the views until they move
   * to Settings.
   *
   * Props:
   *   current: 'snis' | 'lists'
   *   line: string    the muted line under the title
   */
  import Plus from '@lucide/svelte/icons/plus';
  import Search from '@lucide/svelte/icons/search';
  import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import Link from '@client/components/Link.svelte';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { cn } from '@client/lib/utils';
  import CountBadge from '../../servers/ui/CountBadge.svelte';
  import PageHeader from '../../servers/ui/PageHeader.svelte';
  import { edgesPaths } from '../lib/routes';
  import AddSniListDialog from './AddSniListDialog.svelte';
  import AddSnisDialog from './AddSnisDialog.svelte';
  import FindMoreDialog from './FindMoreDialog.svelte';
  import SniSettingsSheet from './SniSettingsSheet.svelte';
  import { snisReader } from './lib/snisReader.svelte';

  let { current, line }: { current: 'snis' | 'lists'; line: string } = $props();

  const read = snisReader();
  let lists = $derived(
    (read.families.data?.families ?? []).map((f) => ({
      slug: f.slug,
      label: f.label,
      cover: `${f.target.address}:${f.target.port}`,
    })),
  );
  let problems = $derived(read.problems.length);

  const find = searchParam('find');
  const settings = searchParam('settings');
  let addOpen = $state(false);
  let listOpen = $state(false);

  const VIEWS = [
    { id: 'snis', label: 'SNIs', href: edgesPaths.names() },
    { id: 'lists', label: 'SNI lists', href: edgesPaths.sniLists() },
  ] as const;
  const TITLE = { snis: 'SNIs', lists: 'SNI lists' } as const;
</script>

<PageHeader title={TITLE[current]} class="mb-4">
  {#snippet meta()}<span>{line}</span>{/snippet}
  {#snippet primary()}
    {#if current === 'lists'}
      <Button variant="outline" size="sm" onclick={() => (find.value = '1')}>
        <Search class="size-4" aria-hidden="true" />
        Find more SNIs
      </Button>
      <Button size="sm" onclick={() => (listOpen = true)}>
        <Plus class="size-4" aria-hidden="true" />
        SNI list
      </Button>
    {:else}
      <Button
        variant="outline"
        size="sm"
        disabled={lists.length === 0}
        onclick={() => (addOpen = true)}
      >
        <Plus class="size-4" aria-hidden="true" />
        Add SNIs
      </Button>
      <Button size="sm" onclick={() => (find.value = '1')}>
        <Search class="size-4" aria-hidden="true" />
        Find more SNIs
      </Button>
    {/if}
  {/snippet}
  {#snippet menu()}
    {#if current === 'lists'}
      <DropdownMenu.Item disabled={lists.length === 0} onSelect={() => (addOpen = true)}>
        Add SNIs
      </DropdownMenu.Item>
    {:else}
      <DropdownMenu.Item onSelect={() => (listOpen = true)}>New SNI list</DropdownMenu.Item>
    {/if}
    <DropdownMenu.Item onSelect={() => (settings.value = '1')}>SNI settings</DropdownMenu.Item>
  {/snippet}
</PageHeader>

<div class="mb-6 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
  <nav aria-label="SNIs" class="bg-muted/60 inline-flex rounded-lg p-1">
    {#each VIEWS as v (v.id)}
      <Link
        href={v.href}
        aria-current={current === v.id ? 'page' : undefined}
        class={cn(
          'focus-visible:ring-ring/50 inline-flex min-h-8 items-center gap-1.5 rounded-md px-3 text-sm outline-none focus-visible:ring-3',
          current === v.id
            ? 'bg-background text-foreground font-medium shadow-sm'
            : 'text-muted-foreground hover:text-foreground',
        )}
      >
        {v.label}
        {#if v.id === 'snis' && problems > 0}
          <CountBadge count={problems} tone="warn" label={`${problems} to look at`} />
        {:else if v.id === 'lists' && lists.length > 0}
          <CountBadge count={lists.length} label={`${lists.length} SNI lists`} />
        {/if}
      </Link>
    {/each}
  </nav>
  <button
    type="button"
    class="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 inline-flex items-center gap-1.5 rounded-sm text-xs outline-none focus-visible:ring-3"
    onclick={() => (settings.value = '1')}
  >
    <SlidersHorizontal class="size-3.5" aria-hidden="true" />
    Switches, checks from inside and limits are in
    <span class="text-primary underline underline-offset-4">SNI settings</span>
  </button>
</div>

<AddSnisDialog bind:open={addOpen} {lists} listsHref={edgesPaths.sniLists()} />
<AddSniListDialog bind:open={listOpen} />
<FindMoreDialog
  open={find.value === '1'}
  onClose={() => {
    setSearchParams({ find: null, list: null, network: null });
  }}
/>
<SniSettingsSheet open={settings.value === '1'} onClose={() => (settings.value = null)} />
