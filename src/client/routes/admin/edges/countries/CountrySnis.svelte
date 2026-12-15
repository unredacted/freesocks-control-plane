<script lang="ts">
  /**
   * One row per SNI, read only. Its country scope and evidence on each node
   * open together; every row links to the SNI on the SNIs page
   * (`/admin/servers/snis?country=CC&sni=…`), where its marks, its place in the
   * order and every other action are. The word per row is the SNIs page's
   * (../lib/sniStatus.ts).
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Globe from '@lucide/svelte/icons/globe';
  import Search from '@lucide/svelte/icons/search';
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import type { CountryViewResponse } from '@shared/contracts/edges';
  import PagedRows from '../../servers/ui/PagedRows.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { edgesPaths } from '../lib/routes';
  import CountrySniDetails from './CountrySniDetails.svelte';
  import { countrySniRows, nodeTitle } from './countrySniRows';
  import { sniCardTitle, sniScopeBadge } from './sniWords';
  import { namePoolLines } from './words';

  let { view }: { view: CountryViewResponse } = $props();

  let selected = $state('');
  let search = $state('');
  let status = $state('');
  let open = $state('');
  const nodes = $derived(view.origins.filter((o) => o.listeners.some((l) => l.names.length)));
  const node = $derived(nodes.find((o) => o.relayId === selected));
  const rows = $derived(countrySniRows(view, node?.relayId));
  const query = $derived(search.trim().toLowerCase());
  const matches = $derived(
    rows.filter((row) => {
      if (status === 'review' ? !row.review : status && row.kind !== status) return false;
      return (
        !query ||
        [row.name, row.source.family, row.source.familyLabel].some((value) =>
          value?.toLowerCase().includes(query),
        )
      );
    }),
  );
  const pool = $derived(view.listed?.nameChecksRun ? namePoolLines(view.namePool) : []);
  const CONTROL =
    'border-input bg-background min-h-11 min-w-0 rounded-md border px-2 text-sm sm:min-h-9';

  function resetPage() {
    open = '';
  }
</script>

<Card
  label={sniCardTitle(view.country)}
  icon={Globe}
  count={matches.length}
  class="text-sm [overflow-wrap:anywhere]"
>
  {#snippet right()}
    <Link
      href={edgesPaths.names({ country: view.country })}
      class="text-primary inline-flex min-h-9 items-center font-medium hover:underline"
    >
      Edit order →
    </Link>
  {/snippet}

  {#if rows.length}
    <div class="flex flex-wrap items-center gap-2 border-t px-4 py-2.5 sm:px-[18px]">
      <label class="relative min-w-0 grow basis-full sm:basis-52">
        <Search
          class="text-muted-foreground pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2"
          aria-hidden="true"
        />
        <input
          type="search"
          aria-label="Search by SNI or list"
          placeholder="Search by SNI or list"
          class={`${CONTROL} w-full ps-9`}
          bind:value={search}
          oninput={resetPage}
        />
      </label>
      {#if nodes.length}
        <select
          aria-label="Filter by node"
          class={`${CONTROL} max-w-full flex-1 sm:max-w-72`}
          value={node?.relayId ?? ''}
          onchange={(e) => {
            selected = e.currentTarget.value;
            resetPage();
          }}
        >
          <option value="">All nodes ({nodes.length})</option>
          {#each nodes as option (option.relayId)}
            <option value={option.relayId}>{nodeTitle(option)}</option>
          {/each}
        </select>
      {/if}
      <select
        aria-label="Filter by SNI status"
        class={CONTROL}
        bind:value={status}
        onchange={resetPage}
      >
        <option value="">All statuses</option>
        <option value="bad">Blocked</option>
        <option value="review">Needs review</option>
        <option value="ok">Works</option>
        <option value="muted">Not known</option>
      </select>
    </div>
    <p class="text-muted-foreground border-t px-4 py-2 text-[13px] sm:px-[18px]">
      Read only. Open an SNI to change its marks or its place in the order.
    </p>
    {#if pool.length}
      <details class="border-t px-4 py-2 text-[13px] sm:px-[18px]">
        <summary class="text-warning cursor-pointer">Limited probe coverage</summary>
        {#each pool as line (line)}<p class="mt-1">{line}</p>{/each}
      </details>
    {/if}

    {#key JSON.stringify([query, node?.relayId, status])}
      <PagedRows rows={matches} label="SNIs">
        {#snippet children(page)}
          <ul class="divide-border/70 divide-y" aria-label="SNIs">
            {#each page as row (row.name)}
              {@const expanded = open === row.name}
              {@const scope = row.summary && sniScopeBadge(row.summary, view.country)}
              <li class="flex flex-wrap items-stretch first:border-t">
                <button
                  type="button"
                  class="hover:bg-accent/30 focus-visible:ring-ring/50 grid min-h-11 min-w-0 flex-1 grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-x-3 gap-y-1 py-2 ps-4 pe-2 text-start outline-none focus-visible:ring-2 focus-visible:ring-inset sm:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_9rem_auto] sm:ps-[18px]"
                  class:bg-accent={expanded}
                  aria-expanded={expanded}
                  onclick={() => (open = expanded ? '' : row.name)}
                >
                  <span class="min-w-0">
                    <span class="font-mono text-[13px]">{row.name}</span>
                    <span class="text-muted-foreground flex flex-wrap gap-x-2 text-xs">
                      <span class="sm:hidden">
                        {row.source.familyLabel ?? row.source.family ?? ''}
                      </span>
                      {#if row.coverFailed}<span class="text-warning">
                          Cover check failed
                        </span>{/if}
                      {#if row.draining}Draining{/if}
                      {#if scope}{scope}{/if}
                      {#if row.mixed}<span class="text-warning">Differs by transport</span>{/if}
                      {#if row.summary?.preferred}
                        <span class:text-warning={!!row.summary.preferDoubt}>
                          {row.summary.preferDoubt ? 'Review preference' : 'Preferred'}
                        </span>
                      {/if}
                    </span>
                  </span>
                  <span class="text-muted-foreground hidden text-[13px] sm:block">
                    {row.source.familyLabel ?? row.source.family ?? 'No list'}
                  </span>
                  <StatusPill kind={row.kind} label={row.label} class="justify-self-end" />
                  <ChevronDown
                    class={`text-muted-foreground size-4 transition-transform ${expanded ? 'rotate-180' : ''}`}
                    aria-hidden="true"
                  />
                </button>
                <Link
                  href={edgesPaths.names({ country: view.country, sni: row.name })}
                  aria-label={`${row.review ? 'Review' : 'Open'} ${row.name} on SNIs`}
                  class={`hover:bg-accent/30 focus-visible:ring-ring/50 inline-flex min-h-11 w-16 shrink-0 items-center justify-center text-[13px] font-medium outline-none hover:underline focus-visible:ring-2 focus-visible:ring-inset ${row.review ? 'text-warning' : 'text-primary'}`}
                >
                  {row.review ? 'Review' : 'Open'}
                </Link>
                {#if expanded}
                  <div class="basis-full">
                    <CountrySniDetails {row} code={view.country} now={view.generatedAt} />
                  </div>
                {/if}
              </li>
            {:else}
              <li class="text-muted-foreground border-t px-4 py-5 text-center">
                No matching SNIs.
                <Button
                  variant="link"
                  size="sm"
                  onclick={() => {
                    selected = search = status = '';
                    resetPage();
                  }}
                >
                  Clear filters
                </Button>
              </li>
            {/each}
          </ul>
        {/snippet}
      </PagedRows>
    {/key}
  {:else}
    <p class="text-muted-foreground border-t px-4 py-6 text-center">No node uses an SNI here.</p>
  {/if}
</Card>
