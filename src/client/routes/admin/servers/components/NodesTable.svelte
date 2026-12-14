<script lang="ts">
  /**
   * The Nodes table: one row per node of every backend and per origin added by
   * hand (rows from ../lib/nodesTable.ts, already sorted and filtered).
   *
   * The name and condition share the space left after optional columns.
   * The enclosing inventory sets the container width, including in technical view.
   *
   * A row opens the node: its name is the link, the rest of the row is a
   * shortcut (its own buttons keep their clicks).
   *
   * Props:
   *   rows: NodeRow[]
   *   technical: boolean                        the origin columns
   *   hidden?: NodeColumn[]                     columns the View menu hides
   *   showBackend: boolean                      more than one backend: name it on each row
   *   sort?: NodeSort, onSort?: (s) => void     the header buttons
   *   canAdopt: (row: NodeRow) => boolean       offer "Adopt" on a row without an enrolled node
   *   onAdopt: (row: NodeRow) => void
   *   onOpenRun: (runId: string) => void        a live (or stopped) fronting run's progress
   *   busySlug?: string | null                  an origin whose row action is in flight
   *   onProvision / onProbe                     the origin row actions
   */
  import ArrowUp from '@lucide/svelte/icons/arrow-up';
  import ArrowDown from '@lucide/svelte/icons/arrow-down';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import * as Table from '@client/components/ui/table';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import { router } from '@client/stores/router.svelte';
  import { splitLead } from '@client/lib/splitLead';
  import CheckBars from '../ui/CheckBars.svelte';
  import Chip from '../ui/Chip.svelte';
  import Flag from '../ui/Flag.svelte';
  import LoadMeter from '../ui/LoadMeter.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import OriginCells from '../../edges/overview/OriginCells.svelte';
  import OriginHeads from '../../edges/overview/OriginHeads.svelte';
  import type { OriginRow } from '../../edges/overview/derive';
  import {
    ROW_PILL,
    rowHref,
    waysIn,
    type NodeColumn,
    type NodeRow,
    type NodeSort,
  } from '../lib/nodesTable';
  import { countryLabel } from '../lib/words';

  interface Props {
    rows: NodeRow[];
    technical: boolean;
    hidden?: readonly NodeColumn[];
    showBackend: boolean;
    sort?: NodeSort;
    onSort?: (sort: NodeSort) => void;
    onOpenNode?: (href: string, key: string) => void;
    canAdopt: (row: NodeRow) => boolean;
    onAdopt: (row: NodeRow) => void;
    onOpenRun: (runId: string) => void;
    busySlug?: string | null;
    onProvision: (row: OriginRow) => void;
    onProbe: (row: OriginRow) => void;
  }
  let {
    rows,
    technical,
    hidden = [],
    showBackend,
    sort = 'worst',
    onSort,
    onOpenNode = (href) => router.navigate(href),
    canAdopt,
    onAdopt,
    onOpenRun,
    busySlug = null,
    onProvision,
    onProbe,
  }: Props = $props();

  const shown = (c: NodeColumn) => !hidden.includes(c);

  const checks = $derived(shown('checks') && rows.some((r) => r.bars));
  const modes = $derived(shown('modes') && rows.some((r) => r.modes.length));
  const load = $derived(shown('load') && rows.some((r) => r.load !== null));
  const hasAdopt = $derived(rows.some((r) => r.adoptable && canAdopt(r)));

  // The whole row is a shortcut to the node; its controls keep their own clicks.
  function openRow(e: MouseEvent, href: string | null, key: string) {
    if (!href) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest('a,button,[role="menuitem"],[data-slot="dropdown-menu-trigger"]')) return;
    onOpenNode(href, key);
  }

  const HEAD = 'text-muted-foreground text-[11.5px] font-semibold tracking-[0.04em] uppercase';
  const SORT_BTN =
    'hover:text-foreground focus-visible:ring-ring/50 -mx-1 inline-flex items-center gap-1 rounded-sm px-1 uppercase outline-none focus-visible:ring-3';
</script>

{#snippet sortHead(label: string, key: NodeSort, extra = '')}
  <Table.Head
    class={cn(HEAD, extra)}
    aria-sort={sort === key ? (key === 'name' ? 'ascending' : 'descending') : undefined}
  >
    {#if technical && key === 'name'}
      <span class="technical-label">Node and status</span>
    {/if}
    {#if onSort}
      <button type="button" class={SORT_BTN} onclick={() => onSort(key)}>
        {label}
        {#if sort === key}
          {#if key === 'name'}<ArrowUp class="size-3" aria-hidden="true" />{:else}<ArrowDown
              class="size-3"
              aria-hidden="true"
            />{/if}
        {/if}
      </button>
    {:else}
      {label}
    {/if}
  </Table.Head>
{/snippet}

<Table.Root
  data-slot="nodes-table"
  class={cn('node-list', technical ? 'technical' : 'table-fixed')}
>
  <Table.Header>
    <Table.Row class="bg-muted/30 hover:bg-transparent">
      {@render sortHead('Node', 'name', 'node-heading ps-3')}
      {@render sortHead('Status', 'worst', 'node-condition')}
      {#if checks}
        <Table.Head class={cn(HEAD, 'node-checks w-[13rem]')}>Checks, 24 h</Table.Head>
      {/if}
      {#if shown('online')}{@render sortHead(
          'Online',
          'online',
          'node-online w-[5.25rem] text-end',
        )}{/if}
      {#if load}<Table.Head class={cn(HEAD, 'node-load w-16')}>Load</Table.Head>{/if}
      {#if modes}<Table.Head class={cn(HEAD, 'node-modes w-28')}>Modes</Table.Head>{/if}
      {#if shown('ways')}<Table.Head class={cn(HEAD, 'node-ways w-28')}>Ways in</Table.Head>{/if}
      <Table.Head class={cn('node-action', hasAdopt ? 'w-24' : 'w-8')}>
        <span class="sr-only">Node actions</span>
      </Table.Head>
      {#if technical}<OriginHeads />{/if}
    </Table.Row>
  </Table.Header>
  <Table.Body>
    {#each rows as row (row.key)}
      {@const href = rowHref(row)}
      {@const sentence = splitLead(row.sentence)}
      {@const pill = ROW_PILL[row.dot]}
      {@const ways = waysIn(row)}
      {@const place = [
        countryLabel(row.countryCode),
        row.machine,
        showBackend ? (row.backend?.name ?? 'Added by hand') : row.byHand ? 'Added by hand' : null,
      ].filter(Boolean)}
      <Table.Row
        class={href ? 'cursor-pointer focus-within:bg-primary/5' : undefined}
        id={`node-row-${row.key}`}
        onclick={(e) => openRow(e, href, row.key)}
        data-dot={row.dot}
      >
        <Table.Cell class="node-name py-2.5 ps-3">
          <div class="flex items-center gap-2.5">
            <!-- No country draws an empty space of the same size: names stay in line. -->
            <Flag code={row.countryCode} size="md" decorative class="shrink-0" />
            <div class="min-w-0">
              {#if href}
                <Link
                  {href}
                  onclick={(event) => {
                    if (
                      event.defaultPrevented ||
                      event.button !== 0 ||
                      event.metaKey ||
                      event.ctrlKey ||
                      event.shiftKey ||
                      event.altKey
                    )
                      return;
                    event.preventDefault();
                    onOpenNode(href, row.key);
                  }}
                  class="focus-visible:ring-ring/50 rounded-sm font-mono text-[13.5px] font-semibold [overflow-wrap:anywhere] underline-offset-4 outline-none hover:underline focus-visible:ring-3"
                >
                  <bdi>{row.name}</bdi>
                </Link>
              {:else}
                <span class="font-mono text-[13.5px] font-semibold [overflow-wrap:anywhere]">
                  <bdi>{row.name}</bdi>
                </span>
              {/if}
              {#if place.length > 0}
                <div class="text-muted-foreground text-xs [overflow-wrap:anywhere]">
                  {place.join(' · ')}
                </div>
              {/if}
            </div>
          </div>
        </Table.Cell>
        <Table.Cell class="node-status py-2.5 text-sm">
          <StatusPill
            kind={pill.kind}
            label={row.guidance?.label ?? row.hint?.label ?? pill.label}
            class="h-auto min-h-6 rounded-md whitespace-normal [overflow-wrap:anywhere] [&>span:last-child]:whitespace-normal"
            title={row.sentence || undefined}
          />
          {@const next = row.guidance?.fix ?? row.hint?.next ?? sentence.lead}
          {#if row.dot !== 'green' && next}
            <span
              class="text-muted-foreground mt-1 block text-[13px] leading-snug [overflow-wrap:anywhere]"
              title={sentence.rest ? row.sentence : undefined}
            >
              {next}
            </span>
          {/if}
          {#if row.runId}
            <Button size="sm" variant="outline" class="mt-1" onclick={() => onOpenRun(row.runId!)}>
              Show progress
            </Button>
          {/if}
        </Table.Cell>
        {#if checks}
          <Table.Cell class="node-checks py-2.5">
            {#if row.bars}<CheckBars states={row.bars} height={16} />{/if}
          </Table.Cell>
        {/if}
        {#if shown('online')}
          <Table.Cell
            class="node-online py-2.5 [overflow-wrap:anywhere] text-end font-mono text-[13px] tabular-nums"
          >
            {#if row.usersOnline !== null}{row.usersOnline.toLocaleString('en-US')}<span
                class="mobile-online font-sans text-xs text-muted-foreground"
              >
                online
              </span>{/if}
          </Table.Cell>
        {/if}
        {#if load}
          <Table.Cell class="node-load py-2.5">
            {#if row.load !== null}<LoadMeter fraction={row.load} />{/if}
          </Table.Cell>
        {/if}
        {#if modes}
          <Table.Cell
            class="node-modes text-muted-foreground py-2.5 text-[13px] [overflow-wrap:anywhere]"
          >
            {row.modes.join(', ')}
          </Table.Cell>
        {/if}
        {#if shown('ways')}
          <Table.Cell class="node-ways py-2.5" title={ways.title}>
            <Chip
              label={ways.label}
              tone={ways.tone}
              class="h-auto min-h-5 max-w-full whitespace-normal [overflow-wrap:anywhere]"
            />
          </Table.Cell>
        {/if}
        <Table.Cell class="node-action text-muted-foreground py-2.5 ps-0">
          <div class="flex items-center justify-end gap-1">
            {#if row.adoptable && canAdopt(row)}
              <Button
                size="sm"
                variant="ghost"
                class="text-muted-foreground px-1.5 text-xs"
                aria-label={`Adopt ${row.name} as an enrolled node`}
                title="Adopt as an enrolled node"
                onclick={() => onAdopt(row)}
              >
                Adopt <span class="sr-only">as an enrolled node</span>
              </Button>
            {/if}

            {#if href}<ChevronRight class="size-4 rtl:rotate-180" aria-hidden="true" />{/if}
          </div>
        </Table.Cell>
        {#if technical}
          <OriginCells
            row={row.origin}
            status={row.status}
            busy={!!row.origin && busySlug === row.origin.relay.slug}
            {onProvision}
            {onProbe}
          />
        {/if}
      </Table.Row>
    {/each}
  </Table.Body>
</Table.Root>

<style>
  .mobile-online,
  .technical-label {
    display: none;
  }
  /* A full set of 48 bars needs 190px. Remove the widest optional
     columns first and keep at least 12rem each for Node and Status. */
  @container nodes (width < 65rem) {
    :global(.node-list .node-checks) {
      display: none;
    }
  }
  @container nodes (width < 54rem) {
    :global(.node-list .node-modes) {
      display: none;
    }
  }
  @container nodes (width < 47rem) {
    :global(.node-list .node-load) {
      display: none;
    }
  }
  @container nodes (width < 42rem) {
    :global(.node-list .node-ways) {
      display: none;
    }
  }
  /* Technical columns scroll within the table. Constrain long names and
     notes so they cannot push the rest of the inventory out of reach. */
  :global(.node-list.technical :is(.node-name, .node-status)) {
    min-width: 14rem;
    max-width: 18rem;
  }
  :global(.node-list.technical .node-modes) {
    min-width: 7rem;
    max-width: 10rem;
  }
  :global(.node-list.technical .node-checks) {
    min-width: 13rem;
  }
  :global(.node-list.technical .node-ways) {
    min-width: 7rem;
  }
  :global(.node-list.technical .node-action ~ td) {
    white-space: nowrap;
  }
  @container nodes (width < 36rem) {
    .mobile-online {
      display: block;
    }
    :global(.node-list),
    :global(.node-list tbody) {
      display: block;
    }
    :global(.node-list thead) {
      display: none;
    }
    :global(.node-list tbody tr) {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      align-items: center;
      padding: 12px;
      gap: 6px 8px;
    }
    :global(.node-list tbody tr :is(.node-name, .node-online, .node-status, .node-action)) {
      min-width: 0;
      max-width: none;
      padding: 0;
    }
    :global(.node-list .node-name) {
      grid-area: 1/1;
    }
    :global(.node-list .node-name a) {
      display: inline-flex;
      align-items: center;
      min-height: 44px;
      padding-block: 10px;
      margin-block: -10px;
      max-width: 100%;
    }
    :global(.node-list .node-online) {
      grid-area: 1/2;
    }
    :global(.node-list .node-status) {
      grid-area: 2/1/3/3;
    }
    :global(.node-list tr:has(.node-action button) .node-status) {
      grid-column-end: 2;
    }
    :global(.node-list .node-action) {
      grid-area: 2/2;
    }
    :global(.node-list .node-action svg) {
      display: none;
    }

    /* Keep the same first screen of information when columns are added.
       The origin headers and cells use identical tracks to the right. */
    :global(.node-list.technical thead) {
      display: block;
    }
    :global(.node-list.technical thead tr),
    :global(.node-list.technical tbody tr) {
      display: grid;
      width: max-content;
      grid-template-columns: calc(100cqi - 7.25rem) 5rem 12rem 8rem repeat(5, 10rem) 4rem;
      column-gap: 8px;
      padding-inline: 12px;
      align-items: center;
    }
    :global(.node-list.technical thead :is(.node-condition, .node-online, .node-action)),
    :global(.node-list.technical .node-heading button) {
      display: none;
    }
    .technical-label {
      display: inline;
    }
    :global(.node-list.technical .node-heading) {
      grid-column: span 2;
      padding: 0;
    }
    :global(.node-list.technical .node-heading),
    :global(.node-list.technical .node-action ~ th) {
      display: flex;
      align-items: center;
    }
    :global(.node-list.technical .node-action ~ td) {
      grid-row: 1/3;
      white-space: normal;
      overflow-wrap: anywhere;
    }
    :global(.node-list.technical td[colspan]) {
      max-width: 15rem;
      grid-column: 3/-1;
    }
  }
</style>
