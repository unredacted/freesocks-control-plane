<script lang="ts">
  /**
   * The Nodes table: one row per node of every backend and per origin added by
   * hand (rows from ../lib/nodesTable.ts, already sorted and filtered).
   *
   * Columns: Node (flag, the name in mono, then the place, the machine name and,
   * with more than one backend, the backend), Status (a StatusPill, and the
   * row's one sentence when it is not fine), Checks, 24 h (CheckBars), Online,
   * Load (LoadMeter), Modes, Ways in (a chip: "Fronted · 3" or "Direct"), and a
   * chevron. A number the server does not know leaves its cell empty. The
   * Columns menu hides any of the middle five (`hidden`); "Technical details"
   * adds the old All origins columns (../../edges/overview/OriginCells.svelte).
   * Node, Status and Online sort the table (`sort` / `onSort`).
   *
   * A row opens the node: its name is the link, the rest of the row is a
   * shortcut (its own buttons keep their clicks).
   *
   * Props:
   *   rows: NodeRow[]
   *   technical: boolean                        the origin columns
   *   hidden?: NodeColumn[]                     columns the Columns menu hides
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
    canAdopt,
    onAdopt,
    onOpenRun,
    busySlug = null,
    onProvision,
    onProbe,
  }: Props = $props();

  const shown = (c: NodeColumn) => !hidden.includes(c);

  // The whole row is a shortcut to the node; its controls keep their own clicks.
  function openRow(e: MouseEvent, href: string | null) {
    if (!href) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest('a,button,[role="menuitem"],[data-slot="dropdown-menu-trigger"]')) return;
    router.navigate(href);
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

<Table.Root data-slot="nodes-table" class={technical ? 'min-w-max' : 'node-list'}>
  <Table.Header>
    <Table.Row class="hover:bg-transparent">
      {@render sortHead('Node', 'name')}
      {@render sortHead('Status', 'worst')}
      {#if shown('checks')}
        <Table.Head class={cn(HEAD, 'hidden w-[22%] min-w-36 lg:table-cell')}>
          Checks, 24 h
        </Table.Head>
      {/if}
      {#if shown('online')}{@render sortHead('Online', 'online', 'text-end')}{/if}
      {#if shown('load')}<Table.Head class={cn(HEAD, 'hidden sm:table-cell')}>Load</Table.Head>{/if}
      {#if shown('modes')}<Table.Head class={cn(HEAD, 'hidden md:table-cell')}>
          Modes
        </Table.Head>{/if}
      {#if shown('ways')}<Table.Head class={cn(HEAD, 'hidden sm:table-cell')}>
          Ways in
        </Table.Head>{/if}
      <Table.Head class="w-6"><span class="sr-only">Node actions</span></Table.Head>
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
        class={href ? 'cursor-pointer' : undefined}
        onclick={(e) => openRow(e, href)}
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
                  class="focus-visible:ring-ring/50 rounded-sm font-mono text-[13.5px] font-medium [overflow-wrap:anywhere] underline-offset-4 outline-none hover:underline focus-visible:ring-3"
                >
                  {row.name}
                </Link>
              {:else}
                <span class="font-mono text-[13.5px] font-medium [overflow-wrap:anywhere]">
                  {row.name}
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
        <Table.Cell class="node-status min-w-36 py-2.5 text-sm">
          <StatusPill
            kind={pill.kind}
            label={row.guidance?.label ?? pill.label}
            title={row.sentence || undefined}
          />
          {#if row.dot !== 'green' && sentence.lead}
            <span
              class="text-muted-foreground mt-1 block max-w-64 text-xs [overflow-wrap:anywhere]"
              title={sentence.rest ? row.sentence : undefined}
            >
              {row.guidance?.fix ?? sentence.lead}
            </span>
          {/if}
          {#if row.runId}
            <Button size="sm" variant="outline" class="mt-1" onclick={() => onOpenRun(row.runId!)}>
              Show progress
            </Button>
          {/if}
        </Table.Cell>
        {#if shown('checks')}
          <Table.Cell class="hidden py-2.5 lg:table-cell">
            {#if row.bars}<CheckBars states={row.bars} height={16} />{/if}
          </Table.Cell>
        {/if}
        {#if shown('online')}
          <Table.Cell class="node-online py-2.5 text-end font-mono text-[13px] tabular-nums">
            {#if row.usersOnline !== null}{row.usersOnline.toLocaleString('en-US')}<span
                class="mobile-online font-sans text-xs text-muted-foreground"
              >
                online
              </span>{/if}
          </Table.Cell>
        {/if}
        {#if shown('load')}
          <Table.Cell class="hidden py-2.5 sm:table-cell">
            {#if row.load !== null}<LoadMeter fraction={row.load} />{/if}
          </Table.Cell>
        {/if}
        {#if shown('modes')}
          <Table.Cell
            class="text-muted-foreground hidden py-2.5 text-[13px] [overflow-wrap:anywhere] md:table-cell"
          >
            {row.modes.join(', ')}
          </Table.Cell>
        {/if}
        {#if shown('ways')}
          <Table.Cell class="node-ways hidden py-2.5 sm:table-cell" title={ways.title}>
            <Chip label={ways.label} tone={ways.tone} />
          </Table.Cell>
        {/if}
        <Table.Cell class="node-action text-muted-foreground w-6 py-2.5 ps-0">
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

            {#if href}<ChevronRight
                class="size-4 rtl:rotate-180 max-sm:hidden"
                aria-hidden="true"
              />{/if}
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
  .mobile-online {
    display: none;
  }
  /* Keep a single set of row links and sort controls. The technical table
     keeps its horizontal scroll area for cross-column comparisons. */
  @media (max-width: 39.99rem) {
    :global(.node-list) .mobile-online {
      display: inline;
      margin-inline-start: 4px;
    }
    :global(.node-list),
    :global(.node-list thead),
    :global(.node-list tbody) {
      display: block;
    }
    :global(.node-list thead tr) {
      display: flex;
      align-items: center;
      padding: 0 4px;
    }
    :global(.node-list th) {
      height: auto;
    }
    :global(.node-list th[aria-sort]) {
      color: var(--foreground);
    }
    :global(.node-list tbody tr) {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      align-items: center;
      padding: 10px 12px;
      gap: 4px 8px;
    }
    :global(.node-list td) {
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
      grid-area: 2/1/3/-1;
      padding-inline-end: 94px;
      align-self: start;
    }
    :global(.node-list .node-action) {
      grid-area: 2/2;
      align-self: end;
    }
    :global(.node-list .node-action:has(button)) {
      margin-top: 20px;
      margin-bottom: -8px;
    }
    :global(.node-list .node-ways) {
      display: block;
      grid-area: 2/2;
      align-self: start;
      text-align: end;
    }
  }
</style>
