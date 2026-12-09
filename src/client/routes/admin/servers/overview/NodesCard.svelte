<script lang="ts">
  /**
   * The Overview's Nodes card: the worst few nodes (fleetModel.ts `nodeLines`,
   * worst first), each with its flag, name and country, status pill, the last
   * 24 hours of checks, people online, load and how members reach it. A row
   * opens the node. "All N nodes" opens the Nodes tab; "+ Node" too (the Add a
   * node dialog lives there).
   *
   * A table on a wide screen, a list of rows on a phone.
   *
   * Props:
   *   lines: NodeLine[]       every node, worst first
   *   total?: number          the count shown (fleetModel.ts `fleetNodeCounts`, the hero's
   *                           count too); defaults to the number of lines
   *   max?: number            rows shown (default 5)
   *   loading?: boolean
   *   onFront?: () => void    shows "Front a node" (opens the protect sheet)
   */
  import Server from '@lucide/svelte/icons/server';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Plus from '@lucide/svelte/icons/plus';
  import Link from '@client/components/Link.svelte';
  import { Button, buttonVariants } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { cn } from '@client/lib/utils';
  import Card from '../ui/Card.svelte';
  import CheckBars from '../ui/CheckBars.svelte';
  import Chip from '../ui/Chip.svelte';
  import EmptyState from '../ui/EmptyState.svelte';
  import Flag from '../ui/Flag.svelte';
  import LoadMeter from '../ui/LoadMeter.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import { serversPaths } from '../lib/routes';
  import type { NodeLine } from './fleetModel';

  interface Props {
    lines: readonly NodeLine[];
    total?: number;
    max?: number;
    loading?: boolean;
    onFront?: () => void;
  }
  let { lines, total, max = 5, loading = false, onFront }: Props = $props();

  const shown = $derived(lines.slice(0, max));
  const count = $derived(total ?? lines.length);
  const STRETCH =
    "focus-visible:ring-ring/50 rounded-sm outline-none after:absolute after:inset-0 after:content-[''] focus-visible:ring-3";
</script>

{#snippet right()}
  <span class="hidden lg:inline">checks from members' side, 24 h</span>
  {#if onFront}
    <Button variant="ghost" size="sm" class="h-7 px-2.5" onclick={onFront}>Front a node</Button>
  {/if}
  <Link
    href={serversPaths.nodes()}
    class={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'h-7 px-2.5')}
  >
    <Plus aria-hidden="true" />
    Node
  </Link>
{/snippet}

{#snippet foot()}
  <div class="text-center">
    <Link
      href={serversPaths.nodes()}
      class="text-primary underline-offset-4 hover:underline focus-visible:underline"
    >
      All {count.toLocaleString('en')} nodes
    </Link>
  </div>
{/snippet}

<Card
  label="Nodes"
  icon={Server}
  count={loading ? null : count}
  {right}
  foot={lines.length > max ? foot : undefined}
>
  {#if loading}
    <div class="space-y-2 border-t px-4 py-3 sm:px-[18px]">
      <Skeleton class="h-5 w-full" />
      <Skeleton class="h-5 w-4/5" />
    </div>
  {:else if lines.length === 0}
    <EmptyState
      class="border-border/70 rounded-none border-x-0 border-b-0 border-solid py-7"
      title="No nodes yet"
      body="Add a node on a backend and members can connect to it."
      action={{ label: 'Open Nodes', href: serversPaths.nodes() }}
    />
  {:else}
    <!-- Wide: a table; each row's name is a link that covers the row. -->
    <table class="hidden w-full border-collapse text-[13.5px] md:table">
      <thead>
        <tr class="text-muted-foreground border-t text-start text-[11.5px] font-semibold">
          <th class="px-3 py-2 ps-[18px] text-start font-semibold">Node</th>
          <th class="px-3 py-2 text-start font-semibold">Status</th>
          <th class="w-[26%] px-3 py-2 text-start font-semibold">Checks</th>
          <th class="px-3 py-2 text-end font-semibold">Online</th>
          <th class="px-3 py-2 text-start font-semibold">Load</th>
          <th class="px-3 py-2 text-start font-semibold">Ways in</th>
          <th class="w-8 pe-[18px]"><span class="sr-only">Open</span></th>
        </tr>
      </thead>
      <tbody>
        {#each shown as l (l.key)}
          <tr class="hover:bg-accent/60 relative border-t">
            <td class="px-3 py-2.5 ps-[18px]">
              <div class="flex min-w-0 items-center gap-2.5">
                <Flag code={l.countryCode} size="md" decorative />
                {#if l.href}
                  <Link href={l.href} class={cn('truncate font-mono font-semibold', STRETCH)}>
                    {l.name}
                  </Link>
                {:else}
                  <b class="truncate font-mono font-semibold">{l.name}</b>
                {/if}
                {#if l.place}<span class="text-muted-foreground truncate">{l.place}</span>{/if}
              </div>
            </td>
            <td class="px-3 py-2.5">
              <StatusPill kind={l.pill.kind} label={l.pill.label} title={l.sentence || undefined} />
            </td>
            <td class="px-3 py-2.5">
              {#if l.bars}<CheckBars states={l.bars} height={16} />{:else}<span
                  class="text-muted-foreground text-xs"
                >
                  No checks yet
                </span>{/if}
            </td>
            <td class="px-3 py-2.5 text-end tabular-nums">
              {l.online === null ? '' : l.online.toLocaleString('en')}
            </td>
            <td class="px-3 py-2.5"><LoadMeter fraction={l.load} /></td>
            <td class="px-3 py-2.5">
              <Chip label={l.waysIn.label} tone={l.waysIn.tone} />
            </td>
            <td class="text-muted-foreground pe-[18px]">
              {#if l.href}<ChevronRight class="size-4 rtl:rotate-180" aria-hidden="true" />{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    <!-- Phone: one row per node. -->
    <ul class="md:hidden">
      {#each shown as l (l.key)}
        <li class="hover:bg-accent/60 relative border-t px-4 py-3">
          <div class="flex min-w-0 items-center gap-2">
            <Flag code={l.countryCode} size="md" decorative />
            {#if l.href}
              <Link href={l.href} class={cn('truncate font-mono font-semibold', STRETCH)}>
                {l.name}
              </Link>
            {:else}
              <b class="truncate font-mono font-semibold">{l.name}</b>
            {/if}
            <StatusPill
              kind={l.pill.kind}
              label={l.pill.label}
              title={l.sentence || undefined}
              class="ms-auto shrink-0"
            />
          </div>
          <div
            class="text-muted-foreground mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs"
          >
            {#if l.place}<span>{l.place}</span>{/if}
            {#if l.online !== null}<span>{l.online.toLocaleString('en')} online</span>{/if}
            <LoadMeter fraction={l.load} />
            <Chip label={l.waysIn.label} tone={l.waysIn.tone} />
          </div>
          {#if l.bars}<CheckBars states={l.bars} height={14} class="mt-2" />{/if}
        </li>
      {/each}
    </ul>
  {/if}
</Card>
