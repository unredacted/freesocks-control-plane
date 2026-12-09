<script lang="ts">
  /**
   * A node page's Overview: what the node says first (`notices`: quarantine,
   * a running replacement, a run's progress, a rename), the ways-in strip,
   * then two columns. Left: Action needed (the node's own rows and the edge
   * attention items of its origin, opened on the worst, each with its real
   * button; the enrolled node's lifecycle cards under it), Checks (each
   * transport's 24 h bars, the app check, each country), People and traffic.
   * Right: Modes it serves, The machine, Recently.
   *
   * Every card is built from lib/nodeOverview.ts; a line whose number the
   * server did not send is left out, and a card with nothing left is not drawn.
   *
   * Props: see Props. `lifecycle` and `notices` are the page's (they need its
   * URL handlers); `recent` draws the Recently card's rows (the origin's timeline).
   */
  import type { Snippet } from 'svelte';
  import CircleAlert from '@lucide/svelte/icons/circle-alert';
  import Radar from '@lucide/svelte/icons/radar';
  import TrendingUp from '@lucide/svelte/icons/trending-up';
  import Layers from '@lucide/svelte/icons/layers';
  import Cpu from '@lucide/svelte/icons/cpu';
  import History from '@lucide/svelte/icons/history';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import AttentionList from '../../edges/components/AttentionList.svelte';
  import type { AttentionItem } from '../../edges/lib/attention';
  import Card from '../ui/Card.svelte';
  import KvRow from '../ui/KvRow.svelte';
  import ProblemRow from '../ui/ProblemRow.svelte';
  import StatTiles from '../ui/StatTiles.svelte';
  import { loadLevel } from '../ui/parts';
  import { CHECK_NOTE, NODE_PAGE_EMPTY } from '../lib/nodePageWords';
  import {
    sparkPath,
    type CheckRow,
    type MachineRow,
    type ModeServed,
    type NodeProblem,
    type StatModel,
    type WayCell,
  } from '../lib/nodeOverview';
  import WaysStrip from './WaysStrip.svelte';
  import ChecksTable from './ChecksTable.svelte';

  interface Props {
    notices?: Snippet;
    lifecycle?: Snippet;
    cells: readonly WayCell[];
    problems: readonly NodeProblem[];
    edgeItems: AttentionItem[];
    onAttention?: (item: AttentionItem) => void | Promise<unknown>;
    edgeError?: boolean;
    onCheckNow?: () => void;
    checking?: boolean;
    /** null: no Checks card (an origin added by hand: its checks are on the Checks tab). */
    checkRows: readonly CheckRow[] | null;
    countries: readonly string[];
    checksHref: string;
    stats: readonly StatModel[];
    line: readonly number[];
    /** null: no card (an origin added by hand serves no mode of its own). */
    modes: readonly ModeServed[] | null;
    modeWarning?: string | null;
    /** null: no card. */
    machine: readonly MachineRow[] | null;
    /** The Recently card's rows; none: no card (nothing fronts the node). */
    recent?: Snippet;
    activityHref: string;
  }
  let {
    notices,
    lifecycle,
    cells,
    problems,
    edgeItems,
    onAttention,
    edgeError = false,
    onCheckNow,
    checking = false,
    checkRows,
    countries,
    checksHref,
    stats,
    line,
    modes,
    modeWarning = null,
    machine,
    recent,
    activityHref,
  }: Props = $props();

  const count = $derived(problems.length + edgeItems.length);
  const worst = $derived(
    [...problems.map((p) => p.severity), ...edgeItems.map((i) => i.severity)].reduce<
      'critical' | 'warning' | 'info' | null
    >(
      (w, s) =>
        w === 'critical' || s === 'critical'
          ? 'critical'
          : w === 'warning' || s === 'warning'
            ? 'warning'
            : 'info',
      null,
    ),
  );
  // The node's own worst row opens unless an edge item is worse.
  const edgeWorse = $derived(
    edgeItems.some((i) => i.severity === 'critical') &&
      !problems.some((p) => p.severity === 'critical'),
  );
  const spark = $derived(sparkPath(line));
  const anyChecks = $derived(
    (checkRows ?? []).some(
      (r) => r.bars.some((b) => b !== 'none') || r.app || Object.keys(r.countries).length,
    ),
  );
</script>

<div class="space-y-4" data-testid="node-overview">
  {#if notices}{@render notices()}{/if}

  <WaysStrip {cells} />

  <div class="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_300px]">
    <div class="flex min-w-0 flex-col gap-4">
      <Card
        label="Action needed"
        icon={CircleAlert}
        count={count > 0 ? count : null}
        countTone={worst === 'critical' ? 'bad' : worst === 'warning' ? 'warn' : 'muted'}
      >
        {#if count === 0 && !edgeError}
          <div class="border-border/70 flex items-center gap-3 border-t px-4 py-3.5 sm:px-[18px]">
            <span
              class="bg-success-soft text-success grid size-[38px] shrink-0 place-items-center rounded-full text-lg font-bold"
              aria-hidden="true"
            >
              ✓
            </span>
            <span class="text-sm">{NODE_PAGE_EMPTY.calm}</span>
          </div>
        {:else}
          <div class="divide-border/70 divide-y border-t" data-testid="action-needed">
            {#each problems as p, i (p.key)}
              <div>
                <ProblemRow
                  severity={p.severity}
                  title={p.title}
                  fact={p.fact}
                  flush
                  open={i === 0 && !edgeWorse}
                >
                  {#snippet body()}
                    <p class="m-0 mb-2.5">{p.fact}</p>
                    {#if onCheckNow && p.key === 'status'}
                      <Button size="sm" variant="outline" disabled={checking} onclick={onCheckNow}>
                        {checking ? 'Checking…' : 'Check now'}
                      </Button>
                    {/if}
                  {/snippet}
                </ProblemRow>
              </div>
            {/each}
            {#if edgeItems.length > 0}
              <AttentionList
                items={edgeItems}
                onAction={onAttention}
                layout="bare"
                openFirst={edgeWorse || problems.length === 0}
              />
            {/if}
            {#if edgeError}
              <p class="text-muted-foreground m-0 px-4 py-3 text-sm sm:px-[18px]">
                The address problems could not be read. Reload to try again.
              </p>
            {/if}
          </div>
        {/if}
      </Card>

      {#if lifecycle}{@render lifecycle()}{/if}

      {#if checkRows}
        <Card label="Checks" icon={Radar}>
          {#snippet right()}
            {#if onCheckNow}
              <Button
                size="sm"
                variant="outline"
                class="h-7"
                disabled={checking}
                onclick={onCheckNow}
              >
                {checking ? 'Checking…' : 'Check now'}
              </Button>
            {/if}
          {/snippet}
          {#if !anyChecks}
            <p
              class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]"
            >
              {NODE_PAGE_EMPTY.noChecks}
            </p>
          {:else}
            <ChecksTable rows={checkRows} {countries} />
          {/if}
          {#snippet foot()}
            {CHECK_NOTE}
            <Link href={checksHref} class="ms-1 underline underline-offset-4">Every check</Link>
          {/snippet}
        </Card>
      {/if}

      {#if stats.length > 0 || spark}
        <Card label="People and traffic" icon={TrendingUp}>
          {#snippet right()}24 hours{/snippet}
          {#if stats.length > 0}
            <StatTiles {stats} class="max-sm:grid-cols-1!" />
          {/if}
          {#if spark}
            <div class="px-0 pb-3">
              <svg
                viewBox="0 0 600 46"
                preserveAspectRatio="none"
                class="block h-[46px] w-full"
                role="img"
                aria-label={`People online over the last 24 hours, at most ${Math.max(...line)}`}
              >
                <path d={spark.area} class="fill-primary/15" />
                <path
                  d={spark.line}
                  fill="none"
                  class="stroke-primary"
                  stroke-width="2"
                  vector-effect="non-scaling-stroke"
                />
              </svg>
              <div
                class="text-muted-foreground/80 mt-1 flex justify-between px-4 font-mono text-[11px] sm:px-[18px]"
                aria-hidden="true"
              >
                <span>24 h ago</span><span>12 h</span><span>now</span>
              </div>
            </div>
          {/if}
        </Card>
      {/if}
    </div>

    <div class="flex min-w-0 flex-col gap-4">
      {#if modes}
        <Card label="Modes it serves" icon={Layers}>
          {#if modes.length === 0}
            <p
              class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]"
            >
              {NODE_PAGE_EMPTY.noModes}
            </p>
          {/if}
          {#each modes as m (m.name)}
            <KvRow label={m.name} strong hint={m.hint} keyWidth="minmax(0,1fr)">
              {#snippet right()}
                {#if m.keys !== null}
                  <span class="font-mono text-[12.5px] whitespace-nowrap">
                    {m.keys.toLocaleString('en-US')}
                    {m.keys === 1 ? 'key' : 'keys'}
                  </span>
                {/if}
              {/snippet}
            </KvRow>
          {/each}
          {#if modeWarning}
            <p
              class="text-warning border-border/70 m-0 border-t px-4 py-2.5 text-[13px] sm:px-[18px]"
            >
              {modeWarning}
              <Link href="/admin/connection-modes" class="ms-1 underline underline-offset-4">
                Connection modes
              </Link>
            </p>
          {/if}
        </Card>
      {/if}

      {#if machine && machine.length > 0}
        <Card label="The machine" icon={Cpu}>
          {#each machine as row (row.key)}
            <KvRow label={row.label} keyWidth="84px">
              {#if row.fraction !== undefined}
                <span class="flex items-center gap-2.5">
                  <span
                    class="bg-muted h-1 min-w-12 flex-1 overflow-hidden rounded-full"
                    aria-hidden="true"
                  >
                    <span
                      class={cn(
                        'block h-full rounded-full',
                        loadLevel(row.fraction) === 3 ? 'bg-warning' : 'bg-primary',
                      )}
                      style:width={`${Math.round(row.fraction * 100)}%`}
                    ></span>
                  </span>
                </span>
                <span class="text-muted-foreground block text-xs">{row.value}</span>
              {:else}
                <span
                  class={row.key === 'xray' || row.key === 'machine'
                    ? 'font-mono text-[12.5px]'
                    : ''}
                >
                  {row.value}
                </span>
              {/if}
            </KvRow>
          {/each}
        </Card>
      {/if}

      {#if recent}
        <Card label="Recently" icon={History}>
          {@render recent()}
          {#snippet foot()}
            <Link href={activityHref} class="underline underline-offset-4">All activity</Link>
          {/snippet}
        </Card>
      {/if}
    </div>
  </div>
</div>
