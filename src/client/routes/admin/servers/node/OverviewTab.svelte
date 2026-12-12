<script lang="ts">
  /**
   * A node page's Overview: what the node says first (`notices`: quarantine,
   * a running replacement, a run's progress, a rename), pending decisions,
   * problems and ways in, then the supporting evidence in two columns.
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
    waysHref: string;
    transportsHref?: string;
    /** null: no Checks card (an origin added by hand: its checks are on the Checks tab). */
    checkRows: readonly CheckRow[] | null;
    countries: readonly string[];
    checksHref: string;
    stats: readonly StatModel[];
    line: readonly number[];
    /** null: no card (an origin added by hand serves no mode of its own). */
    modes: readonly ModeServed[] | null;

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
    waysHref,
    transportsHref,
    checkRows,
    countries,
    checksHref,
    stats,
    line,
    modes,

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
  const edgeFirst = $derived(edgeItems[0]?.severity === 'critical' || !problems.length);
  const spark = $derived(sparkPath(line));
  const anyChecks = $derived(
    (checkRows ?? []).some((r) => r.app || Object.values(r.countries).some(Boolean)),
  );
</script>

<div class="space-y-4" data-testid="node-overview">
  {#if notices}{@render notices()}{/if}

  {#if lifecycle}{@render lifecycle()}{/if}

  {#if count}
    <Card
      class="bg-popover"
      label="Action needed"
      icon={CircleAlert}
      count={count > 0 ? count : null}
      countTone={worst === 'critical' ? 'bad' : worst === 'warning' ? 'warn' : 'muted'}
    >
      <div class="divide-border/70 divide-y border-t" data-testid="action-needed">
        {#snippet attention()}
          {#if edgeItems.length}
            <AttentionList
              items={edgeItems}
              onAction={onAttention}
              layout="bare"
              openFirst={edgeFirst}
            />
          {/if}
        {/snippet}
        {#if edgeFirst}{@render attention()}{/if}
        {#each problems as p (p.key)}
          <ProblemRow
            severity={p.severity}
            title={p.title}
            fact={p.fact}
            flush
            href={transportsHref}
          />
        {/each}
        {#if !edgeFirst}{@render attention()}{/if}
      </div>
    </Card>
  {/if}

  <WaysStrip {cells} hrefOf={(cell) => (cell.key === 'exit' ? null : waysHref)} />

  <div class="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_300px]">
    {#if checkRows || stats.length || spark}
      <div class="flex min-w-0 flex-col gap-4">
        {#if checkRows}
          <Card class="bg-popover" label="Checks" icon={Radar}>
            {#snippet right()}
              <Link
                href={checksHref}
                class="text-primary inline-flex items-center hover:underline max-sm:min-h-11"
              >
                All checks →
              </Link>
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
            {/snippet}
          </Card>
        {/if}

        {#if stats.length > 0 || spark}
          <Card class="bg-popover" label="People and traffic" icon={TrendingUp}>
            {#snippet right()}24 hours{/snippet}
            {#if stats.length > 0}
              <StatTiles {stats} class="max-sm:grid-cols-2!" />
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
    {/if}
    <div
      class="flex min-w-0 flex-col gap-4"
      class:col-span-full={!checkRows && !stats.length && !spark}
    >
      {#if modes}
        <Card class="bg-popover" label="Modes it serves" icon={Layers}>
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
        </Card>
      {/if}

      {#if machine && machine.length > 0}
        <Card class="bg-popover" label="The machine" icon={Cpu}>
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
        <Card class="bg-popover" label="Recently" icon={History}>
          {@render recent()}
          {#snippet foot()}
            <Link
              href={activityHref}
              class="inline-flex items-center underline underline-offset-4 max-sm:min-h-11"
            >
              All activity
            </Link>
          {/snippet}
        </Card>
      {/if}
    </div>
  </div>
</div>
