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
  import TrendingUp from '@lucide/svelte/icons/trending-up';
  import Layers from '@lucide/svelte/icons/layers';
  import History from '@lucide/svelte/icons/history';

  import Link from '@client/components/Link.svelte';
  import AttentionList from '../../edges/components/AttentionList.svelte';
  import type { AttentionItem } from '../../edges/lib/attention';
  import Card from '../ui/Card.svelte';
  import KvRow from '../ui/KvRow.svelte';
  import {
    alertFor,
    observeAlerts,
    partitionAlerts,
    useAcknowledgments,
  } from '../lib/acknowledgments.svelte';
  import { edgeAlert, keyAlert } from '../lib/alerts';
  import Acknowledge from '../ui/Acknowledge.svelte';
  import Acknowledged from '../ui/Acknowledged.svelte';
  import ProblemRow from '../ui/ProblemRow.svelte';
  import StatTiles from '../ui/StatTiles.svelte';
  import { NODE_PAGE_EMPTY } from '../lib/nodePageWords';
  import {
    sparkPath,
    type CheckRow,
    type ModeServed,
    type NodeProblem,
    type StatModel,
    type WayCell,
  } from '../lib/nodeOverview';
  import WaysStrip from './WaysStrip.svelte';

  interface Props {
    notices?: Snippet;
    lifecycle?: Snippet;
    cells: readonly WayCell[];
    backend?: string;
    nodeUuid?: string;
    problems: readonly NodeProblem[];
    edgeItems: AttentionItem[];
    onAttention?: (item: AttentionItem) => void | Promise<unknown>;
    waysHref: string;
    transportsHref?: string;
    /** Where a problem with the machine itself is fixed (its address and port). */
    advancedHref?: string;
    /** null: no Checks card (an origin added by hand: its checks are on the Checks tab). */
    checkRows: readonly CheckRow[] | null;
    checksHref: string;
    stats: readonly StatModel[];
    line: readonly number[];
    /** null: no card (an origin added by hand serves no mode of its own). */
    modes: readonly ModeServed[] | null;

    /** The Recently card's rows; none: no card (nothing fronts the node). */
    recent?: Snippet;
    activityHref: string;
  }
  let {
    notices,
    lifecycle,
    cells,
    backend,
    nodeUuid,
    problems: allProblems,
    edgeItems: allEdgeItems,
    onAttention,
    waysHref,
    transportsHref,
    advancedHref,
    checkRows,
    checksHref,
    stats,
    line,
    modes,

    recent,
    activityHref,
  }: Props = $props();

  const prefs = useAcknowledgments();
  const source = $derived(`node:${backend}:${nodeUuid}`);
  function identify(p: NodeProblem) {
    // A backend key mismatch is the very same alert as in Overview and the drawer.
    return p.key.startsWith('key:')
      ? keyAlert(backend ?? '', p, p.fact)
      : alertFor(source, p, p.title, p.fact);
  }
  observeAlerts(
    () => source,
    () => allProblems.map(identify),
  );
  const own = $derived(partitionAlerts(allProblems, identify, prefs()));
  const edges = $derived(partitionAlerts(allEdgeItems, edgeAlert, prefs()));
  const edgeItems = $derived(edges.pending);
  const problems = $derived(own.pending);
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

  {#if allProblems.length || allEdgeItems.length}
    <Card
      class="bg-popover"
      label={count ? 'Action needed' : 'Alerts'}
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
              onNode
              acknowledge="full"
              openFirst={edgeFirst}
            />
          {/if}
        {/snippet}
        {#if edgeFirst}{@render attention()}{/if}
        {#each problems as p (p.key)}
          <div class="flex flex-wrap items-center">
            <div class="min-w-0 flex-1 basis-72">
              <ProblemRow
                severity={p.severity}
                title={p.title}
                fact={p.fact}
                flush
                href={p.tab === 'advanced' ? (advancedHref ?? transportsHref) : transportsHref}
              />
            </div>
            <div class="px-4 max-sm:ps-[58px]"><Acknowledge items={[identify(p)]} compact /></div>
          </div>
        {/each}
        {#if !edgeFirst}{@render attention()}{/if}
        <Acknowledged items={[...edges.acknowledged, ...own.acknowledged]} />
      </div>
    </Card>
  {/if}

  <WaysStrip
    cells={cells.filter((c) => c.key !== 'exit' && (modes || c.key !== 'direct'))}
    hrefOf={() => waysHref}
  />

  <div class="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_300px]">
    {#if checkRows || stats.length || spark}
      <div class="flex min-w-0 flex-col gap-4" class:col-span-full={!modes?.length && !recent}>
        {#if checkRows}
          <Link
            href={checksHref}
            class="bg-card flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-3 text-sm hover:bg-muted"
          >
            <span>{anyChecks ? 'App and country results' : NODE_PAGE_EMPTY.noChecks}</span>
            <span class="text-primary font-semibold">View checks →</span>
          </Link>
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
      {#if modes?.length}
        <Card class="bg-popover" label="Modes it serves" icon={Layers}>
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
