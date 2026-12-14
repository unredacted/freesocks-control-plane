<script lang="ts">
  // Keep problems and port changes visible. Configuration and change history
  // are available on demand, including for backends with no open problems.
  import Link from '@client/components/Link.svelte';
  import { rowHref, type NodeRow } from '../lib/nodesTable';
  import { Button } from '@client/components/ui/button';
  import { STALE_READ_MS } from '../lib/nodesPageWords';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { transportsQuery } from '@client/lib/sniApi';
  import { cn } from '@client/lib/utils';
  import { intentsQuery, opsQuery, serverTreeQuery, setupQuery } from '@client/lib/serversApi';
  import { namesNeedsYou } from '../../edges/names/lib/transportWords';
  import StatusDot from '../../edges/simple/StatusDot.svelte';
  import ActionNeeded from '../overview/ActionNeeded.svelte';
  import { backendRows } from '../overview/overviewModel';
  import BackendDetails from './BackendDetails.svelte';
  import PortChangesCard from './PortChangesCard.svelte';
  import { codeOf } from '../lib/run';
  import {
    ago,
    fleetSentence,
    nodeRestarting,
    needsYou,
    nodesBeingChanged,
    serverErrorWords,
    setupWords,
  } from '../lib/words';

  interface Props {
    slug: string;
    name: string;
    canWrite: boolean;
    manageOn: boolean;
    setUp: boolean;
    active: boolean;
    observeOn: boolean;
    canChangeSetup: boolean;
    onSetUp: () => void;
    expanded?: boolean;
    problems?: NodeRow[];
  }
  let {
    slug,
    name,
    canWrite,
    manageOn,
    setUp,
    active,
    observeOn,
    canChangeSetup,
    onSetUp,
    expanded = false,
    problems = [],
  }: Props = $props();

  const uid = $props.id();
  const tree = serverTreeQuery(() => slug);
  const setup = setupQuery(() => slug);
  const intents = intentsQuery(() => slug);
  const sniTransports = transportsQuery(() => slug);
  const ops = opsQuery(
    () => slug,
    () => true,
  );
  const applyingTo = $derived(nodesBeingChanged(ops.data?.ops ?? []));
  const intentOf = (node: { nodeUuid: string; name: string }) =>
    intents.data?.intents.find((i) => i.nodeUuid === node.nodeUuid || i.name === node.name) ?? null;
  const restarting = (node: { nodeUuid: string; name: string }): boolean =>
    nodeRestarting(intentOf(node), applyingTo.has(node.nodeUuid), Date.now());

  // The same rows the Overview lists for this backend (its port changes have their own card here).
  const rows = $derived(
    tree.data
      ? backendRows(
          {
            slug,
            name,
            canWrite,
            manageOn,
            setUp,
            setupGeneration: setup.data?.generation,
            setupRow: setup.data ? setupWords(setup.data) : null,
            holds: intents.data?.holds ?? [],
            needs: needsYou(tree.data),
            names: sniTransports.data ? namesNeedsYou(sniTransports.data) : [],
            portChanges: [],
            ops: [],
            unadopted: [],
            readFailed: false,
          },
          false,
          Date.now(),
        )
      : [],
  );
  // svelte-ignore state_referenced_locally
  let detailsOpen = $state(expanded);
  const failed = $derived([setup, intents, sniTransports, ops].filter((q) => q.isError));
  const readAge = $derived(
    tree.data?.state.observedAt ? Date.now() - Date.parse(tree.data.state.observedAt) : null,
  );
  const stale = $derived(active && observeOn && readAge !== null && readAge > STALE_READ_MS);
</script>

<div class="space-y-4 p-4 [overflow-wrap:anywhere]">
  {#if tree.isPending}
    <Skeleton class="h-6 w-full" />
  {:else if tree.isError}
    <div class="flex flex-wrap items-center gap-2 text-sm text-destructive" role="alert">
      <span>{serverErrorWords(codeOf(tree.error))}</span>
      <Button size="sm" variant="outline" onclick={() => void tree.refetch()}>Retry</Button>
    </div>
  {:else if tree.data}
    {@const t = tree.data}
    {@const headline = fleetSentence(t.nodes, restarting)}
    <div class="flex items-start gap-2" role="status">
      <StatusDot
        dot={!active ? 'grey' : t.state.ok === false ? 'red' : headline.dot}
        class="mt-1.5 size-2.5 shrink-0"
      />
      <div>
        {#if !active}
          <p class="font-medium">Switched off</p>
          <p class="text-muted-foreground text-sm">
            Turn this backend on in connection settings to read nodes and issue keys.
          </p>
        {:else}
          <p class="font-medium">
            {t.state.ok === false
              ? 'The last read failed. Node status may be out of date.'
              : headline.text}
          </p>
          <p class={cn('text-sm text-muted-foreground', stale && 'text-warning')}>
            {t.state.observedAt ? `Last read ${ago(readAge ?? 0)}.` : 'Not read yet.'}
            {#if stale}Regular reads are behind.{:else if !observeOn}Regular reading is off.{/if}
            {#if !canChangeSetup}Read only.{/if}
          </p>
        {/if}
      </div>
    </div>
    {#if failed.length}
      <div class="flex flex-wrap items-center gap-2 text-warning text-sm" role="status">
        Some backend details are unavailable.
        <Button size="sm" variant="outline" onclick={() => failed.forEach((q) => void q.refetch())}>
          Retry
        </Button>
      </div>
    {/if}
    {#if rows.length}
      <ActionNeeded {rows} {onSetUp} title="Action needed" max={8} />
    {/if}
    {#if problems.length && active}
      <section aria-label="Nodes needing action">
        <h2 class="mb-2 text-sm font-semibold">Nodes needing action</h2>
        <ul class="divide-y rounded-xl border bg-popover dark:bg-card">
          {#each problems.slice(0, 5) as row (row.key)}
            {@const href = rowHref(row)}
            {#if href && row.guidance}
              <li>
                <Link
                  {href}
                  class="block rounded-lg px-3 py-2 text-sm hover:bg-muted focus-visible:ring-ring focus-visible:ring-2"
                >
                  <span class="font-mono font-medium">{row.name}</span>
                  <span class="block text-muted-foreground text-xs">
                    <span class={row.dot === 'red' ? 'text-destructive' : 'text-warning'}>
                      {row.guidance.label}
                    </span>
                    · {row.guidance.fix}
                  </span>
                </Link>
              </li>
            {/if}
          {/each}
        </ul>
        {#if problems.length > 5}<p class="mt-1 text-xs text-muted-foreground">
            Showing the first 5 of {problems.length} nodes with these problems.
          </p>{/if}
      </section>
    {/if}
    <div class="empty:hidden"><PortChangesCard {slug} {canWrite} /></div>
    <div class="bg-popover dark:bg-card rounded-xl border">
      <button
        type="button"
        class="flex w-full items-center justify-between gap-2 rounded-xl px-3 py-3 text-sm font-semibold focus-visible:ring-ring focus-visible:ring-2"
        aria-expanded={detailsOpen}
        aria-controls={`${uid}-details`}
        onclick={() => (detailsOpen = !detailsOpen)}
      >
        Setup and activity
        <ChevronDown class={cn('size-4', detailsOpen && 'rotate-180')} aria-hidden="true" />
      </button>
      <div id={`${uid}-details`} hidden={!detailsOpen} class="border-t p-3">
        {#if detailsOpen}
          <BackendDetails {slug} {canWrite} {canChangeSetup} onChangeSetup={onSetUp} />
        {/if}
      </div>
    </div>
  {/if}
</div>
