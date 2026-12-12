<script lang="ts">
  /**
   * An Action needed list (the Overview's, overviewModel.ts `mergeAttention`,
   * and each backend's on Nodes): one line per KIND of problem
   * (overviewModel.ts `groupRows`), most urgent first. A kind with one item is
   * that item's row with its button; a kind with several says how many and who
   * it is about, and opens to the items, each with its own button. Every line
   * is one IssueRow: why it matters, what to do and the raw facts wait behind
   * its disclosure.
   *
   * Edge items are drawn by AttentionList (its words, its confirm dialogs, its
   * server calls through `onAction`); every other row runs a link or one of two
   * backend calls here (Release a hold, Seen it for an edit made on the backend).
   *
   * Rows whose action reaches no member yet (overviewModel.ts `splitLater`: SNI
   * steps on a port no fronted node serves) are not counted: they sit under ONE
   * quiet "For later" line below the list, closed by default.
   *
   * Props:
   *   rows: OverviewRow[]
   *   onAction?: (item: AttentionItem) => void | Promise<unknown>   edge attention calls
   *   onSetUp?: () => void           the "Set up" row opens the setup sheet instead of linking
   *                                    (without it an edge row's button navigates)
   *   max?: number                     lines shown before "Show all" (default 6)
   *   title?: string                   the heading (default "Action needed")
   *   top?: Snippet                    drawn above the rows (the endpoint test card)
   *   edgeError?: unknown              the edge attention read failed: shown inline, the
   *                                    other sources' rows still list
   *   onEdgeRetry?: () => void         reads edge attention again
   *   variant?: 'section' | 'panel'    'section' (default): its own heading and bordered list;
   *                                    'panel': review the most urgent groups first on Overview
   */
  import type { Snippet } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import CircleAlert from '@lucide/svelte/icons/circle-alert';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { Button } from '@client/components/ui/button';
  import { cn } from '@client/lib/utils';
  import { codeExplain, codeFix, codeLabel } from '@client/lib/edgeCodes';
  import { router } from '@client/stores/router.svelte';
  import { acknowledgeForeignEdit, invalidateServers, releaseHold } from '@client/lib/serversApi';
  import AdminListState from '../../AdminListState.svelte';
  import AttentionList from '../../edges/components/AttentionList.svelte';
  import IssueRow from '../../edges/components/IssueRow.svelte';
  import type { AttentionItem } from '../../edges/lib/attention';
  import { codeOf } from '../lib/run';
  import { serverErrorWords } from '../lib/words';
  import { LATER_WORDS } from '../../edges/names/lib/transportWords';
  import {
    groupRows,
    groupSubjects,
    splitLater,
    type OverviewGroup,
    type OverviewRow,
    type RowAction,
  } from './overviewModel';

  interface Props {
    rows: OverviewRow[];
    onAction?: (item: AttentionItem) => void | Promise<unknown>;
    onSetUp?: () => void;
    max?: number;
    title?: string;
    top?: Snippet;
    edgeError?: unknown;
    onEdgeRetry?: () => void;
    variant?: 'section' | 'panel';
  }
  let {
    rows,
    onAction,
    onSetUp,
    max = 6,
    title = 'Action needed',
    top,
    edgeError = null,
    onEdgeRetry,
    variant = 'section',
  }: Props = $props();
  const panel = $derived(variant === 'panel');

  const uid = $props.id();
  const qc = useQueryClient();
  const split = $derived(splitLater(rows));
  const groups = $derived(groupRows(split.now));
  let reviewing = $state<string | null>(null);
  let showAll = $state(false);
  const shown = $derived(showAll ? groups : groups.slice(0, max));
  let busyKey = $state<string | null>(null);

  const COUNT_WORDS = [
    ['critical', 'critical', 'critical'],
    ['warning', 'warning', 'warnings'],
    ['info', 'note', 'notes'],
  ] as const;
  const counts = $derived(
    COUNT_WORDS.flatMap(([sev, one, many]) => {
      const n = groups.filter((g) => g.severity === sev).length;
      return n > 0 ? [`${n} ${n === 1 ? one : many}`] : [];
    }).join(' · '),
  );

  /** The kind's own words for a group of edge items (each item keeps only its own facts). */
  function edgeKindWords(
    g: OverviewGroup,
  ): { explain: string; fix: string | null; shared: string | null } | null {
    const first = g.rows[0];
    if (!first || first.source !== 'edge') return null;
    // A reason all items share says the fix; mixed reasons leave it to each item.
    const codes = new Set(g.rows.map((r) => (r.source === 'edge' ? r.item.code : null)));
    const shared = codes.size === 1 ? [...codes][0] : null;
    const fix = (shared ? codeFix(shared) : undefined) ?? codeFix(first.item.kind);
    return {
      explain: codeExplain(first.item.kind),
      fix: fix ?? null,
      shared: shared ?? null,
    };
  }

  async function act(key: string, action: RowAction): Promise<void> {
    if (action.kind === 'link') {
      if (action.setup && onSetUp) onSetUp();
      else router.navigate(action.href);
      return;
    }
    busyKey = key;
    try {
      if (action.kind === 'release') {
        await releaseHold(action.slug, action.holdId);
        toast.success('Hold released.');
      } else {
        await acknowledgeForeignEdit(action.slug, action.profileUuid);
      }
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      busyKey = null;
      invalidateServers(qc);
    }
  }
</script>

{#snippet rowButton(
  row: Extract<OverviewRow, { source: 'servers' | 'snis' | 'country' | 'provider' }>,
  nested: boolean,
)}
  {#if row.action}
    {@const action = row.action}
    <Button
      size="sm"
      variant={row.severity === 'critical' && !nested ? 'default' : 'outline'}
      disabled={busyKey === row.key}
      aria-label={row.chip ? `${action.label}: ${row.chip.label}` : action.label}
      onclick={() => void act(row.key, action)}
    >
      {busyKey === row.key ? 'Working…' : action.label}
      {#if action.kind === 'link'}
        <ChevronRight class="rtl:rotate-180" aria-hidden="true" />
      {/if}
    </Button>
  {/if}
{/snippet}

{#snippet otherRow(
  row: Extract<OverviewRow, { source: 'servers' | 'snis' | 'country' | 'provider' }>,
  nested: boolean,
)}
  {#snippet details()}<p>{row.detail}</p>{/snippet}
  {#snippet action()}{@render rowButton(row, nested)}{/snippet}
  <IssueRow
    severity={row.severity}
    title={nested ? (row.chip?.label ?? row.text) : row.title}
    subject={nested ? null : (row.chip?.label ?? null)}
    line={nested && !row.chip ? null : row.text}
    {nested}
    details={row.detail ? details : undefined}
    action={row.action ? action : undefined}
  />
{/snippet}

<section
  aria-labelledby={panel ? undefined : `${uid}-heading`}
  aria-label={panel ? title : undefined}
>
  {#if !panel}
    <div class="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <h2 id={`${uid}-heading`} class="text-base font-semibold">{title}</h2>
      {#if counts}<span class="text-muted-foreground text-sm">{counts}</span>{/if}
    </div>
  {/if}
  <div class={panel ? 'space-y-0' : 'space-y-3'}>
    {@render top?.()}
    {#if edgeError}
      <!-- The edge attention read failed: said here, while every other source still lists. -->
      <div class={cn(panel && 'px-4 py-3 sm:px-[18px]')}>
        <AdminListState error={edgeError} onRetry={onEdgeRetry} />
      </div>
    {/if}
    {#if split.now.length === 0 && edgeError}
      <!-- Nothing else to list; never "No action needed" while a source is unread. -->
    {:else if split.now.length === 0}
      <p
        class={cn(
          'text-muted-foreground text-sm',
          panel
            ? 'border-border/70 border-t px-4 py-4 sm:px-[18px]'
            : 'rounded-lg border border-dashed p-6 text-center',
        )}
      >
        No action needed.
      </p>
    {:else}
      <ul class={cn('divide-y', panel ? '' : 'bg-card rounded-lg border')} aria-label={title}>
        {#each shown as g (g.key)}
          <li>
            {#if g.rows.length === 1}
              {@const row = g.rows[0]!}
              {#if row.source === 'edge'}
                <AttentionList items={[row.item]} {onAction} layout="bare" />
              {:else}
                {@render otherRow(row, false)}
              {/if}
            {:else}
              {@const kind = edgeKindWords(g)}
              {#snippet groupDetails()}
                {#if kind}
                  {#if panel && !showAll}
                    {#if kind.fix}<p class="text-foreground">{kind.fix}</p>{/if}
                    <details>
                      <summary class="text-primary cursor-pointer font-medium">
                        Why this happened
                      </summary>
                      <p class="mt-1">{kind.explain}</p>
                      {#if kind.shared}<p>{codeLabel(kind.shared)}.</p>{/if}
                    </details>
                  {:else}
                    <p>{kind.explain}</p>
                    {#if kind.shared}
                      <!-- Said once here; the nested rows leave out the reason they share. -->
                      <p>
                        <span class="text-foreground font-medium">Reason:</span>
                        {codeLabel(kind.shared)}.
                      </p>
                    {/if}
                    {#if kind.fix}
                      <p><span class="text-foreground font-medium">What to do:</span> {kind.fix}</p>
                    {/if}
                  {/if}
                  <AttentionList
                    items={g.rows.flatMap((r) => (r.source === 'edge' ? [r.item] : []))}
                    {onAction}
                    layout="nested"
                    sharedCode={kind.shared}
                    class="bg-background mt-2"
                  />
                {:else}
                  <ul class="bg-background mt-1 divide-y rounded-md border">
                    {#each g.rows as row (row.key)}
                      {#if row.source !== 'edge'}
                        <li>{@render otherRow(row, true)}</li>
                      {/if}
                    {/each}
                  </ul>
                {/if}
              {/snippet}
              {#if panel && !showAll}
                {@const open = reviewing === g.key}
                <div
                  class={cn(
                    'flex flex-wrap items-center gap-3 px-4 py-4 sm:px-5',
                    g.severity === 'critical'
                      ? 'bg-destructive/5'
                      : g.severity === 'warning'
                        ? 'bg-warning-soft'
                        : 'bg-info-soft',
                  )}
                >
                  <CircleAlert
                    aria-hidden="true"
                    class={cn(
                      'hidden size-6 sm:block',
                      g.severity === 'critical'
                        ? 'text-destructive'
                        : g.severity === 'warning'
                          ? 'text-warning'
                          : 'text-info',
                    )}
                  />
                  <div class="min-w-[min(100%,10rem)] flex-1">
                    <h2 class="text-balance font-semibold">{g.title}</h2>
                    <p class="text-muted-foreground mt-1 text-[13px] wrap-anywhere">
                      {groupSubjects(g)}
                    </p>
                  </div>
                  <Button
                    size="sm"
                    class="max-sm:ms-auto"
                    aria-expanded={open}
                    aria-label={(open ? 'Close review' : 'Review') + ': ' + g.title}
                    onclick={() => (reviewing = open ? null : g.key)}
                  >
                    {open ? 'Close review' : 'Review'}
                    <ChevronRight class={open ? 'rotate-90' : ''} aria-hidden="true" />
                  </Button>
                </div>
                {#if open}
                  <div class="text-muted-foreground space-y-2 border-t p-4 text-sm">
                    {@render groupDetails()}
                  </div>
                {/if}
              {:else}
                <IssueRow
                  severity={g.severity}
                  title={g.title}
                  count={g.rows.length}
                  subject={groupSubjects(g)}
                  details={groupDetails}
                />
              {/if}
            {/if}
          </li>
        {/each}
      </ul>
      {#if groups.length > max && (panel || !showAll)}
        <div
          class={cn(
            panel &&
              'flex flex-wrap items-center justify-between gap-x-2 border-t px-4 py-1 sm:px-5',
          )}
        >
          {#if panel}<span class="text-muted-foreground text-xs">{counts}</span>{/if}
          <Button
            variant="ghost"
            size="sm"
            class={cn(panel && 'text-primary -mx-2')}
            aria-expanded={showAll}
            onclick={() => {
              showAll = !showAll;
              reviewing = null;
            }}
          >
            {#if showAll}Show fewer{:else}Show all {groups.length}{/if}
          </Button>
        </div>
      {/if}
    {/if}
    {#if split.later.length > 0}
      {#snippet laterDetails()}
        <ul class="bg-background mt-1 divide-y rounded-md border">
          {#each split.later as row (row.key)}
            {#if row.source !== 'edge'}
              <li>{@render otherRow(row, true)}</li>
            {/if}
          {/each}
        </ul>
      {/snippet}
      <ul
        class={cn(
          'divide-y',
          panel ? 'border-border/70 border-t' : 'rounded-lg border border-dashed',
        )}
        aria-label="For later"
      >
        <li>
          <IssueRow
            severity={null}
            title="For later"
            count={split.later.length}
            subject={groupSubjects({ rows: split.later })}
            line={LATER_WORDS}
            details={laterDetails}
          />
        </li>
      </ul>
    {/if}
  </div>
</section>
