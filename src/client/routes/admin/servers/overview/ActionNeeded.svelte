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
  import Link from '@client/components/Link.svelte';
  import { attentionSubject, attentionFactsLine, attentionWho } from '../../edges/lib/attention';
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
  import Acknowledge from '../ui/Acknowledge.svelte';
  import Acknowledged from '../ui/Acknowledged.svelte';
  import { actionQueue, edgeAlert, overviewAlert } from '../lib/alerts';
  import { useAcknowledgments } from '../lib/acknowledgments.svelte';
  import { codeOf } from '../lib/run';
  import { serverErrorWords } from '../lib/words';
  import { LATER_WORDS } from '../../edges/names/lib/transportWords';
  import {
    evidenceLink,
    groupScope,
    nextCheck,
    groupSubjects,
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
    partial?: boolean;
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
    partial = false,
  }: Props = $props();
  const panel = $derived(variant === 'panel');

  const uid = $props.id();
  const qc = useQueryClient();
  const prefs = useAcknowledgments();
  const queue = $derived(actionQueue(rows, prefs()));
  const groups = $derived(queue.groups);
  let reviewing = $state<string | null>(null);
  let showAll = $state(false);
  const issues = $derived(panel ? groups.filter((g) => g.severity !== 'info') : groups);
  const notes = $derived(panel ? groups.filter((g) => g.severity === 'info') : []);
  let notesOpen = $state(false);
  const shown = $derived(showAll ? issues : issues.slice(0, max));
  let busyKey = $state<string | null>(null);

  const COUNT_WORDS = [
    ['critical', 'critical issue', 'critical issues'],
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
    const fix =
      first.item.kind === 'auto_replace_held'
        ? 'Check other sites on this provider from the same country. If they also fail, leave the hold in place. Otherwise check who receives this transport. On the node’s Addresses tab, open “Automatic replacement is held” and choose Resume.'
        : ((shared ? codeFix(shared) : undefined) ?? codeFix(first.item.kind));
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
  {#snippet details()}
    {#if row.detail}<p>{row.detail}</p>{/if}
    {#if !row.later}<Acknowledge items={[overviewAlert(row)]} compact={nested} />{/if}
  {/snippet}
  {#snippet action()}{@render rowButton(row, nested)}{/snippet}
  <IssueRow
    severity={row.severity}
    title={nested ? (row.chip?.label ?? row.text) : row.title}
    subject={nested ? null : (row.chip?.label ?? null)}
    line={nested && !row.chip ? null : row.text}
    {nested}
    details={row.detail || (prefs().key && !row.later) ? details : undefined}
    action={row.action ? action : undefined}
  />
{/snippet}

<section
  aria-labelledby={panel ? undefined : `${uid}-heading`}
  aria-label={panel ? title : undefined}
>
  {#if panel && (issues.length > 0 || edgeError)}
    <h2 class="mb-2 flex min-h-7 items-center text-base font-semibold">
      Needs attention{partial ? ' · Partial' : ''}
    </h2>
  {:else if !panel}
    <div class="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <h2 id={`${uid}-heading`} class="text-base font-semibold">{title}</h2>
      {#if counts}<span class="text-muted-foreground text-sm">{counts}</span>{/if}
    </div>
  {/if}
  <div
    class={panel ? 'bg-popover min-w-0 divide-y overflow-hidden rounded-xl border' : 'space-y-3'}
  >
    {@render top?.()}
    {#if edgeError}
      <!-- The edge attention read failed: said here, while every other source still lists. -->
      <div class={cn(panel && 'px-4 py-3 sm:px-[18px]')}>
        <AdminListState error={edgeError} onRetry={onEdgeRetry} />
      </div>
    {/if}
    {#snippet group(g: OverviewGroup)}
      {#if g.rows.length === 1 && (!panel || g.rows[0]?.source !== 'edge')}
        {@const row = g.rows[0]!}
        {#if row.source === 'edge'}
          <AttentionList items={[row.item]} {onAction} layout="bare" acknowledge="full" />
        {:else}
          {@render otherRow(row, false)}
        {/if}
      {:else}
        {@const kind = edgeKindWords(g)}
        {@const first = g.rows[0]!}
        {@const check = first.source === 'edge' ? nextCheck(first.item.kind) : null}
        {#snippet groupDetails()}
          {#if kind}
            {@const items = g.rows.flatMap((r) => (r.source === 'edge' ? [r.item] : []))}
            {@const links = items.flatMap((item) => {
              const link = panel && evidenceLink(item);
              return link ? [{ link, item }] : [];
            })}
            {@const others = items.filter((item) => !panel || !evidenceLink(item))}
            {#if kind.fix}<p class="text-foreground">{kind.fix}</p>{/if}
            <details>
              <summary class="text-primary cursor-pointer py-1 font-medium">
                Why this happened
              </summary>
              <p class="mt-1">{kind.explain}</p>
              {#if kind.shared}<p>
                  <span class="text-foreground font-medium">Reason:</span>
                  {codeLabel(kind.shared)}.
                </p>{/if}
            </details>
            {#if links.length}
              <ul aria-label="Affected nodes" class="bg-background mt-2 divide-y rounded-lg border">
                {#each links as { item, link } (item.id)}
                  <li class="flex flex-wrap items-center">
                    {#if link.href}
                      <Link
                        href={link.href}
                        class="hover:bg-accent/50 focus-visible:ring-ring flex min-w-0 flex-1 basis-56 flex-wrap items-center justify-between gap-2 p-3 focus-visible:ring-2 focus-visible:ring-inset"
                      >
                        <span class="min-w-[min(100%,9rem)] flex-1 wrap-anywhere">
                          <b class="text-foreground">
                            {attentionSubject(item) || attentionWho(item)}
                          </b>
                          {#if item.code && item.code !== kind.shared}<span class="block text-xs">
                              {codeLabel(item.code)}
                            </span>{/if}
                          <span class="block text-xs">{attentionFactsLine(item)}</span>
                          {#if item.since}<span class="block text-xs">
                              Since {new Date(item.since).toLocaleString()}
                            </span>{/if}
                        </span>
                        <span class="text-primary inline-flex items-center gap-1 font-semibold">
                          {link.label}<ChevronRight class="size-4" aria-hidden="true" />
                        </span>
                      </Link>
                    {:else}
                      <div class="p-3">
                        <b class="text-foreground">{attentionWho(item)}</b>
                        <p>{link.label}</p>
                      </div>
                    {/if}
                    {#if items.length > 1}<div class="px-3">
                        <Acknowledge items={[edgeAlert(item)]} compact />
                      </div>{/if}
                  </li>
                {/each}
              </ul>
            {/if}
            {#if others.length}
              <AttentionList
                items={others}
                {onAction}
                layout="nested"
                acknowledge={items.length > 1 ? 'compact' : undefined}
                sharedCode={kind.shared}
                class="bg-background mt-2"
              />
            {/if}
          {:else}
            <ul class="bg-background mt-1 divide-y rounded-md border">
              {#each g.rows as row (row.key)}
                {#if row.source !== 'edge'}
                  <li>{@render otherRow(row, true)}</li>
                {/if}
              {/each}
            </ul>
          {/if}
          <Acknowledge items={g.rows.map(overviewAlert)} />
        {/snippet}
        {#if panel}
          {@const open = reviewing === g.key}
          {@const scope = groupScope(g)}
          <button
            type="button"
            aria-expanded={open}
            aria-label={(open ? 'Close review' : 'Review') + ': ' + g.title}
            aria-describedby={uid + '-' + encodeURIComponent(g.key)}
            class="hover:bg-accent/50 focus-visible:ring-ring flex w-full items-center justify-between gap-3 px-4 py-3 text-start text-sm outline-none focus-visible:ring-2 focus-visible:ring-inset"
            onclick={() => (reviewing = open ? null : g.key)}
          >
            <span class="min-w-0 wrap-anywhere">
              <b class={g.severity === 'critical' ? 'text-destructive' : ''}>{g.title}</b>
              <span
                id={uid + '-' + encodeURIComponent(g.key)}
                class="text-muted-foreground mt-0.5 block text-[13px]"
              >
                {[scope, check].filter(Boolean).join(' · ')}
              </span>
            </span>
            <span
              class="text-primary inline-flex shrink-0 items-center gap-1 text-[13px] font-semibold"
            >
              {open ? 'Close review' : 'Review'}<ChevronRight
                class={cn('size-4', open && 'rotate-90')}
                aria-hidden="true"
              />
            </span>
          </button>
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
    {/snippet}
    {#if groups.length === 0 && (edgeError || partial || queue.acknowledged.length)}
      <!-- Nothing else to list; never "No action needed" while a source is unread. -->
    {:else if groups.length === 0}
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
    {:else if shown.length}
      <ul class={cn('divide-y', panel ? '' : 'bg-card rounded-lg border')} aria-label={title}>
        {#each shown as g (g.key)}
          <li>{@render group(g)}</li>
        {/each}
      </ul>
      {#if issues.length > max && (panel || !showAll)}
        <Button
          variant="ghost"
          size="sm"
          class={cn(panel && 'text-primary w-full justify-between rounded-none px-4')}
          aria-expanded={showAll}
          onclick={() => {
            showAll = !showAll;
            reviewing = null;
          }}
        >
          {#if showAll}Show fewer{:else if panel}Show {issues.length - max}
            {issues.length - max === 1 ? 'warning' : 'warnings'}{:else}Show all {issues.length}{/if}
          {#if panel}<ChevronRight class={showAll ? 'rotate-90' : ''} aria-hidden="true" />{/if}
        </Button>
      {/if}
    {/if}
    {#if notes.length}
      <button
        type="button"
        class="hover:bg-accent/50 focus-visible:ring-ring flex min-h-11 w-full items-center justify-between px-4 text-sm font-medium focus-visible:ring-2 focus-visible:ring-inset"
        aria-expanded={notesOpen}
        onclick={() => (notesOpen = !notesOpen)}
      >
        {notes.length}
        {notes.length === 1 ? 'note' : 'notes'}
        <ChevronRight class={cn('size-4', notesOpen && 'rotate-90')} aria-hidden="true" />
      </button>
      {#if notesOpen}
        <ul aria-label="Notes" class="divide-y">
          {#each notes as g (g.key)}<li>{@render group(g)}</li>{/each}
        </ul>
      {/if}
    {/if}
    <Acknowledged items={queue.acknowledged.map(overviewAlert)} />
    {#if queue.later.length > 0}
      {#snippet laterDetails()}
        <ul class="bg-background mt-1 divide-y rounded-md border">
          {#each queue.later as row (row.key)}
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
            count={queue.later.length}
            subject={groupSubjects({ rows: queue.later })}
            line={LATER_WORDS}
            details={laterDetails}
          />
        </li>
      </ul>
    {/if}
  </div>
</section>
