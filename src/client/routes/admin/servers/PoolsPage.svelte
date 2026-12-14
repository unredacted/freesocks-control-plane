<script lang="ts">
  import { tick } from 'svelte';
  import { SvelteMap } from 'svelte/reactivity';
  import type { AdminConnectionMode } from '@shared/contracts/connectionModes';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import ChevronLeft from '@lucide/svelte/icons/chevron-left';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import PoolLocation from './components/PoolLocation.svelte';
  import PoolPicker from './components/PoolPicker.svelte';
  import DirtyNavigationGuard from '@client/lib/DirtyNavigationGuard.svelte';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import { router } from '@client/stores/router.svelte';
  import {
    adminFamilyName,
    adminModeFullName,
    adminModeName,
  } from '@client/lib/connectionModeCopy';
  import AdminListState from '../AdminListState.svelte';
  import Chip from './ui/Chip.svelte';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import { apiClient } from '@client/lib/api';
  import { apiErrorMessage } from '@client/lib/errors';
  import { adminConnectionModesQuery, adminNodeStatsQuery, queryKeys } from '@client/lib/queries';
  import {
    fetchServerTree,
    invalidateServers,
    serverKeys,
    serverSummaryQuery,
    validatePlacements,
  } from '@client/lib/serversApi';
  import { createMutation, createQueries, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { RemnawavePlacementUpdateResponse } from '@shared/contracts/admin';
  import PageHeader from './ui/PageHeader.svelte';
  import {
    POOLS_HOW_SET,
    poolEdit,
    indexModeGroups,
    poolSpread,
    type GroupRef,
    poolSummary,
    groupCount,
    defaultLabel,
    type PoolCheck,
  } from './lib/modePools';
  import { serversPaths } from './lib/routes';

  // Saved memberships are write-only. Keep counts and backend checks separate
  // from inventory, which can identify proposed groups but never the saved set.
  const nodeStats = adminNodeStatsQuery();
  const qc = useQueryClient();

  // Every backend whose panel FCP reads: its mode groups (names by uuid) and its
  // check of the pools against them. Same cache keys as the Nodes page.
  const backends = serverSummaryQuery();
  const readable = $derived((backends.data?.instances ?? []).filter((i) => i.observable));
  const trees = createQueries(() => ({
    queries: readable.map((i) => ({
      queryKey: serverKeys.tree(i.slug),
      queryFn: () => fetchServerTree(i.slug),
      staleTime: 30_000,
    })),
  }));
  const checks = createQueries(() => ({
    queries: readable.map((i) => ({
      queryKey: serverKeys.placements(i.slug),
      queryFn: () => validatePlacements(i.slug),
      staleTime: 30_000,
    })),
  }));
  let groupIndex = $derived(indexModeGroups(trees.flatMap((q) => (q.data ? [q.data] : []))));
  let poolChecks = $derived(
    readable.flatMap((i, n): PoolCheck[] => {
      const d = checks[n]?.data;
      return d?.observedAt && !checks[n]?.isError
        ? [{ slug: i.slug, name: i.name, modes: d.modes }]
        : [];
    }),
  );
  const backendHref = (slug: string) => serversPaths.backends({ backend: slug });
  const groupsOf = (uuid: string): readonly GroupRef[] =>
    groupIndex.get(uuid.toLowerCase())?.filter((g) => g.uuid === uuid) ?? [];

  // Pools are bound per LEAF mode and grouped by family for legibility. Fully
  // data-driven off the admin catalog, so a new mode needs no edit here.
  // Note this reads the ADMIN catalog, not publicConfig: publicConfig omits
  // disabled modes, and an operator must still be able to bind a pool to a mode
  // before turning it on.
  const modeCatalog = adminConnectionModesQuery();
  // Removing a backend from a mode keeps the stored pool. Counts alone
  // allow us to show it, without making an inapplicable binding editable.
  const retained = $derived(
    (modeCatalog.data?.modes ?? []).filter(
      (m) => !m.backends.includes('remnawave') && (boundCounts[m.id] ?? 0) > 0,
    ),
  );
  // Only modes that DECLARE the remnawave backend can be bound here; an orphan
  // bucket keeps modes whose family row is gone manageable.
  let adminModes = $derived(
    (modeCatalog.data?.modes ?? []).filter((m) => m.backends.includes('remnawave')),
  );
  let adminFamilies = $derived(modeCatalog.data?.families ?? []);
  let modeGroups = $derived(
    (() => {
      const grouped = adminFamilies
        .map((f) => ({
          family: f as (typeof adminFamilies)[number] | null,
          children: adminModes.filter((m) => m.family === f.id),
        }))
        .filter((g) => g.children.length > 0);
      const known = new Set(adminFamilies.map((f) => f.id));
      const orphans = adminModes.filter((m) => !m.family || !known.has(m.family));
      return orphans.length ? [...grouped, { family: null, children: orphans }] : grouped;
    })(),
  );

  const boundCounts = $derived(
    Object.fromEntries((nodeStats.data?.placements ?? []).map((p) => [p.modeId, p.boundCount])),
  );
  const summary = (m: AdminConnectionMode) => poolSummary(m, boundCounts[m.id]);
  const fullName = (m: AdminConnectionMode) => adminModeFullName(m, adminFamilies);
  const modeHref = (id: string) => '/admin/connection-modes?mode=' + encodeURIComponent(id);
  const pending = $derived(
    backends.isPending || trees.some((t) => t.isPending) || checks.some((c) => c.isPending),
  );
  const missingInventory = $derived(
    readable
      .filter((_, i) => {
        const tree = trees[i];
        return tree?.isError || !tree?.data?.state?.observedAt || tree.data.state.ok === false;
      })
      .map((b) => b.name),
  );
  const missingChecks = $derived(
    readable
      .filter((_, i) => checks[i]?.isError || !checks[i]?.data?.observedAt)
      .map((b) => b.name),
  );
  const incomplete = $derived(
    backends.isError || !!missingInventory.length || !!missingChecks.length || !readable.length,
  );
  const refreshing = $derived(
    backends.isFetching || [...trees, ...checks].some((q) => q.isFetching),
  );
  async function retry() {
    await Promise.all([backends.refetch(), ...[...trees, ...checks].map((q) => q.refetch())]);
    // A successful retry removes its own button.
    if (!incomplete && document.activeElement === document.body) {
      focus(reviewing ? 'pool-review' : active ? 'pool-editor' : 'pool-list');
    }
  }

  // Local to this page, including batch edits. Looking up groups in another
  // tab keeps the exact selection, search and manual input here.
  const drafts = new SvelteMap<string, string>();
  let guard: DirtyNavigationGuard;
  let draftError = $state<string | null>(null);
  let discard = $state(false);
  let search = $state('');
  let manual = $state(false);
  const selected = $derived(router.searchParams.get('mode'));
  let editing = $derived(selected);
  const active = $derived(adminModes.find((m) => m.id === editing));
  const changes = $derived(
    adminModes
      .filter((m) => drafts.has(m.id))
      .map((m) => ({
        mode: m,
        current: summary(m),
        edit: poolEdit(drafts.get(m.id)!, groupIndex),
      })),
  );
  const stale = $derived([...drafts.keys()].filter((id) => !adminModes.some((m) => m.id === id)));
  const invalid = $derived(
    !!stale.length || changes.some((c) => c.edit.invalid || !c.edit.uuids.length),
  );
  const single = $derived(changes.length === 1 ? changes[0] : null);
  const reviewLabel = $derived(
    single
      ? single.current.bound
        ? 'Review replacement'
        : 'Review assignment'
      : 'Review ' + changes.length + ' pools',
  );
  // A catalog refresh or inventory retry can change counts or the exact
  // casing of a proposed ID. Never silently submit a different batch.
  const scope = $derived(
    JSON.stringify(changes.map((c) => [c.mode.id, c.mode.enabled, c.current, c.edit.uuids])),
  );
  let reviewed = $state<string | null>(null);
  const reviewing = $derived(reviewed !== null);
  const canReview = $derived(!invalid && changes.length > 0 && !modeCatalog.isError);
  function update(id: string, text: string) {
    if (text.trim()) drafts.set(id, text);
    else drafts.delete(id);
    draftError = null;
  }
  function clearDrafts() {
    drafts.clear();
    reviewed = null;
    draftError = null;
  }
  function focus(id: string) {
    void tick().then(() => {
      const el = document.getElementById(id);
      el?.focus({ preventScroll: true });
      el?.scrollIntoView?.({
        block: id === 'pool-editor' || id === 'pool-review' ? 'start' : 'nearest',
      });
    });
  }
  const activeId = $derived(active?.id);
  $effect(() => {
    if (activeId) focus('pool-editor');
  });
  function openEditor(id: string) {
    reviewed = null;
    search = '';
    manual = !!drafts.get(id);
    editing = id;
    if (!drafts.size)
      router.navigate(serversPaths.pools() + '?mode=' + encodeURIComponent(id), { scroll: false });
  }
  function toList() {
    const id = editing;
    editing = null;
    reviewed = null;
    if (!drafts.size && selected)
      router.navigate(serversPaths.pools(), { replace: true, scroll: false });
    if (id) focus('pool-' + id);
  }
  function review() {
    if (!canReview) return;
    reviewed = scope;
    focus('pool-review');
  }
  function backToEdit() {
    reviewed = null;
    focus(active ? 'pool-editor' : 'pool-list');
  }
  const save = createMutation(() => ({
    mutationFn: async () => {
      if (!canReview || reviewed !== scope) throw new Error('Review the changes before saving.');
      const modes = Object.fromEntries(
        changes.map(({ mode, edit }) => [mode.id, { groupUuids: edit.uuids }]),
      );
      return apiClient.patch(
        '/api/v1/admin/backends/remnawave/mode-placements',
        { modes },
        RemnawavePlacementUpdateResponse,
      );
    },
    onSuccess: () => {
      clearDrafts();
      void qc.invalidateQueries({ queryKey: queryKeys.adminConnectionModes });
      void qc.invalidateQueries({ queryKey: queryKeys.config });
      void qc.invalidateQueries({ queryKey: queryKeys.adminNodeStats });
      invalidateServers(qc);
      toast.success('Mode pools saved');
      void tick().then(toList);
    },
    onError: (err) => {
      draftError = apiErrorMessage(err);
    },
  }));
</script>

<DirtyNavigationGuard
  bind:this={guard}
  dirty={drafts.size > 0}
  saving={save.isPending}
  label="Mode pool"
  onDiscard={clearDrafts}
/>

{#snippet lookup(href: string, label: string)}
  {#if active || reviewing || drafts.size}
    <a
      {href}
      target="_blank"
      rel="noopener"
      class="text-primary inline-flex min-w-0 items-center gap-1 font-semibold hover:underline"
    >
      {label}<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
      <span class="sr-only"> (opens in a new tab)</span>
    </a>
  {:else}
    <Link
      {href}
      class="text-primary inline-flex min-w-0 items-center font-semibold hover:underline"
    >
      {label}
    </Link>
  {/if}
{/snippet}

{#snippet backendChecks()}
  {#if pending}
    <p role="status" class="text-muted-foreground">Checking backends…</p>
  {:else if incomplete}
    <div
      role="status"
      class="bg-warning-soft border-warning/25 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 rounded-xl border px-4 py-3"
    >
      <div class="min-w-0 flex-1 basis-80 space-y-1">
        <h2 class="font-semibold">
          {!backends.isError && !readable.length
            ? 'No readable backend'
            : 'Some backend checks are missing'}
        </h2>
        {#if backends.isError}
          <p>Could not verify the backend list. Group names and locations may be incomplete.</p>
        {:else if !readable.length}
          <p>
            Names and locations are unknown. {@render lookup(
              serversPaths.backends(),
              'Check backend setup',
            )}
          </p>
        {/if}
        {#if missingInventory.length}<p>
            Group names and node locations may be incomplete on {missingInventory.join(', ')}.
          </p>{/if}
        {#if missingChecks.length}<p>
            Could not verify saved groups on {missingChecks.join(', ')}.
          </p>{/if}
      </div>
      <Button size="sm" variant="outline" disabled={refreshing || save.isPending} onclick={retry}>
        {refreshing ? 'Checking…' : 'Retry backend checks'}
      </Button>
    </div>
  {/if}
{/snippet}

{#snippet spreadFor(m: AdminConnectionMode)}
  {@const spread = poolSpread(m.id, poolChecks, groupIndex)}
  {#if !pending}
    <div class="flex flex-wrap items-center gap-x-3 text-[13px] empty:hidden">
      {#each spread.found as f (f.slug)}
        {@render lookup(backendHref(f.slug), f.count + ' on ' + f.name)}
      {/each}
      {#if !incomplete && spread.missing > 0}
        <span class="text-warning">
          {spread.missing} missing from checked backends. Verify the group IDs.
        </span>
      {:else if !incomplete && spread.missingUpTo > 0}
        <span class="text-warning">
          Up to {spread.missingUpTo} may be missing. Backends share group IDs.
        </span>
      {/if}
    </div>
  {/if}
  {#each spread.withoutTransports as w, i (i)}
    <p class="text-warning text-[13px]">
      {w.group} on {w.name} has no transport. {@render lookup(
        serversPaths.nodes({ backend: w.slug }),
        'Check nodes',
      )}
    </p>
  {/each}
{/snippet}

{#snippet modeState(m: AdminConnectionMode)}
  {@const label = defaultLabel(m)}
  {#if label}<Chip {label} tone={label === 'Configured default' ? 'warn' : 'accent'} />{/if}
  <span class="text-muted-foreground text-[13px]">
    {m.enabled ? 'Enabled' : 'Disabled'} · {m.availableBackends.includes('remnawave')
      ? 'Available'
      : 'Unavailable'} on Xray
  </span>
{/snippet}

{#snippet comparison(m: AdminConnectionMode, edit: ReturnType<typeof poolEdit>)}
  {@const current = summary(m)}
  <div class="bg-card divide-y rounded-xl border sm:grid sm:grid-cols-2 sm:divide-x sm:divide-y-0">
    <div class="min-w-0 space-y-1 px-4 py-3">
      <div class="flex flex-wrap justify-between gap-2 font-semibold">
        <h3>Current pool</h3>
        <span>{current.label}</span>
      </div>
      {#if current.bound}
        {@render spreadFor(m)}
        <p class="text-muted-foreground text-[13px]">Saved group IDs are private.</p>
      {:else}
        <p class="text-muted-foreground text-[13px]">No groups assigned.</p>
      {/if}
    </div>
    <div class="relative min-w-0 space-y-1 px-4 py-3 sm:ps-6">
      <ArrowRight
        class="text-muted-foreground bg-card absolute top-3.5 -start-2.5 hidden size-5 sm:block"
        aria-hidden="true"
      />
      <div class="flex flex-wrap justify-between gap-2 font-semibold">
        <h3>{current.bound ? 'Replacement' : 'New pool'}</h3>
        <span aria-live="polite">
          {!edit.changed ? '' : edit.invalid ? 'Check IDs' : groupCount(edit.uuids.length)}
        </span>
      </div>
      {#if !edit.changed}
        <p class="text-muted-foreground text-[13px]">No groups selected yet.</p>
      {:else}
        <ul class="divide-y text-[13px]">
          {#each edit.lines as line (line.text)}
            <li class="space-y-1 py-1">
              {#if line.kind === 'invalid'}
                <p class="text-destructive">
                  <code>{line.text}</code> is not a valid group UUID. Enter the full ID.
                </p>
              {:else if line.kind === 'unknown'}
                <p class="text-warning font-medium">Unknown ID</p>
                <code class="block">{line.text}</code>
                <p>
                  Verify this ID before saving. No matching group was found in the available
                  inventory.
                </p>
              {:else}
                {#if line.groups.length > 1}<p class="text-warning">
                    These backends share one group ID.
                  </p>{/if}
                {#each line.groups as g (g.backendSlug)}
                  <strong>{g.name}</strong>
                  <PoolLocation group={g} />
                {/each}
                {#if line.saved !== line.text}<p>Will save as <code>{line.saved}</code>.</p>{/if}
              {/if}
            </li>
          {:else}
            <li class="text-destructive">
              Enter a group UUID or clear the field to keep this pool.
            </li>
          {/each}
        </ul>
        {#if edit.duplicates}
          <p class="text-muted-foreground text-[13px]">
            {edit.duplicates} duplicate {edit.duplicates === 1 ? 'entry' : 'entries'} ignored.
          </p>
        {/if}
      {/if}
    </div>
  </div>
{/snippet}

{#snippet impact(replace: boolean)}
  <div class="bg-muted/60 space-y-1 rounded-xl border px-4 py-3">
    <h2 class="font-semibold">New keys only</h2>
    <p>
      {replace
        ? 'This replaces the whole pool.'
        : 'New keys can use the assigned groups when the mode is available.'} Existing keys stay on their
      nodes.
    </p>
  </div>
{/snippet}

<div class="space-y-4 text-sm [overflow-wrap:anywhere]">
  {#if modeCatalog.isError}
    <AdminListState error={modeCatalog.error} onRetry={() => void modeCatalog.refetch()} />
  {/if}
  {#if modeCatalog.isPending}
    <p role="status">Loading modes…</p>
  {:else if modeCatalog.data}
    {#if stale.length}
      <p role="alert" class="text-warning">
        A draft no longer has an editable Xray pool. Check Connection modes before continuing.
        <Button variant="outline" onclick={() => guard.request(toList)}>Discard drafts</Button>
      </p>
    {/if}
    {#if reviewing}
      <header id="pool-review" tabindex="-1" class="scroll-mt-6 outline-none">
        <h1 class="font-display text-xl font-bold">{reviewLabel}</h1>
        <p class="text-muted-foreground mt-1">
          Check the complete list for each Xray pool before saving.
        </p>
      </header>
      {@render backendChecks()}
      {#each changes as c (c.mode.id)}
        <section class="space-y-2">
          <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
            <h2 class="text-base font-semibold">{fullName(c.mode)}</h2>
            {@render modeState(c.mode)}
          </div>
          {#if !c.mode.enabled}<p class="text-warning">Saving leaves this mode disabled.</p>{/if}
          {@render comparison(c.mode, c.edit)}
        </section>
      {/each}
      {#if single}
        {@render impact(single.current.bound)}
      {:else}
        <p class="bg-muted rounded-xl border px-4 py-3">
          Each list replaces the entire pool for that mode. Existing keys stay on their nodes.
        </p>
      {/if}
      {#if reviewed !== scope}
        <p role="alert" class="text-warning">
          The pool information changed. Go back and review the updated lists.
        </p>
      {/if}
      {#if draftError}<p class="text-destructive" role="alert">{draftError}</p>{/if}
      <div class="flex flex-wrap items-center justify-between gap-2">
        <Button variant="outline" disabled={save.isPending} onclick={backToEdit}>
          Back to editing
        </Button>
        <Button
          disabled={!canReview || save.isPending || reviewed !== scope}
          onclick={() => save.mutate()}
        >
          {save.isPending
            ? 'Saving…'
            : single
              ? single.current.bound
                ? 'Replace pool'
                : 'Assign groups'
              : 'Save ' + changes.length + ' pools'}
        </Button>
      </div>
    {:else if active}
      {@const m = active}
      {@const current = summary(m)}
      {@const text = drafts.get(m.id) ?? ''}
      {@const edit = poolEdit(text, groupIndex)}
      <header id="pool-editor" tabindex="-1" class="scroll-mt-5 outline-none" data-mode={m.id}>
        <button
          class="text-primary mb-2 flex items-center gap-1 text-[13px] font-semibold hover:underline"
          onclick={toList}
        >
          <ChevronLeft class="size-4" aria-hidden="true" /> Mode pools
        </button>
        <div class="flex flex-wrap items-center justify-between gap-x-4">
          <h1 class="font-display text-xl font-bold">
            {current.bound ? 'Replace group pool' : 'Assign groups'}
          </h1>
          {@render lookup(modeHref(m.id), 'Connection modes')}
        </div>
        <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
          <h2 class="font-semibold">{fullName(m)}</h2>
          {@render modeState(m)}
        </div>
        {#if !m.enabled}<p class="text-warning mt-1">Saving leaves this mode disabled.</p>{/if}
      </header>
      {@render backendChecks()}
      {@render comparison(m, edit)}
      <PoolPicker
        name={fullName(m)}
        index={groupIndex}
        {text}
        {edit}
        {pending}
        bind:search
        bind:manual
        update={(value) => update(m.id, value)}
      />
      {@render impact(current.bound)}
      {#if invalid}
        <p role="alert" class="text-destructive">
          {edit.invalid
            ? 'Check the group IDs in the manual list.'
            : 'Resolve the other drafts in Mode pools before reviewing.'}
        </p>
      {/if}
      <div class="flex flex-wrap items-center justify-between gap-2">
        {#if edit.changed}
          <div class="flex flex-wrap items-center gap-2 max-sm:w-full max-sm:justify-between">
            <Button variant="outline" onclick={toList}>Keep draft</Button>
            <Button variant="ghost" class="text-destructive" onclick={() => (discard = true)}>
              Discard draft
            </Button>
          </div>
          <Button class="max-sm:w-full" disabled={!canReview} onclick={review}>
            {reviewLabel}
          </Button>
        {:else}
          <Button variant="ghost" onclick={toList}>Cancel</Button>
          <Chip label="No changes" />
        {/if}
      </div>
      <AlertDialog.Root bind:open={discard}>
        <AlertDialog.Content
          class="w-[calc(100%-2rem)] [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11"
        >
          <AlertDialog.Header>
            <AlertDialog.Title>Discard this draft?</AlertDialog.Title>
            <AlertDialog.Description>
              The saved pool for {fullName(m)} will stay unchanged. You will lose this selection.
            </AlertDialog.Description>
          </AlertDialog.Header>
          <AlertDialog.Footer>
            <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
            <AlertDialog.Action
              onclick={() => {
                update(m.id, '');
                discard = false;
                void tick().then(toList);
              }}
            >
              Discard
            </AlertDialog.Action>
          </AlertDialog.Footer>
        </AlertDialog.Content>
      </AlertDialog.Root>
    {:else}
      <div id="pool-list" tabindex="-1" class="outline-none">
        <PageHeader title="Mode pools" class="mb-0">
          {#snippet meta()}
            <span>
              Choose which Xray groups receive new keys. Existing keys stay on their nodes.
            </span>
            {@render lookup('/admin/connection-modes', 'Connection modes')}
          {/snippet}
        </PageHeader>
      </div>
      {#if editing}
        <p role="status">
          This mode has no editable Xray pool. Check its backends in Connection modes.
        </p>
      {/if}
      {#if !adminModes.length}
        <p>
          No modes use Xray. Select Xray in {@render lookup(
            '/admin/connection-modes',
            'Connection modes',
          )} to assign groups.
        </p>
      {:else}
        {@render backendChecks()}
      {/if}
      {#if changes.length}
        <div class="bg-info-soft flex flex-wrap items-center gap-2 rounded-xl p-3">
          <p class="min-w-0 flex-1 basis-48 font-semibold">
            {changes.length} unsaved {changes.length === 1 ? 'pool' : 'pools'}{invalid
              ? ' · Check group IDs'
              : ''}
          </p>
          <Button variant="ghost" onclick={() => guard.request(toList)}>Discard drafts</Button>
          <Button class="max-sm:w-full" disabled={!canReview} onclick={review}>
            {reviewLabel}
          </Button>
        </div>
      {/if}
      {#each modeGroups as section (section.family?.id ?? '__orphans__')}
        <section class="bg-card divide-y rounded-xl border">
          <h2 class="px-4 py-3 font-semibold">
            {section.family ? adminFamilyName(section.family) : 'No group'}
          </h2>
          {#each section.children as m (m.id)}
            {@const current = summary(m)}
            {@const text = drafts.get(m.id)}
            <div
              data-mode={m.id}
              id={'pool-' + m.id}
              tabindex="-1"
              class="focus-visible:ring-ring flex scroll-mt-6 flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 focus-visible:ring-2"
            >
              <div class="min-w-0 flex-1 basis-32">
                <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
                  {@render lookup(modeHref(m.id), adminModeName(m))}
                  {@render modeState(m)}
                </div>
                <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span class="font-medium">{current.label}</span>
                  {#if text}
                    {@const change = poolEdit(text, groupIndex)}
                    <Chip
                      label={change.invalid
                        ? 'Check IDs'
                        : 'Draft · ' + groupCount(change.uuids.length)}
                      tone={change.invalid ? 'warn' : 'info'}
                    />
                  {/if}
                  {#if current.bound}{@render spreadFor(m)}{/if}
                </div>
              </div>
              <Button size="sm" variant="outline" class="ms-auto" onclick={() => openEditor(m.id)}>
                {text ? 'Resume draft' : current.bound ? 'Replace pool' : 'Assign groups'}
              </Button>
            </div>
          {/each}
        </section>
      {/each}
      {#each retained as m (m.id)}
        <p>
          {@render lookup(modeHref(m.id), fullName(m))} keeps {boundCounts[m.id]} Xray group assignments.
          Select Xray again to use or edit them.
        </p>
      {/each}
      <p class="text-muted-foreground text-[13px]">{POOLS_HOW_SET}</p>
      <details class="bg-card rounded-xl border">
        <summary class="cursor-pointer px-4 py-3 font-semibold">
          Node load{nodeStats.isError ? ' · Read failed' : ''}
        </summary>
        <div class="space-y-3 border-t p-4">
          <p class="text-muted-foreground">
            New keys favor the least busy online node with fresh stats. Counts refresh about every
            10 minutes. Open a node’s transports to check extra modes and encrypted twins.
          </p>
          {#if nodeStats.isError}<AdminListState
              error={nodeStats.error}
              onRetry={() => void nodeStats.refetch()}
            />{/if}
          {#if nodeStats.isPending}Loading node load…
          {:else if nodeStats.data}
            <ul class="divide-y">
              {#each nodeStats.data.nodes as sq (sq.placement)}
                {@const known = groupsOf(sq.placement)}
                <li class="flex flex-wrap items-center justify-between gap-2 py-2">
                  <div class="min-w-0">
                    <strong>
                      {(sq.label === sq.placement ? null : sq.label) ??
                        known[0]?.name ??
                        'Unknown group'}
                    </strong>
                    {#if !sq.online}<span class="text-warning">Offline</span>{/if}
                    {#each known as group (group.backendSlug)}<PoolLocation {group} />{/each}
                  </div>
                  <span class="tabular-nums">{sq.usersOnline} online</span>
                </li>
              {:else}
                <li>No stats yet. Check again after the first health check on an assigned pool.</li>
              {/each}
            </ul>
          {/if}
        </div>
      </details>
    {/if}
  {/if}
</div>
