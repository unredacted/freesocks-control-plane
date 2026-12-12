<script lang="ts">
  import { untrack } from 'svelte';
  import { router } from '@client/stores/router.svelte';
  import {
    adminFamilyName,
    adminModeFullName,
    adminModeName,
  } from '@client/lib/connectionModeCopy';
  import AdminListState from '../AdminListState.svelte';
  import { joinSearch } from './lib/nodeSections';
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
    type PoolCheck,
  } from './lib/modePools';
  import { serversPaths } from './lib/routes';

  /**
   * Settings -> Mode pools (`/admin/servers/settings/mode-pools`, formerly the
   * Remnawave page; the namespaced /api/v1/admin/remnawave/* surface): each
   * connection mode binds a POOL of Remnawave mode group UUIDs, and issuance
   * homes a new key to the least-loaded node of that pool (per-node load from
   * the backend, refreshed by the healthcheck cron). Mode group UUIDs are
   * write-only, so a bound pool is described by what the client does know
   * (lib/modePools.ts): each backend's pool check says where its groups are
   * (and which grant no transport), a typed uuid is named from the mode groups
   * every backend reports, and so is each row of the live node-load view.
   * Every group name links to its backend's row on Settings -> Backends.
   * An expert view: Set up a backend (convex/backendSetup.ts, its placements
   * step) adds each mode's group to its mode's pool, and the note below the list says so (POOLS_HOW_SET). English-only (admin CMS convention).
   */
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
  let allGroups = $derived(
    [...groupIndex.values()]
      .flat()
      .sort((a, b) => a.backendName.localeCompare(b.backendName) || a.name.localeCompare(b.name)),
  );
  let poolChecks = $derived(
    readable.flatMap((i, n): PoolCheck[] => {
      const d = checks[n]?.data;
      return d?.observedAt ? [{ slug: i.slug, name: i.name, modes: d.modes }] : [];
    }),
  );
  const backendHref = (slug: string) => serversPaths.backends({ backend: slug });
  const groupsOf = (uuid: string): readonly GroupRef[] => groupIndex.get(uuid.toLowerCase()) ?? [];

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
  // bucket keeps modes whose family row is gone manageable (the old grouping
  // hid them entirely, so their pool could never be bound or cleared).
  let adminModes = $derived(
    (modeCatalog.data?.modes ?? []).filter((m) => (m.backends as string[]).includes('remnawave')),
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

  // Per-leaf textarea contents, keyed by mode id.
  let draft = $state<Record<string, string>>({});
  // Keep a failed batch and its error together until the next edit.
  let draftError = $state<string | null>(null);

  // Per-mode bound-pool SIZES (never the UUIDs): the catalog's per-backend
  // placement summaries, with the node-stats counts as an older-server fallback.
  let boundCounts = $derived(
    Object.fromEntries(
      (nodeStats.data?.placements ?? []).map((p) => [p.modeId, p.boundCount]),
    ) as Record<string, number>,
  );
  function remnawaveSummary(m: (typeof adminModes)[number]): { bound: boolean; count: number } {
    const viaCatalog = m.placements.find((p) => p.backendId === 'remnawave');
    if (viaCatalog) return { bound: viaCatalog.bound, count: viaCatalog.boundCount };
    return { bound: m.bound || (boundCounts[m.id] ?? 0) > 0, count: boundCounts[m.id] ?? 0 };
  }

  const pending = $derived(
    backends.isPending || trees.some((t) => t.isPending) || checks.some((c) => c.isPending),
  );
  const incomplete = $derived(
    backends.isError ||
      trees.some((t) => t.isError) ||
      checks.some((c) => c.isError || !c.data?.observedAt),
  );
  function retry() {
    void backends.refetch();
    for (const q of [...trees, ...checks]) void q.refetch();
  }

  const selected = $derived(router.searchParams.get('mode'));
  const target = $derived(adminModes.find((m) => m.id === selected)?.id);
  let editing = $state<Record<string, boolean>>({});
  $effect(() => {
    const id = target;
    if (id) {
      // Opening a deep link is a navigation effect, not a subscription to draft resets.
      untrack(() => {
        editing[id] = true;
      });
      document.getElementById('pool-' + id)?.focus();
    }
  });
  function update(id: string, text: string) {
    draft[id] = text;
    draftError = null;
  }
  const changes = $derived(
    modeGroups
      .flatMap((section) => section.children)
      .map((m) => ({ m, ...poolEdit(draft[m.id] ?? '', groupIndex) }))
      .filter((change) => change.changed),
  );
  const invalid = $derived(changes.some((change) => change.invalid));
  const modeHref = (id: string) => '/admin/connection-modes?mode=' + encodeURIComponent(id);

  function nodesFor(group: GroupRef) {
    const tree = trees.find((t) => t.data?.instance.slug === group.backendSlug)?.data;
    return (
      tree?.nodes.filter((n) =>
        n.transports.some((t) => t.modeGroups.some((g) => g.groupUuid === group.uuid)),
      ) ?? []
    );
  }

  const save = createMutation(() => ({
    mutationFn: async () => {
      if (!changes.length || invalid) throw new Error('Check the group IDs before saving.');
      const modes = Object.fromEntries(
        changes.map(({ m, uuids }) => [m.id, { groupUuids: uuids }]),
      );
      return apiClient.patch(
        '/api/v1/admin/backends/remnawave/mode-placements',
        { modes },
        RemnawavePlacementUpdateResponse,
      );
    },
    onSuccess: () => {
      draft = {};
      editing = {};
      draftError = null;
      void qc.invalidateQueries({ queryKey: queryKeys.adminConnectionModes });
      void qc.invalidateQueries({ queryKey: queryKeys.config }); // refresh `available`
      void qc.invalidateQueries({ queryKey: queryKeys.adminNodeStats }); // refresh bound counts
      invalidateServers(qc); // each backend's pool check
      toast.success('Mode pools saved');
    },
    onError: (err) => {
      draftError = apiErrorMessage(err);
    },
  }));
</script>

{#snippet groupLinks(group: GroupRef)}
  <Link href={backendHref(group.backendSlug)} class="underline underline-offset-2">
    {group.backendName}
  </Link>
  {#each nodesFor(group) as node (node.nodeUuid)}
    <Link
      class="text-primary underline underline-offset-2"
      href={joinSearch(
        serversPaths.node(node.nodeUuid, { backend: group.backendSlug }),
        'tab=transports',
      )}
    >
      {node.name}
    </Link>
  {/each}
{/snippet}

<PageHeader title="Mode pools">
  {#snippet meta()}
    <span>Choose which groups receive new keys. Existing keys stay on their nodes.</span>
    <Link
      href="/admin/connection-modes"
      class="text-primary inline-flex items-center font-semibold hover:underline max-sm:min-h-11"
    >
      Connection modes
    </Link>
  {/snippet}
</PageHeader>

<div
  class="space-y-4 text-sm [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11 max-sm:[&_a]:inline-flex max-sm:[&_a]:min-h-11 max-sm:[&_a]:items-center"
>
  {#if modeCatalog.isError && !modeCatalog.data}
    <AdminListState error={modeCatalog.error} onRetry={() => void modeCatalog.refetch()} />
  {:else if modeCatalog.isPending}
    <p role="status">Loading modes…</p>
  {:else}
    {#if modeCatalog.isError}
      <AdminListState error={modeCatalog.error} onRetry={() => void modeCatalog.refetch()} />
    {/if}
    {#if selected && !target}
      <p role="status">
        This mode has no editable Xray pool. Check its backends in Connection modes.
      </p>
    {/if}
    {#if !adminModes.length}
      <p>
        No modes use Xray. Select Xray in <Link href="/admin/connection-modes" class="underline">
          Connection modes
        </Link> to assign groups.
      </p>
    {:else if !pending && incomplete}
      <div
        role="status"
        class="bg-warning-soft flex flex-wrap items-center justify-between gap-2 rounded-lg p-3"
      >
        <span>Some backend checks are missing. Group names and locations may be incomplete.</span>
        <Button variant="outline" size="sm" onclick={retry}>Retry</Button>
      </div>
    {:else if !pending && !readable.length}
      <p class="text-warning">
        No readable backend. <Link class="underline" href={serversPaths.backends()}>
          Check backend setup
        </Link> to see groups.
      </p>
    {/if}
    {#each modeGroups as section (section.family?.id ?? '__orphans__')}
      <section class="bg-card divide-y rounded-xl border">
        <h2 class="px-4 py-3 font-semibold">
          {section.family ? adminFamilyName(section.family) : 'No group'}
        </h2>
        {#each section.children as m (m.id)}
          {@const summary = remnawaveSummary(m)}
          {@const spread = poolSpread(m.id, poolChecks, groupIndex)}
          {@const edit = poolEdit(draft[m.id] ?? '', groupIndex)}
          {@const name = adminModeFullName(m, adminFamilies)}
          <div
            class="scroll-mt-6 px-4 py-3 focus:ring-2 focus:ring-ring"
            data-mode={m.id}
            id={'pool-' + m.id}
            tabindex="-1"
          >
            <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
              <div class="min-w-0 flex-1 basis-48">
                <div class="flex flex-wrap items-center gap-2">
                  <Link
                    class="font-semibold underline decoration-border underline-offset-4 hover:decoration-current"
                    href={modeHref(m.id)}
                  >
                    {adminModeName(m)}
                  </Link>
                  {#if edit.changed}<Chip label="Unsaved" tone="info" />{/if}
                  {#if !m.enabled}<Chip
                      label={!section.family
                        ? 'No group'
                        : section.family.enabled
                          ? 'Off'
                          : 'Group off'}
                    />{/if}
                  {#if m.isDefault && m.availableBackends.length}<Chip
                      label={m.configuredDefault === false ? 'Default for now' : 'Default'}
                      tone="accent"
                    />
                  {:else if m.configuredDefault}<Chip label="Configured default" tone="warn" />{/if}
                </div>
                <div class="text-muted-foreground flex flex-wrap items-center gap-x-2 text-[13px]">
                  {#if !summary.bound}
                    <span class={m.enabled ? 'text-warning' : ''}>No groups assigned</span>
                  {:else}
                    <span>
                      {summary.count
                        ? summary.count + (summary.count === 1 ? ' group' : ' groups')
                        : 'Pool assigned'}
                    </span>
                    {#if pending}
                      · Checking backends…
                    {:else}
                      {#each spread.found as f (f.slug)}
                        <Link class="underline underline-offset-2" href={backendHref(f.slug)}>
                          {f.count} on {f.name}
                        </Link>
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
                    {/if}
                  {/if}
                </div>
                {#each spread.withoutTransports as w, i (i)}
                  <p class="text-warning text-[13px]">
                    {w.group} on {w.name} has no transport. <Link
                      href={serversPaths.nodes({ backend: w.slug })}
                      class="underline"
                    >
                      Check nodes
                    </Link>
                  </p>
                {/each}
              </div>
              <Button
                size="sm"
                variant="outline"
                aria-expanded={!!editing[m.id]}
                disabled={save.isPending}
                onclick={() => {
                  editing[m.id] = !editing[m.id];
                }}
              >
                {editing[m.id] ? 'Close editor' : !summary.bound ? 'Assign groups' : 'Edit pool'}
              </Button>
            </div>
            {#if editing[m.id]}
              <div class="bg-background mt-3 space-y-3 rounded-lg border p-3 text-[13px]">
                <p>
                  <strong>{summary.bound ? 'Replace the entire pool.' : 'Build this pool.'}</strong>
                  Enter one group UUID per line. Saved IDs are hidden. Leave blank to keep the current
                  pool.
                </p>
                {#if !m.enabled}<p class="text-warning">
                    Saving a pool leaves this mode off. Enable it in <Link
                      href={modeHref(m.id)}
                      class="underline"
                    >
                      Connection modes
                    </Link>.
                  </p>{/if}
                {#if allGroups.length}
                  <details>
                    <summary class="text-primary cursor-pointer py-2 font-semibold max-sm:min-h-11">
                      Choose groups from backends ({allGroups.length})
                    </summary>
                    <ul class="max-h-64 divide-y overflow-y-auto">
                      {#each allGroups as g (g.backendSlug + ':' + g.uuid)}
                        <li class="flex flex-wrap items-center justify-between gap-2 py-2">
                          <div class="min-w-0">
                            <div class="flex flex-wrap items-center gap-x-2">
                              <strong>{g.name}</strong>
                              {@render groupLinks(g)}
                            </div>
                            <code class="text-muted-foreground text-xs">{g.uuid}</code>
                          </div>
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={save.isPending || edit.uuids.includes(g.uuid)}
                            onclick={() =>
                              update(
                                m.id,
                                [(draft[m.id] ?? '').trim(), g.uuid].filter(Boolean).join('\n'),
                              )}
                          >
                            {edit.uuids.includes(g.uuid) ? 'Included' : 'Use group'}
                          </Button>
                        </li>
                      {/each}
                    </ul>
                  </details>
                {/if}
                <textarea
                  rows="2"
                  aria-label={'Mode group pool for ' + name}
                  aria-invalid={edit.invalid}
                  disabled={save.isPending}
                  class="border-input focus-visible:ring-ring/50 block w-full min-w-0 rounded-lg border px-3 py-2 font-mono text-base outline-none focus-visible:ring-3 md:text-sm"
                  placeholder="One group UUID per line"
                  value={draft[m.id] ?? ''}
                  oninput={(e) => update(m.id, e.currentTarget.value)}></textarea>
                {#if edit.changed}
                  <ul class="space-y-1" aria-live="polite">
                    {#each edit.lines as line (line.text)}
                      <li>
                        {#if line.kind === 'invalid'}
                          <span class="text-destructive">
                            {line.text} is not a valid group UUID. Copy the full ID or choose a group
                            above.
                          </span>
                        {:else if line.kind === 'unknown'}
                          <span class="text-warning">
                            {line.text} was not found on the backends checked. Verify it before saving.
                          </span>
                        {:else}
                          {#each line.groups as g (g.backendSlug)}
                            <div class="flex flex-wrap items-center gap-x-2">
                              <strong>{g.name}</strong>
                              {@render groupLinks(g)}
                            </div>
                          {/each}
                          {#if line.saved !== line.text}Will save as {line.saved}.{/if}
                        {/if}
                      </li>
                    {:else}
                      <li class="text-destructive">
                        Enter a group UUID or clear the field to keep this pool.
                      </li>
                    {/each}
                  </ul>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={save.isPending}
                    onclick={() => update(m.id, '')}
                  >
                    Discard change
                  </Button>
                {/if}
              </div>
            {/if}
          </div>
          {#if changes.at(-1)?.m.id === m.id}
            <div class="space-y-2 bg-background px-4 py-3">
              <h2 class="font-semibold">Changes for new keys</h2>
              {#each changes as c (c.m.id)}
                <p class={c.invalid ? 'text-destructive' : ''}>
                  {adminModeFullName(c.m, adminFamilies)} · {c.invalid
                    ? 'Check the group IDs'
                    : (remnawaveSummary(c.m).bound ? 'Replace with ' : 'Assign ') +
                      c.uuids.length +
                      (c.uuids.length === 1 ? ' group' : ' groups')}
                </p>
              {/each}
              {#if draftError}<p role="alert" class="text-destructive">{draftError}</p>{/if}
              <Button
                disabled={save.isPending || invalid || modeCatalog.isError}
                onclick={() => save.mutate()}
              >
                {save.isPending
                  ? 'Saving…'
                  : changes.length === 1
                    ? 'Save pool'
                    : 'Save ' + changes.length + ' pools'}
              </Button>
            </div>
          {/if}
        {/each}
      </section>
    {/each}
    {#each retained as m (m.id)}
      <p>
        <Link class="underline" href={modeHref(m.id)}>{adminModeFullName(m, adminFamilies)}</Link> keeps
        {boundCounts[m.id]} Xray group assignments. Select Xray again to use or edit them.
      </p>
    {/each}
    <p class="text-muted-foreground text-[13px]">{POOLS_HOW_SET}</p>
  {/if}
  <details class="bg-card rounded-xl border">
    <summary class="cursor-pointer px-4 py-3 font-semibold">
      Node load{nodeStats.isError ? ' · Read failed' : ''}
    </summary>
    <div class="space-y-3 border-t p-4">
      <p class="text-muted-foreground">
        New keys favor the least busy online node with fresh stats. Counts refresh about every 10
        minutes. Open a node’s transports to check extra modes and encrypted twins.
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
                <div class="flex flex-wrap items-center gap-x-2">
                  <strong>{sq.label ?? known[0]?.name ?? 'Unknown group'}</strong>
                  {#each known as g (g.backendSlug)}{@render groupLinks(g)}{/each}
                  {#if !sq.online}<span class="text-warning">Offline</span>{/if}
                </div>
                <code class="text-muted-foreground text-xs">{sq.placement}</code>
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
</div>
