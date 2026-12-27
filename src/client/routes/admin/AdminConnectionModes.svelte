<script lang="ts">
  import { tick } from 'svelte';
  import { serversPaths } from './servers/lib/routes';
  import AdminLayout from './AdminLayout.svelte';
  import ConnectionModeEditor from './ConnectionModeEditor.svelte';
  import ConnectionModeFamilyEditor from './ConnectionModeFamilyEditor.svelte';
  import CountryPreferencesCard from './CountryPreferencesCard.svelte';
  import { Card, CardHeader, CardContent } from '@client/components/ui/card';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Button } from '@client/components/ui/button';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import AdminListState from './AdminListState.svelte';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { adminConnectionModesQuery, queryKeys } from '../../lib/queries';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import type {
    AdminConnectionMode,
    AdminConnectionModeFamily,
  } from '../../../shared/contracts/connectionModes';
  import { resolveModeIcon } from '../../lib/connectionModeIcons';
  import { adminFamilyName, adminModeFullName, adminModeName } from '../../lib/connectionModeCopy';
  import { ADMIN_BACKEND_LABELS } from '../../lib/backendLabels';
  import { router } from '../../stores/router.svelte';
  import { toast } from 'svelte-sonner';
  import Plus from '@lucide/svelte/icons/plus';
  import { z } from 'zod';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import Link from '@client/components/Link.svelte';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import AdvancedFold from './servers/ui/AdvancedFold.svelte';
  import Chip from './servers/ui/Chip.svelte';
  import PageHeader from './servers/ui/PageHeader.svelte';
  import StatusPill from './servers/ui/StatusPill.svelte';
  import { defaultLabel, groupCount } from './servers/lib/modePools';
  import { modeLine, modesVerdict, servedPill } from './servers/lib/connectionModesWords';

  const catalog = adminConnectionModesQuery();
  const qc = useQueryClient();

  // These dialogs mount outside their triggers. Restore keyboard focus after
  // the portal has closed, including when a successful save unmounts it.
  let trigger: HTMLElement | null = null;
  function closeEditor() {
    creatingMode = creatingFamily = false;
    editingMode = editingFamily = null;
    const button = trigger;
    void tick().then(() => button?.focus({ preventScroll: true }));
  }
  function savedEditor() {
    closeEditor();
    invalidate();
  }
  let creatingFamily = $state(false);
  let creatingMode = $state(false);
  let editingFamily = $state<AdminConnectionModeFamily | null>(null);
  let editingMode = $state<AdminConnectionMode | null>(null);
  let pendingDelete = $state<
    | { kind: 'family'; entity: AdminConnectionModeFamily }
    | { kind: 'mode'; entity: AdminConnectionMode }
    | null
  >(null);

  let families = $derived(catalog.data?.families ?? []);
  let modes = $derived(catalog.data?.modes ?? []);
  const facts = (m: AdminConnectionMode) => ({
    ...m,
    // A backend with node placement (Remnawave): its pool says who serves it.
    // A bundle has no pool: its modes' pools serve it.
    placed: m.backends.includes('remnawave') && !m.bundleModeSlugs?.length,
  });
  const verdict = $derived(
    catalog.data
      ? modesVerdict(modes.map(facts), (id) => {
          const m = modes.find((x) => x.id === id);
          return m ? adminModeFullName(m, families) : id;
        })
      : null,
  );

  let expanded = $state<string | null>(null);
  const configured = $derived(modes.find((m) => m.configuredDefault ?? m.isDefault));
  let pendingDefault = $state<string | null>(null);
  const choice = $derived(modes.find((m) => m.id === pendingDefault));
  let defaultError = $state<string | null>(null);
  function closeDefault(saved = false) {
    const id = pendingDefault;
    pendingDefault = null;
    defaultError = null;
    void tick().then(() => {
      const el = saved ? document.getElementById('mode-' + id) : trigger;
      el?.focus({ preventScroll: true });
    });
  }
  const selected = $derived(router.searchParams.get('mode'));
  const target = $derived(modes.find((m) => m.id === selected)?.id);
  $effect(() => {
    if (target) document.getElementById('mode-' + target)?.focus();
  });
  const nameOf = (id: string) => adminModeName(modes.find((m) => m.id === id) ?? { id });
  // Family sections in order, then a bucket for orphan modes (family row gone)
  // so nothing is ever unmanageable (the old editors hid orphans entirely).
  let sections = $derived([
    ...families.map((f) => ({
      family: f as AdminConnectionModeFamily | null,
      children: modes.filter((m) => m.family === f.id),
    })),
    ...(() => {
      const known = new Set(families.map((f) => f.id));
      const orphans = modes.filter((m) => !m.family || !known.has(m.family));
      return orphans.length ? [{ family: null, children: orphans }] : [];
    })(),
  ]);

  function invalidate() {
    void qc.invalidateQueries({ queryKey: queryKeys.adminConnectionModes });
    // publicConfig ships the member projection; the member picker of an admin
    // testing in another tab should update within its staleTime.
    void qc.invalidateQueries({ queryKey: queryKeys.config });
    void qc.invalidateQueries({ queryKey: queryKeys.adminNodeStats });
  }

  const remove = createMutation(() => ({
    mutationFn: async (target: NonNullable<typeof pendingDelete>) => {
      const base =
        target.kind === 'family'
          ? '/api/v1/admin/connection-mode-families'
          : '/api/v1/admin/connection-modes';
      await apiClient.delete(
        `${base}/${encodeURIComponent(target.entity.id)}`,
        z.object({ ok: z.boolean() }),
      );
    },
    onSuccess: () => {
      invalidate();
      toast.success(pendingDelete?.kind === 'family' ? 'Group removed' : 'Mode removed');
      pendingDelete = null;
    },
    onError: (err) => {
      toast.error('Could not delete', { description: apiErrorMessage(err) });
    },
  }));

  // A bundle mode's keys gain the member modes they lack (convex/bundleKeys.ts).
  const refreshBundle = createMutation(() => ({
    mutationFn: async (slug: string) => {
      await apiClient.post(
        '/api/v1/admin/connection-modes/refresh-bundle-keys',
        { slug },
        z.object({ ok: z.boolean() }),
      );
    },
    onSuccess: () => {
      toast.success('Refreshing keys', {
        description: 'Each key gets the methods it is missing, a few at a time.',
      });
    },
    onError: (err) => {
      toast.error('Could not refresh keys', { description: apiErrorMessage(err) });
    },
  }));

  const makeDefault = createMutation(() => ({
    mutationFn: async (slug: string) => {
      await apiClient.patch(
        `/api/v1/admin/connection-modes/${encodeURIComponent(slug)}`,
        { makeDefault: true },
        z.object({ ok: z.boolean() }),
      );
    },
    onSuccess: () => {
      invalidate();
      closeDefault(true);
      toast.success('Default mode updated');
    },
    onError: (err) => {
      defaultError = apiErrorMessage(err);
    },
  }));
</script>

<AdminLayout>
  <PageHeader
    class="[overflow-wrap:anywhere] max-sm:[&_button]:min-h-11"
    title="Connection modes"
    verdict={verdict?.line ?? null}
  >
    {#snippet meta()}
      <span>Members can choose an enabled mode when it’s available on their backend.</span>
      <Link
        href={serversPaths.pools()}
        class="text-primary inline-flex items-center font-semibold hover:underline max-sm:min-h-11"
      >
        Mode pools
      </Link>
    {/snippet}
    {#snippet primary()}
      {#if families.length}
        <Button
          class="max-sm:h-11"
          onclick={(e) => {
            trigger = e.currentTarget;
            creatingMode = true;
          }}
        >
          <Plus /> Add a mode
        </Button>
      {:else if catalog.data}
        <Button
          class="max-sm:h-11"
          onclick={(e) => {
            trigger = e.currentTarget;
            creatingFamily = true;
          }}
        >
          <Plus /> Add a group
        </Button>
      {/if}
    {/snippet}
    {#snippet menu()}
      {#if families.length}
        <DropdownMenu.Item
          onSelect={() => {
            trigger = document.querySelector('[data-slot="page-header"] [aria-haspopup="menu"]');
            creatingFamily = true;
          }}
        >
          Add a group
        </DropdownMenu.Item>
        <DropdownMenu.Separator />
      {/if}
      <DropdownMenu.Item onSelect={() => router.navigate(serversPaths.setup())}>
        Set up FCP
      </DropdownMenu.Item>
    {/snippet}
  </PageHeader>

  {#if catalog.isPending}
    <div class="space-y-3">
      {#each Array(2) as _, i (i)}
        <Card>
          <CardHeader><Skeleton class="h-5 w-48" /></CardHeader>
          <CardContent><Skeleton class="h-4 w-2/3" /></CardContent>
        </Card>
      {/each}
    </div>
  {:else if catalog.isError}
    <AdminListState error={catalog.error} onRetry={() => void catalog.refetch()} />
  {:else}
    <div class="space-y-4 text-sm [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11">
      {#each sections as section (section.family?.id ?? '__orphans__')}
        {@const f = section.family}
        {@const Icon = resolveModeIcon(f?.iconId)}
        <section
          class="bg-card divide-y rounded-xl border"
          data-slot="mode-group"
          aria-label={f ? adminFamilyName(f) : 'No group'}
        >
          <div class="flex flex-wrap items-center gap-x-3 px-4 py-2">
            <Icon class="text-primary size-4 shrink-0" aria-hidden="true" />
            <h2 class="font-semibold">{f ? adminFamilyName(f) : 'No group'}</h2>
            {#if f}
              {#if !f.enabled}<StatusPill kind="muted" label="Group disabled" />{/if}
              <div class="ms-auto flex flex-wrap gap-1">
                <Button
                  variant="ghost"
                  size="sm"
                  onclick={(e) => {
                    trigger = e.currentTarget;
                    editingFamily = f;
                  }}
                >
                  Edit group
                </Button>
                {#if !section.children.length}
                  <Button
                    variant="ghost"
                    class="text-destructive"
                    size="sm"
                    onclick={() => (pendingDelete = { kind: 'family', entity: f })}
                  >
                    Remove group
                  </Button>
                {/if}
              </div>
            {:else}
              <p class="text-warning">
                Edit each mode to move it into a group before members can use it.
              </p>
            {/if}
          </div>
          {#if !section.children.length}
            <p class="text-muted-foreground px-4 py-3">
              Hidden until you add and enable a mode in this group.
            </p>
          {/if}
          {#each section.children as m (m.id)}
            {@const pill = servedPill(facts(m))}
            {@const label = defaultLabel(m)}
            {@const pool = m.placements.find((p) => p.backendId === 'remnawave')}
            {@const open = expanded === m.id}
            <div
              id={'mode-' + m.id}
              tabindex="-1"
              class="scroll-mt-6 px-4 py-3 focus:ring-2 focus:ring-ring"
              data-slot="mode-card"
              data-mode={m.id}
            >
              <div
                class="grid min-w-0 items-center gap-x-4 gap-y-2 sm:grid-cols-[minmax(0,1fr)_minmax(13rem,0.85fr)] xl:grid-cols-[minmax(0,1fr)_16rem_13rem]"
              >
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <h3 class="font-semibold">{adminModeName(m)}</h3>
                    {#if label}<Chip
                        {label}
                        tone={label === 'Configured default' ? 'warn' : 'accent'}
                      />{/if}
                    <span class="text-muted-foreground text-[13px]">
                      {m.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>
                  {#if modeLine(m)}<p class="text-muted-foreground mt-1 text-[13px]">
                      {modeLine(m)}
                    </p>{/if}
                </div>
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <StatusPill
                      kind={pill.kind}
                      label={m.availableBackends.length ? 'Available' : 'Unavailable'}
                    />
                    <span class="text-muted-foreground text-[13px]">
                      {#if m.availableBackends.length}
                        {m.backends.length > 1 || !m.availableBackends.includes('remnawave')
                          ? m.availableBackends
                              .map(
                                (b) =>
                                  ADMIN_BACKEND_LABELS[b as keyof typeof ADMIN_BACKEND_LABELS] ?? b,
                              )
                              .join(', ')
                          : pill.label}
                      {:else if !m.enabled}
                        {m.orphaned ? 'No group' : !f?.enabled ? 'Group disabled' : ''}
                      {:else if pill.label !== 'Unavailable'}
                        {pill.label}
                      {/if}
                    </span>
                  </div>
                  {#if m.bundleModeSlugs?.length}
                    <p class="text-muted-foreground text-[13px]">
                      Uses the pools of {m.bundleModeSlugs.map(nameOf).join(', ')}
                    </p>
                    <!-- Keys get the methods available when issued; one turned on
                         later reaches existing keys only through this. -->
                    <Button
                      size="sm"
                      variant="outline"
                      class="w-fit"
                      disabled={refreshBundle.isPending || !m.enabled}
                      onclick={() => refreshBundle.mutate(m.id)}
                    >
                      Add new methods to keys
                    </Button>
                  {:else if m.backends.includes('remnawave')}
                    <Link
                      href={serversPaths.pools(m.id)}
                      class="text-primary inline-flex min-h-7 flex-wrap items-center gap-x-1 text-[13px] font-semibold hover:underline max-sm:min-h-11"
                    >
                      Xray pool · {pool
                        ? pool.bound
                          ? groupCount(pool.boundCount)
                          : 'Unassigned'
                        : 'Status unknown'}
                      <span aria-hidden="true">→</span>
                      <span class="sr-only">
                        {pool ? (pool.bound ? 'Replace pool' : 'Assign groups') : 'View pool'} for {adminModeFullName(
                          m,
                          families,
                        )}
                      </span>
                    </Link>
                  {/if}
                </div>
                <div
                  class="ms-auto flex flex-wrap items-center justify-end gap-1 sm:col-span-2 xl:col-span-1"
                >
                  {#if !(m.configuredDefault ?? m.isDefault) && m.enabled}
                    <Button
                      size="sm"
                      variant="ghost"
                      onclick={(e) => {
                        trigger = e.currentTarget;
                        pendingDefault = m.id;
                      }}
                      disabled={makeDefault.isPending}
                    >
                      Make default
                    </Button>
                  {/if}
                  <Button
                    size="sm"
                    variant="outline"
                    onclick={(e) => {
                      trigger = e.currentTarget;
                      editingMode = m;
                    }}
                  >
                    Edit
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    class="max-sm:size-11"
                    aria-expanded={open}
                    aria-label="Mode details"
                    onclick={() => (expanded = open ? null : m.id)}
                  >
                    <ChevronDown class={open ? 'rotate-180' : ''} />
                  </Button>
                </div>
              </div>
              {#if open}
                <div
                  class="bg-background mt-3 flex flex-wrap items-center gap-3 rounded-lg p-3 text-[13px]"
                >
                  <div class="min-w-0 flex-1 basis-64 space-y-1">
                    <p>
                      <code>{m.id}</code> · {m.deliveryStyle === 'rawConfig'
                        ? 'Raw config'
                        : 'Subscription link'} · Order {m.order}
                      {#if m.isFamilyDefault}
                        · Group default{/if}
                      {#if m.isCensorshipRecommended}
                        · Censorship recommendation{/if}
                      {#if m.fallbackModeSlug}
                        · Backup {nameOf(m.fallbackModeSlug)}{/if}
                      {#if m.bundleModeSlugs?.length}
                        · Combines {m.bundleModeSlugs.map(nameOf).join(', ')}{/if}
                    </p>
                    {#each m.backends as b (b)}
                      <p class="text-muted-foreground">
                        {ADMIN_BACKEND_LABELS[b as keyof typeof ADMIN_BACKEND_LABELS] ?? b} · {m.availableBackends.includes(
                          b,
                        )
                          ? 'Available'
                          : 'Unavailable'}
                        {#if b === 'remnawave'}
                          · {pool
                            ? !pool.bound
                              ? 'No groups assigned'
                              : !pool.hasNode
                                ? m.servedNodes > 0
                                  ? 'No Host for its groups on the panel'
                                  : 'No node in pool'
                                : pool.boundCount +
                                  (pool.boundCount === 1 ? ' assigned group' : ' assigned groups')
                            : 'Pool status unknown'}
                        {:else}
                          · No pool required{/if}
                      </p>
                    {/each}
                  </div>
                  <Button
                    size="sm"
                    variant="ghost"
                    class="text-destructive"
                    onclick={() => (pendingDelete = { kind: 'mode', entity: m })}
                  >
                    Remove mode
                  </Button>
                </div>
              {/if}
            </div>
          {/each}
        </section>
      {/each}
      <AdvancedFold label="Country preferences">
        <CountryPreferencesCard {modes} {families} />
      </AdvancedFold>
    </div>
  {/if}

  <AlertDialog.Root
    open={!!pendingDefault}
    onOpenChange={(open) => {
      if (!open && !makeDefault.isPending) closeDefault();
    }}
  >
    <AlertDialog.Content
      class="w-[calc(100%-2rem)] max-h-[90dvh] overflow-y-auto [overflow-wrap:anywhere] max-sm:[&_button]:min-h-11"
    >
      <AlertDialog.Header>
        <AlertDialog.Title>Change the default mode?</AlertDialog.Title>
        <AlertDialog.Description>
          New members start with the default where it’s available. Existing keys stay on their
          nodes.
        </AlertDialog.Description>
      </AlertDialog.Header>
      <div class="space-y-2 text-sm">
        <p>
          <span class="text-muted-foreground block">Configured default</span>{configured
            ? adminModeFullName(configured, families)
            : 'None'}
        </p>
        <p>
          <span class="text-muted-foreground block">New default</span><strong>
            {choice ? adminModeFullName(choice, families) : 'Mode unavailable'}
          </strong>
        </p>
        {#if !choice?.enabled}
          <p class="text-warning">Only enabled modes can be the default.</p>
        {:else if !choice.availableBackends.length}
          <p class="text-warning">
            This mode is unavailable. Members will use another available mode until it’s ready.
          </p>
        {/if}
        {#if defaultError}<p class="text-destructive" role="alert">{defaultError}</p>{/if}
      </div>
      <AlertDialog.Footer>
        <AlertDialog.Cancel disabled={makeDefault.isPending}>Cancel</AlertDialog.Cancel>
        <Button
          disabled={!choice?.enabled || makeDefault.isPending || catalog.isError}
          onclick={() => {
            if (choice?.enabled) {
              defaultError = null;
              makeDefault.mutate(choice.id);
            }
          }}
        >
          {makeDefault.isPending ? 'Saving…' : 'Make default'}
        </Button>
      </AlertDialog.Footer>
    </AlertDialog.Content>
  </AlertDialog.Root>

  {#if creatingFamily || editingFamily}
    <ConnectionModeFamilyEditor
      family={editingFamily ?? undefined}
      childNames={editingFamily
        ? modes.filter((m) => m.family === editingFamily?.id).map(adminModeName)
        : []}
      onClose={closeEditor}
      onSaved={savedEditor}
    />
  {/if}
  {#if creatingMode || editingMode}
    <ConnectionModeEditor
      mode={editingMode ?? undefined}
      {families}
      {modes}
      onClose={closeEditor}
      onSaved={savedEditor}
    />
  {/if}

  <AlertDialog.Root
    open={!!pendingDelete}
    onOpenChange={(o) => (o ? null : (pendingDelete = null))}
  >
    <AlertDialog.Content class="[overflow-wrap:anywhere] max-sm:[&_button]:min-h-11">
      <AlertDialog.Header>
        <AlertDialog.Title>
          Remove {pendingDelete?.kind === 'family' ? 'group' : 'mode'} "{pendingDelete?.entity.id}"?
        </AlertDialog.Title>
        <AlertDialog.Description>
          {#if pendingDelete?.kind === 'mode'}
            Removing this mode deletes its pool assignments. If members still use it, turn it off
            instead. Choose another default before removing the current one.
          {:else}
            This removes the empty group. A group with modes must be emptied first.
          {/if}
        </AlertDialog.Description>
      </AlertDialog.Header>
      <AlertDialog.Footer>
        <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
        <AlertDialog.Action
          onclick={() => pendingDelete && remove.mutate(pendingDelete)}
          disabled={remove.isPending}
        >
          {remove.isPending ? 'Removing…' : 'Remove'}
        </AlertDialog.Action>
      </AlertDialog.Footer>
    </AlertDialog.Content>
  </AlertDialog.Root>
</AdminLayout>
