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
    placed: m.backends.includes('remnawave'),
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
  const temporary = $derived(modes.some((m) => m.configuredDefault && !m.isDefault));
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
      toast.success('Default mode updated');
    },
    onError: (err) => {
      toast.error('Could not set the default', { description: apiErrorMessage(err) });
    },
  }));
</script>

<AdminLayout>
  <PageHeader
    class="[overflow-wrap:anywhere] max-sm:[&_button]:min-h-11"
    title="Connection modes"
    verdict={verdict?.line ?? null}
  >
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
              {#if !f.enabled}<StatusPill kind="muted" label="Group off" />{/if}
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
                class="flex flex-wrap items-center gap-x-3 gap-y-1 lg:grid lg:grid-cols-[minmax(0,1fr)_14rem_12rem]"
              >
                <div class="min-w-0 flex-1 basis-52">
                  <div class="flex flex-wrap items-center gap-2">
                    <h3 class="font-semibold">{adminModeName(m)}</h3>
                    {#if m.isDefault && m.enabled && m.availableBackends.length}
                      <Chip label={temporary ? 'Default for now' : 'Default'} tone="accent" />
                    {:else if m.configuredDefault ?? m.isDefault}
                      <Chip label="Configured default" tone="warn" />
                    {/if}
                  </div>
                  {#if modeLine(m)}<p class="text-muted-foreground mt-1 text-[13px]">
                      {modeLine(m)}
                    </p>{/if}
                </div>
                <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <StatusPill kind={pill.kind} label={pill.label} />
                  {#if m.backends.includes('remnawave')}
                    <Link
                      href={serversPaths.pools() + '?mode=' + encodeURIComponent(m.id)}
                      class="text-primary inline-flex min-h-7 items-center text-[13px] font-semibold hover:underline max-sm:min-h-11"
                    >
                      {pool && !pool.bound
                        ? 'Assign groups'
                        : pool?.boundCount
                          ? pool.boundCount + ' ' + (pool.boundCount === 1 ? 'group' : 'groups')
                          : 'View pool'}
                    </Link>
                  {/if}
                  {#if m.backends.length > 1}
                    <p class="text-muted-foreground w-full text-xs">
                      Available on {m.availableBackends
                        .map(
                          (b) => ADMIN_BACKEND_LABELS[b as keyof typeof ADMIN_BACKEND_LABELS] ?? b,
                        )
                        .join(', ') || 'no backend'}
                    </p>
                  {/if}
                </div>
                <div class="ms-auto flex flex-wrap items-center justify-end gap-1">
                  {#if !(m.configuredDefault ?? m.isDefault) && m.enabled}
                    <Button
                      size="sm"
                      variant="ghost"
                      onclick={() => makeDefault.mutate(m.id)}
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
                                ? 'No node in pool'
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
