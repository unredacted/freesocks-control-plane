<script lang="ts">
  import { serversPaths } from './servers/lib/routes';
  import AdminLayout from './AdminLayout.svelte';
  import ConnectionModeEditor from './ConnectionModeEditor.svelte';
  import ConnectionModeFamilyEditor from './ConnectionModeFamilyEditor.svelte';
  import CountryPreferencesCard from './CountryPreferencesCard.svelte';
  import { Card, CardHeader, CardTitle, CardContent } from '@client/components/ui/card';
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
  import { cn } from '@client/lib/utils';
  import AdvancedFold from './servers/ui/AdvancedFold.svelte';
  import Chip from './servers/ui/Chip.svelte';
  import PageHeader from './servers/ui/PageHeader.svelte';
  import StatusPill from './servers/ui/StatusPill.svelte';
  import { modeLine, modesVerdict, servedPill } from './servers/lib/connectionModesWords';

  /**
   * Connection modes (`/admin/connection-modes`, its own leaf under Servers):
   * how members connect, as plain cards (docs/servers.md "Connection modes").
   *
   * Header: one sentence, what a new member gets (`modesVerdict`; it says so
   * when the default's pool has no node and members get another mode), and More
   * (Add a mode, Add a group, Set up FCP). Then one card per mode, by group:
   * its name, one line (`modeLine`), ONE state pill ("Served by N nodes", or
   * why not: `servedPill`, from the nodes a read saw in its pool), Default, and
   * Make default / Edit.
   *
   * Under Advanced: the groups and modes as the editor lists them (edit,
   * remove, placement per backend, order, the fallback and the censorship pick
   * live in the mode editor) and the country preferences. Placement POOLS are
   * set by the backend set-up and the node role; Settings, Mode pools shows them.
   */
  const catalog = adminConnectionModesQuery();
  const qc = useQueryClient();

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
    placed: m.placements.length > 0,
  });
  const verdict = $derived(
    catalog.data
      ? modesVerdict(modes.map(facts), (id) => {
          const m = modes.find((x) => x.id === id);
          return m ? adminModeFullName(m, families) : id;
        })
      : null,
  );
  let advancedOpen = $state(false);
  // The admin's pick while no node serves it: new members land on `isDefault` instead.
  let strandedDefault = $derived(
    modes.find((m) => m.configuredDefault === true && !m.isDefault) ?? null,
  );
  /** Why an enabled mode is not offered on a backend, in words (null: it is offered). */
  function placementWords(
    m: AdminConnectionMode,
    summary: AdminConnectionMode['placements'][number] | undefined,
  ): { text: string; warn: boolean } {
    if (!summary) return { text: 'no placement needed', warn: false };
    if (!summary.bound) return { text: 'no pool bound', warn: true };
    if (!summary.hasNode)
      return { text: `${summary.boundCount} bound, no node in its pool`, warn: m.enabled };
    return { text: `${summary.boundCount} bound`, warn: false };
  }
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
  <PageHeader title="Connection modes" verdict={verdict?.line ?? null}>
    {#snippet menu()}
      <DropdownMenu.Item onSelect={() => (creatingMode = true)} disabled={families.length === 0}>
        Add a mode
      </DropdownMenu.Item>
      <DropdownMenu.Item onSelect={() => (creatingFamily = true)}>Add a group</DropdownMenu.Item>
      <DropdownMenu.Separator />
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
    <div class="space-y-6">
      {#each sections as section (section.family?.id ?? '__orphans__')}
        {@const f = section.family}
        {#if section.children.length > 0}
          <section aria-label={f ? adminFamilyName(f) : 'No group'} data-slot="mode-group">
            <h2
              class="text-muted-foreground mb-2 text-[11.5px] font-semibold tracking-[0.06em] uppercase"
            >
              {f ? adminFamilyName(f) : 'No group'}
            </h2>
            <ul class="m-0 grid list-none grid-cols-1 gap-3 p-0 md:grid-cols-2 xl:grid-cols-3">
              {#each section.children as m (m.id)}
                {@const pill = servedPill(facts(m))}
                {@const Icon = resolveModeIcon(f?.iconId)}
                <li
                  class={cn(
                    'bg-card flex flex-col gap-3 rounded-xl border p-4',
                    !m.enabled && 'opacity-75',
                  )}
                  data-slot="mode-card"
                  data-mode={m.id}
                >
                  <div class="flex items-start gap-3">
                    <span
                      class="bg-primary/10 text-primary grid size-8 shrink-0 place-items-center rounded-lg"
                      aria-hidden="true"
                    >
                      <Icon class="size-4" />
                    </span>
                    <div class="min-w-0 flex-1">
                      <p class="m-0 flex flex-wrap items-center gap-1.5 text-sm font-semibold">
                        {adminModeName(m)}
                        {#if m.isDefault}
                          <Chip label="Default" tone="accent" />
                        {:else if m.configuredDefault}
                          <Chip label="Default, not served" tone="warn" />
                        {/if}
                      </p>
                      {#if modeLine(m)}
                        <p class="text-muted-foreground m-0 mt-0.5 text-[12.5px]">{modeLine(m)}</p>
                      {/if}
                    </div>
                  </div>
                  <div>
                    <StatusPill kind={pill.kind} label={pill.label} />
                  </div>
                  <div
                    class="border-border/70 -mx-4 mt-auto -mb-4 flex items-center justify-end gap-1 border-t px-3 py-2"
                  >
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
                    <Button size="sm" variant="outline" onclick={() => (editingMode = m)}>
                      Edit
                    </Button>
                  </div>
                </li>
              {/each}
            </ul>
          </section>
        {/if}
      {/each}
    </div>

    <AdvancedFold
      bind:open={advancedOpen}
      label="Advanced"
      hint="groups, placement, order, fallback, censorship pick, countries"
      class="mt-6"
    >
      <div class="space-y-4 pt-3">
        <div class="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" onclick={() => (creatingFamily = true)}>
            <Plus class="size-4" />
            Add a group
          </Button>
          <Button size="sm" onclick={() => (creatingMode = true)} disabled={families.length === 0}>
            <Plus class="size-4" />
            Add a mode
          </Button>
        </div>
        {#each sections as section (section.family?.id ?? '__orphans__')}
          {@const f = section.family}
          {@const FamIcon = f ? resolveModeIcon(f.iconId) : null}
          <Card>
            <CardHeader>
              <CardTitle class="text-lg flex items-center justify-between flex-wrap gap-2">
                <span class="flex items-center gap-2">
                  {#if FamIcon}<FamIcon class="size-4 text-primary" />{/if}
                  {#if f}
                    <span>{adminFamilyName(f)}</span>
                    <code class="text-xs font-normal text-muted-foreground">{f.id}</code>
                  {:else}
                    <span>No group</span>
                  {/if}
                </span>
                <span class="flex items-center gap-2">
                  {#if f && !f.enabled}
                    <span class="text-xs px-2 py-1 rounded bg-muted text-muted-foreground">
                      Disabled
                    </span>
                  {/if}
                  {#if f}
                    <Button size="sm" variant="outline" onclick={() => (editingFamily = f)}>
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={section.children.length > 0}
                      title={section.children.length > 0
                        ? 'Move or delete its modes first'
                        : undefined}
                      onclick={() => (pendingDelete = { kind: 'family', entity: f })}
                    >
                      Remove
                    </Button>
                  {/if}
                </span>
              </CardTitle>
              {#if f?.audience}
                <p class="text-xs text-muted-foreground">{f.audience}</p>
              {/if}
              {#if !f}
                <p class="text-xs text-muted-foreground">
                  These modes name a group that no longer exists. Members cannot get them until they
                  are moved to a group (Edit) or removed.
                </p>
              {/if}
            </CardHeader>
            <CardContent class="space-y-2">
              {#if section.children.length === 0}
                <p class="text-sm text-muted-foreground">
                  No modes yet. A group with no mode on is hidden from members.
                </p>
              {/if}
              {#each section.children as m (m.id)}
                <div
                  class="rounded-lg border border-border p-3 flex flex-wrap items-center justify-between gap-2"
                >
                  <div class="min-w-0">
                    <div class="flex items-center gap-2 flex-wrap text-sm">
                      <span class="font-semibold">{adminModeName(m)}</span>
                      <code class="text-xs text-muted-foreground">{m.id}</code>
                      <span class="text-xs px-1.5 py-0.5 rounded bg-primary/10 text-primary">
                        {m.deliveryStyle === 'rawConfig' ? 'raw config' : 'URL'}
                      </span>
                      {#if m.isDefault}
                        <span class="text-xs px-1.5 py-0.5 rounded bg-primary/10 text-primary">
                          {strandedDefault ? 'Default for now' : 'Default'}
                        </span>
                      {:else if m.configuredDefault}
                        <span
                          class="text-xs px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-600 dark:text-amber-400"
                        >
                          Default, not offered
                        </span>
                      {/if}
                      {#if m.isFamilyDefault}
                        <span class="text-xs px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                          group default
                        </span>
                      {/if}
                      {#if m.isCensorshipRecommended}
                        <span class="text-xs px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                          censorship pick
                        </span>
                      {/if}
                      {#if !m.enabled}
                        <span class="text-xs px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                          Disabled
                        </span>
                      {/if}
                    </div>
                    <div
                      class="mt-1 flex items-center gap-2 flex-wrap text-xs text-muted-foreground"
                    >
                      {#each m.backends as b (b)}
                        {@const words = placementWords(
                          m,
                          m.placements.find((p) => p.backendId === b),
                        )}
                        <span
                          class="rounded px-1.5 py-0.5 {words.warn
                            ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                            : 'bg-muted'}"
                        >
                          {ADMIN_BACKEND_LABELS[b as keyof typeof ADMIN_BACKEND_LABELS] ?? b}:
                          {words.text}
                        </span>
                      {/each}
                      <span class="tabular-nums">order {m.order}</span>
                    </div>
                  </div>
                  <div class="flex items-center gap-2">
                    <Button size="sm" variant="outline" onclick={() => (editingMode = m)}>
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      variant="destructive"
                      onclick={() => (pendingDelete = { kind: 'mode', entity: m })}
                    >
                      Remove
                    </Button>
                  </div>
                </div>
              {/each}
            </CardContent>
          </Card>
        {/each}
        <CountryPreferencesCard {modes} {families} />
      </div>
    </AdvancedFold>
  {/if}

  {#if creatingFamily}
    <ConnectionModeFamilyEditor
      onClose={() => (creatingFamily = false)}
      onSaved={() => {
        creatingFamily = false;
        invalidate();
      }}
    />
  {/if}
  {#if editingFamily}
    <ConnectionModeFamilyEditor
      family={editingFamily}
      onClose={() => (editingFamily = null)}
      onSaved={() => {
        editingFamily = null;
        invalidate();
      }}
    />
  {/if}
  {#if creatingMode}
    <ConnectionModeEditor
      {families}
      {modes}
      onClose={() => (creatingMode = false)}
      onSaved={() => {
        creatingMode = false;
        invalidate();
      }}
    />
  {/if}
  {#if editingMode}
    <ConnectionModeEditor
      mode={editingMode}
      {families}
      {modes}
      onClose={() => (editingMode = null)}
      onSaved={() => {
        editingMode = null;
        invalidate();
      }}
    />
  {/if}

  <AlertDialog.Root
    open={!!pendingDelete}
    onOpenChange={(o) => (o ? null : (pendingDelete = null))}
  >
    <AlertDialog.Content>
      <AlertDialog.Header>
        <AlertDialog.Title>
          Remove {pendingDelete?.kind === 'family' ? 'group' : 'mode'} "{pendingDelete?.entity.id}"?
        </AlertDialog.Title>
        <AlertDialog.Description>
          {#if pendingDelete?.kind === 'mode'}
            The server refuses while members are on this mode (disable it instead), or while it is
            the default. Its placement bindings are removed with it.
          {:else}
            The server refuses while the group still has modes.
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
