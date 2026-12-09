<script lang="ts">
  /**
   * Settings -> Backends (`/admin/servers/settings/backends[?backend=<slug>]`):
   * the backends keys are issued on, as compact cards (components/
   * BackendSettingsCard.svelte, the same shape as the cards on Nodes): edit,
   * remove, its nodes and, for a Remnawave backend, its mode groups. Add a
   * backend is the stepped dialog Nodes opens (components/AddBackendDialog.svelte);
   * Edit is the full editor. Under the cards, what holds for every backend:
   * the node logging privacy check and the egress routes (sites sent out
   * through WARP). `?backend=` (Mode pools links here) marks one card and
   * brings it into view.
   */
  import { tick } from 'svelte';
  import type { z } from 'zod';
  import Plus from '@lucide/svelte/icons/plus';
  import Server from '@lucide/svelte/icons/server';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { z as zod } from 'zod';
  import BackendServerEditor from '../BackendServerEditor.svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Button } from '@client/components/ui/button';
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import { apiClient } from '@client/lib/api';
  import { apiErrorMessage } from '@client/lib/errors';
  import { EDGE_PROVIDER_META } from '@client/lib/edgeProviderMeta';
  import { providersQuery } from '@client/lib/edgesApi';
  import { invalidateServers } from '@client/lib/serversApi';
  import AdminListState from '../AdminListState.svelte';
  import { adminBackendServersQuery, queryKeys } from '@client/lib/queries';
  import { BackendServerAdmin } from '@shared/contracts/admin';
  import { searchParam } from '@client/lib/urlState.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import AddBackendDialog from './components/AddBackendDialog.svelte';
  import BackendSettingsCard from './components/BackendSettingsCard.svelte';
  import LoggingPrivacyCard from './components/LoggingPrivacyCard.svelte';
  import EgressRoutesCard from './components/EgressRoutesCard.svelte';
  import { BACKENDS_PAGE } from './lib/backendSettingsWords';
  import { backendTypeLabel } from './lib/nodesPageWords';

  type Server = z.infer<typeof BackendServerAdmin>;
  const servers = adminBackendServersQuery();
  const providers = providersQuery();
  const qc = useQueryClient();
  const now = $derived(servers.dataUpdatedAt || Date.now());

  // `?backend=<slug>`: scroll to that card once the list is there, and mark it.
  const wanted = searchParam('backend', '');
  let scrolledTo: string | null = null;
  $effect(() => {
    const slug = wanted.value;
    if (!slug || !servers.data || scrolledTo === slug) return;
    scrolledTo = slug;
    const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    void tick().then(() =>
      document
        .getElementById(`backend-${slug}`)
        ?.scrollIntoView({ block: 'start', behavior: smooth ? 'smooth' : 'auto' }),
    );
  });

  // DNS accounts for node hostnames (Add a backend's setup step), switched-on first.
  const originAccounts = $derived(
    (providers.data?.accounts ?? [])
      .filter((a) => EDGE_PROVIDER_META[a.provider].providesDns)
      .sort((a, b) => Number(b.enabled) - Number(a.enabled))
      .map((a) => ({ id: a.id, name: a.name, enabled: a.enabled, locations: a.locations })),
  );

  let editing = $state<Server | null>(null);
  let adding = $state(false);
  let pendingDelete = $state<Server | null>(null);

  const remove = createMutation(() => ({
    mutationFn: async (id: string) => {
      await apiClient.delete(
        `/api/v1/admin/backend-servers/${id}`,
        zod.object({ ok: zod.boolean() }),
      );
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.adminBackendServers });
      invalidateServers(qc);
      pendingDelete = null;
      toast.success('Backend removed');
    },
    onError: (err) => {
      toast.error('Could not remove the backend', { description: apiErrorMessage(err) });
    },
  }));
</script>

<PageHeader title={BACKENDS_PAGE.title}>
  {#snippet meta()}<span>{BACKENDS_PAGE.meta}</span>{/snippet}
  {#snippet primary()}
    <Button onclick={() => (adding = true)}>
      <Plus class="size-4" aria-hidden="true" />
      {BACKENDS_PAGE.add}
    </Button>
  {/snippet}
</PageHeader>

<div class="space-y-8">
  {#if servers.isPending}
    <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
      {#each [0, 1, 2] as i (i)}<Skeleton class="h-[104px] rounded-xl" />{/each}
    </div>
  {:else if servers.isError}
    <AdminListState error={servers.error} onRetry={() => void servers.refetch()} />
  {:else if (servers.data?.length ?? 0) === 0}
    <EmptyState
      icon={Server}
      title={BACKENDS_PAGE.empty.title}
      body={BACKENDS_PAGE.empty.body}
      action={{ label: BACKENDS_PAGE.add, onclick: () => (adding = true) }}
    />
  {:else}
    <ul class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3" aria-label="Backends">
      {#each servers.data ?? [] as s (s.id)}
        <li class="contents">
          <BackendSettingsCard
            server={s}
            typeLabel={backendTypeLabel(s.backend)}
            {now}
            marked={wanted.value === s.slug}
            onEdit={() => (editing = s)}
            onRemove={() => (pendingDelete = s)}
          />
        </li>
      {/each}
    </ul>
  {/if}

  <section class="space-y-4" aria-labelledby="backends-every">
    <h2
      id="backends-every"
      class="text-muted-foreground m-0 text-[11.5px] font-bold tracking-[0.07em] uppercase"
    >
      {BACKENDS_PAGE.everyBackend}
    </h2>
    <LoggingPrivacyCard />
    <EgressRoutesCard />
  </section>
</div>

<AddBackendDialog
  bind:open={adding}
  accounts={originAccounts}
  onDone={() => {
    void qc.invalidateQueries({ queryKey: queryKeys.adminBackendServers });
    invalidateServers(qc);
  }}
/>
{#if editing}
  <BackendServerEditor
    server={editing}
    onClose={() => (editing = null)}
    onSaved={() => {
      editing = null;
      void qc.invalidateQueries({ queryKey: queryKeys.adminBackendServers });
    }}
  />
{/if}

<AlertDialog.Root open={!!pendingDelete} onOpenChange={(o) => (o ? null : (pendingDelete = null))}>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title>Remove "{pendingDelete?.name}"?</AlertDialog.Title>
      <AlertDialog.Description>
        Keys on it keep working, but making them again fails. Move members off it first.
      </AlertDialog.Description>
    </AlertDialog.Header>
    <AlertDialog.Footer>
      <AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
      <AlertDialog.Action
        onclick={() => pendingDelete && remove.mutate(pendingDelete.id)}
        disabled={remove.isPending}
      >
        {remove.isPending ? 'Removing…' : 'Remove'}
      </AlertDialog.Action>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
