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
  import { originAccountsOf } from './lib/setupChange';
  import { providersQuery } from '@client/lib/edgesApi';
  import Link from '@client/components/Link.svelte';
  import { serversPaths } from './lib/routes';
  import { supportsSetup } from './setup/setupModel';
  import { invalidateServers, serverSummaryQuery } from '@client/lib/serversApi';
  import AdminListState from '../AdminListState.svelte';
  import { adminBackendServersQuery, queryKeys } from '@client/lib/queries';
  import { BackendServerAdmin } from '@shared/contracts/admin';
  import { searchParam } from '@client/lib/urlState.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import AddBackendDialog from './components/AddBackendDialog.svelte';
  import InventoryFilter from './components/InventoryFilter.svelte';
  import BackendSettingsCard from './components/BackendSettingsCard.svelte';
  import LoggingPrivacyCard from './components/LoggingPrivacyCard.svelte';
  import EgressRoutesCard from './components/EgressRoutesCard.svelte';
  import { backendHealth, BACKENDS_PAGE } from './lib/backendSettingsWords';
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
    if (!slug) {
      scrolledTo = null;
      return;
    }
    if (!servers.data?.some((s) => s.slug === slug) || scrolledTo === slug) return;
    scrolledTo = slug;
    const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    void tick().then(() =>
      document
        .getElementById(`backend-${slug}`)
        ?.scrollIntoView({ block: 'start', behavior: smooth ? 'smooth' : 'auto' }),
    );
  });

  // DNS accounts for node hostnames (Add a backend's setup step), switched-on first.
  const originAccounts = $derived(originAccountsOf(providers.data?.accounts ?? []));
  const empty = $derived(servers.data?.length === 0);
  const summary = serverSummaryQuery();
  const panels = $derived(summary.data?.instances.filter(supportsSetup) ?? []);
  const applicable = $derived(!empty && panels.some((p) => p.setUp));
  const incomplete = (s: Server) => panels.some((p) => p.slug === s.slug && !p.setUp);
  const tools = searchParam('tools');
  const missing = $derived(
    wanted.value && servers.data && !servers.data.some((s) => s.slug === wanted.value),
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
  }));
</script>

<PageHeader title={BACKENDS_PAGE.title}>
  {#snippet meta()}{#if !empty}<span>{BACKENDS_PAGE.meta}</span>{/if}{/snippet}
  {#snippet primary()}
    {#if servers.data?.length}<Button class="max-sm:min-h-11" onclick={() => (adding = true)}>
        <Plus class="size-4" aria-hidden="true" />
        {BACKENDS_PAGE.add}
      </Button>{/if}
  {/snippet}
</PageHeader>

<div class="space-y-5 [overflow-wrap:anywhere]">
  {#if missing}<p class="text-warning text-sm" role="status">
      The linked backend is no longer listed. <button
        type="button"
        class="min-h-11 underline"
        onclick={() => (wanted.value = '')}
      >
        Clear selection
      </button>
    </p>{/if}
  {#if servers.isPending}
    <div class="grid gap-2">
      {#each [0, 1, 2] as i (i)}<Skeleton class="h-[104px] rounded-xl" />{/each}
    </div>
  {:else if servers.isError}
    <AdminListState error={servers.error} onRetry={() => void servers.refetch()} />
  {:else if empty}
    <EmptyState
      icon={Server}
      title={BACKENDS_PAGE.empty.title}
      body={BACKENDS_PAGE.empty.body}
      action={{ label: 'Set up FCP', href: serversPaths.setup() }}
    />
  {:else}
    {#key wanted.value}
      <InventoryFilter
        rows={servers.data ?? []}
        noun="backends"
        placeholder="Name, slug, type or location"
        fields={(s) => [s.name, s.slug, backendTypeLabel(s.backend), s.location, s.locationLabel]}
        filters={{
          'Setup incomplete': incomplete,
          'Check needed': (s) =>
            s.isActive && backendHealth(s.lastHealthOkAt, true, now).tone !== 'ok',
          'At capacity': (s) => s.maxKeys != null && s.keyCount >= s.maxKeys,
          Off: (s) => !s.isActive,
        }}
      >
        {#snippet children(visible)}
          <ul class="bg-card divide-y rounded-xl border" aria-label="Backends">
            {#each visible as s (s.id)}
              <li>
                <BackendSettingsCard
                  server={s}
                  resume={incomplete(s)}
                  typeLabel={backendTypeLabel(s.backend)}
                  {now}
                  marked={wanted.value === s.slug}
                  onEdit={() => (editing = s)}
                  onRemove={() => {
                    remove.reset();
                    pendingDelete = s;
                  }}
                />
              </li>
            {/each}
          </ul>
        {/snippet}
      </InventoryFilter>
    {/key}
  {/if}

  {#if !applicable}
    <Link
      class="text-primary inline-flex min-h-11 items-center text-sm underline underline-offset-4"
      href={serversPaths.backends({ backend: wanted.value, globalTools: tools.value !== 'global' })}
      aria-expanded={tools.value === 'global'}
    >
      {tools.value === 'global'
        ? 'Hide logging and egress settings'
        : 'Show logging and egress settings for all backends'}
    </Link>
  {/if}
  {#if applicable || tools.value === 'global'}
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
  {/if}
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
      invalidateServers(qc);
      void qc.invalidateQueries({ queryKey: queryKeys.adminBackendServers });
    }}
  />
{/if}

<AlertDialog.Root
  open={!!pendingDelete}
  onOpenChange={(o) => {
    if (!o && !remove.isPending) pendingDelete = null;
  }}
>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title class="[overflow-wrap:anywhere]">
        Remove "{pendingDelete?.name}"?
      </AlertDialog.Title>
      <AlertDialog.Description>
        FCP reports {pendingDelete?.keyCount}
        {pendingDelete?.keyCount === 1 ? 'key' : 'keys'} on this backend. Move or revoke remaining keys,
        remove fronting and retire managed nodes first. Removal deletes this backend’s setup and history
        in FCP.
      </AlertDialog.Description>
    </AlertDialog.Header>
    {#if remove.isError}
      <p class="text-destructive text-sm" role="alert">
        Could not remove the backend. {apiErrorMessage(remove.error)}
      </p>
    {/if}
    <AlertDialog.Footer class="[&_button]:max-sm:min-h-11">
      <AlertDialog.Cancel disabled={remove.isPending}>Cancel</AlertDialog.Cancel>
      <Button
        variant="destructive"
        onclick={() => pendingDelete && remove.mutate(pendingDelete.id)}
        disabled={remove.isPending}
      >
        {remove.isPending ? 'Removing…' : 'Remove'}
      </Button>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
