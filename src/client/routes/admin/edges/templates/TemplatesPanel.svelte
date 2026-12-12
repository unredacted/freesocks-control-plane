<script lang="ts">
  /**
   * The templates tables, their editor (a Sheet) and the delete dialog, shared
   * by "All templates" (`/admin/servers/providers/templates`) and an account's
   * Settings, under Advanced
   * (`/admin/servers/providers/:id?tab=settings&part=templates`).
   *
   * URL state: `?template=<id>` opens the editor, `?template=new` starts a new
   * one (on All templates with `&provider=<id>`; on an account, for its
   * provider).
   *
   * Props:
   *   account?: EdgeProviderAccountAdmin | null   an account's tab: only the templates it can
   *                                               use, with the one in use ("Role here")
   *   provider?: EdgeProviderId | null            All templates: show one provider only
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import Card from '../../servers/ui/Card.svelte';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import * as Sheet from '@client/components/ui/sheet';
  import * as Table from '@client/components/ui/table';
  import Link from '@client/components/Link.svelte';
  import {
    EDGE_PROVIDER_IDS,
    type EdgeProviderAccountAdmin,
    type EdgeProviderId,
    type EdgeTemplateAdmin,
  } from '../../../../../shared/contracts/edges';
  import {
    deleteTemplate,
    invalidateProviders,
    providersQuery,
    templatesQuery,
  } from '../../../../lib/edgesApi';
  import { searchParam, setSearchParams } from '../../../../lib/urlState.svelte';
  import AdminListState from '../../AdminListState.svelte';
  import { providerLabel } from '../lib/format';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
  import DeleteDialog from '../providers/DeleteDialog.svelte';
  import TemplateEditor from './TemplateEditor.svelte';
  import { availableTo } from './list';
  import { asParams, changedKeys, effectiveTemplate, qualificationState } from './params';

  interface Props {
    account?: EdgeProviderAccountAdmin | null;
    provider?: EdgeProviderId | null;
  }
  let { account = null, provider = null }: Props = $props();

  const qc = useQueryClient();
  const templates = templatesQuery();
  const providers = providersQuery();
  const templateParam = searchParam('template');
  const providerParam = searchParam('provider');

  const isProvider = (v: string): v is EdgeProviderId =>
    (EDGE_PROVIDER_IDS as readonly string[]).includes(v);

  const all = $derived(templates.data?.templates ?? []);
  const schemas = $derived(templates.data?.schemas ?? {});
  const accounts = $derived(providers.data?.accounts ?? []);
  const accountName = (id: string) =>
    accounts.find((a) => a.id === id)?.name ??
    (providers.data ? 'a removed account' : 'name unavailable');

  /** One group per provider (All templates), or the account's provider with what it can use. */
  const groups = $derived(
    account
      ? [
          {
            provider: account.provider,
            templates: availableTo(all, account),
          },
        ]
      : EDGE_PROVIDER_IDS.filter((p) => schemas[p] !== undefined)
          .filter((p) => !provider || provider === p)
          .map((p) => ({
            provider: p,
            templates: all.filter((t) => t.provider === p),
          })),
  );

  const populated = $derived(groups.filter((g) => g.templates.length || account || provider));
  const unused = $derived(groups.filter((g) => !g.templates.length && !account && !provider));
  const defaults = $derived(
    accounts.map((a) => ({ account: a, id: effectiveTemplate(all, a)?.id })),
  );
  const overrides = $derived(
    accounts.flatMap((a) =>
      (a.locations ?? [])
        .filter((l) => l.defaultTemplateId)
        .map((l) => ({
          accountId: a.id,
          name: a.name,
          location: l.label,
          id: l.defaultTemplateId,
        })),
    ),
  );

  // --- the account's template in use ----------------------------------------------------------------
  const inUse = $derived(account ? effectiveTemplate(all, account) : null);
  const stale = $derived(account ? qualificationState(account, all).state === 'stale' : false);

  const hrefOf = (id: string) =>
    account
      ? edgesPaths.provider(account.id, { tab: 'settings', part: 'templates', template: id })
      : edgesPaths.templates({ template: id });

  // --- editor (Sheet) ------------------------------------------------------------------------------
  const editing = $derived<EdgeTemplateAdmin | null>(
    all.find((t) => t.id === templateParam.value) ?? null,
  );
  const newProvider = $derived<EdgeProviderId | null>(
    account ? account.provider : isProvider(providerParam.value) ? providerParam.value : null,
  );
  const creating = $derived(templateParam.value === 'new' && newProvider !== null);
  const editorProvider = $derived<EdgeProviderId | null>(
    editing ? editing.provider : creating ? newProvider : null,
  );
  const editorSchema = $derived(editorProvider ? (schemas[editorProvider] ?? null) : null);
  const sheetOpen = $derived(templateParam.value !== '');
  const openEditor = (id: string) => (templateParam.value = id);
  const openNew = (p: EdgeProviderId) =>
    account ? (templateParam.value = 'new') : setSearchParams({ template: 'new', provider: p });
  function closeEditor() {
    if (account) templateParam.value = null;
    else setSearchParams({ template: null, provider: creating ? null : providerParam.value });
  }

  // --- usage of a template ------------------------------------------------------------------------
  const namedBy = (t: EdgeTemplateAdmin) => accounts.filter((a) => a.defaultTemplateId === t.id);

  let deleting = $state<EdgeTemplateAdmin | null>(null);
  let deleteOpen = $state(false);
  function askDelete(t: EdgeTemplateAdmin) {
    deleting = t;
    deleteOpen = true;
  }
  function afterDelete() {
    invalidateProviders(qc);
    toast.success('Template deleted');
    if (deleting && templateParam.value === deleting.id) closeEditor();
    deleting = null;
  }
  const deletingUsers = $derived(deleting ? namedBy(deleting) : []);
</script>

{#if templates.isPending}
  <div class="space-y-3" role="status">
    <span class="sr-only">Loading templates</span>
    <Skeleton class="h-32 w-full" />
    {#if !account}<Skeleton class="h-32 w-full" />{/if}
  </div>
{:else if templates.isError}
  <AdminListState error={templates.error} onRetry={() => void templates.refetch()} />
{:else if all.length === 0 && !account}
  <AdminListState
    emptyText="No templates yet. Create defaults to start with one editable template per provider."
  />
{:else}
  <div class="space-y-4">
    {#if providers.isError}
      <AdminListState error={providers.error} onRetry={() => void providers.refetch()} />
    {/if}
    {#each populated as g (g.provider)}
      <Card label={account ? 'Templates' : providerLabel(g.provider)} count={g.templates.length}>
        {#snippet right()}
          <Button
            size="sm"
            variant="outline"
            class="max-sm:min-h-11"
            onclick={() => openNew(g.provider)}
          >
            New template
          </Button>
        {/snippet}
        {#if account}
          <p class="text-muted-foreground px-4 pb-3 text-[13px]">
            Choose the account default under
            <Link
              class="text-primary underline"
              href={edgesPaths.provider(account.id, { tab: 'settings', part: 'limits' })}
            >
              Limits and template
            </Link>. A location can use its own template.
          </p>
        {/if}
        <div class="px-3 pb-2">
          {#if g.templates.length === 0}
            <p class="text-muted-foreground px-1 pb-2 text-sm">
              New addresses use the built-in settings. Create a template to customize them.
            </p>
          {:else}
            <Table.Root
              class="max-lg:block max-lg:[&_td]:px-1 max-lg:[&_td]:py-0.5 max-lg:[&_tbody]:block"
            >
              <Table.Header class="max-lg:sr-only">
                <Table.Row>
                  <Table.Head>Name</Table.Head>
                  <Table.Head>Available to</Table.Head>
                  <Table.Head>{account ? 'Role here' : 'Default for'}</Table.Head>
                  <Table.Head>Changed</Table.Head>
                  <Table.Head><span class="sr-only">Actions</span></Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {#each g.templates as t (t.id)}
                  {@const schema = schemas[g.provider]}
                  {@const diff = schema
                    ? changedKeys(asParams(t.params), schema.defaults, schema.fields).length
                    : 0}
                  {@const users = defaults.filter((d) => d.id === t.id).map((d) => d.account.name)}
                  {@const places = overrides.filter(
                    (o) => o.id === t.id && (!account || o.accountId === account.id),
                  )}
                  <Table.Row
                    class="border-t text-[13px] [overflow-wrap:anywhere] max-lg:grid max-lg:py-2"
                  >
                    <Table.Cell>
                      <Link
                        href={hrefOf(t.id)}
                        class="text-primary inline-flex items-center font-semibold hover:underline max-sm:min-h-11"
                      >
                        {t.name}
                      </Link>
                      {#if t.isDefault}<Badge variant="info" class="ms-2">Default</Badge>{/if}
                      <div class="text-muted-foreground text-xs">
                        {diff === 0
                          ? 'Provider defaults'
                          : `${diff} custom setting${diff === 1 ? '' : 's'}`}
                      </div>
                    </Table.Cell>
                    <Table.Cell>
                      {#if t.accountId === null}
                        Every account
                      {:else if account && t.accountId === account.id}
                        Only this account
                      {:else}
                        Only {accountName(t.accountId)}
                      {/if}
                    </Table.Cell>
                    <Table.Cell>
                      {#if account}
                        {#if inUse?.id === t.id}
                          <Badge variant="success">In use</Badge>
                          {#if stale}<span class="text-warning">
                              Changed since trust was granted
                            </span>{/if}
                        {:else if places.length === 0}
                          <span class="text-muted-foreground">Available</span>
                        {/if}
                      {:else if !providers.data}
                        Account details unavailable
                      {:else}
                        {#if users.length}
                          <span class="text-muted-foreground me-1 lg:hidden">
                            Default for
                          </span>{users.join(', ')}
                        {:else}
                          <span class="lg:hidden">Not an account default</span>
                          <span class="hidden lg:inline">No accounts</span>
                        {/if}
                      {/if}
                      {#each places as place}
                        <div>{account ? 'Location' : place.name} · {place.location}</div>
                      {/each}
                    </Table.Cell>
                    <Table.Cell class="text-muted-foreground" title={t.updatedAt}>
                      <span class="me-1 lg:hidden">Changed</span>{relativeTime(t.updatedAt)}
                    </Table.Cell>
                    <Table.Cell class="lg:text-right">
                      <DropdownMenu.Root>
                        <DropdownMenu.Trigger>
                          {#snippet child({ props })}
                            <Button
                              {...props}
                              variant="ghost"
                              size="sm"
                              class="px-2 max-sm:min-h-11"
                            >
                              Actions<span class="sr-only"> for {t.name}</span>
                            </Button>
                          {/snippet}
                        </DropdownMenu.Trigger>
                        <DropdownMenu.Content align="end">
                          <DropdownMenu.Item onSelect={() => openEditor(t.id)}>
                            Edit
                          </DropdownMenu.Item>
                          <DropdownMenu.Separator />
                          <DropdownMenu.Item class="text-destructive" onSelect={() => askDelete(t)}>
                            Delete
                          </DropdownMenu.Item>
                        </DropdownMenu.Content>
                      </DropdownMenu.Root>
                    </Table.Cell>
                  </Table.Row>
                {/each}
              </Table.Body>
            </Table.Root>
          {/if}
        </div>
      </Card>
    {/each}
    {#if unused.length}
      <Card label="Providers without templates">
        <p class="text-muted-foreground px-4 pb-3 text-[13px]">
          These providers use built-in settings.
        </p>
        <ul class="m-0 grid list-none gap-x-6 px-4 pb-2 sm:grid-cols-2">
          {#each unused as g (g.provider)}
            <li class="flex flex-wrap items-center justify-between gap-2 border-t py-1.5 text-sm">
              {providerLabel(g.provider)}
              <Button
                size="sm"
                variant="ghost"
                class="text-primary max-sm:min-h-11"
                onclick={() => openNew(g.provider)}
              >
                New template<span class="sr-only"> for {providerLabel(g.provider)}</span>
              </Button>
            </li>
          {/each}
        </ul>
      </Card>
    {/if}
  </div>
{/if}

<Sheet.Root
  open={sheetOpen}
  onOpenChange={(o) => {
    if (!o) closeEditor();
  }}
>
  <Sheet.Content side="right" class="gap-0 sm:max-w-2xl">
    <Sheet.Header class="border-b">
      <Sheet.Title>
        {editing ? `Template ${editing.name}` : 'New template'}
      </Sheet.Title>
      <Sheet.Description>
        {editorProvider
          ? `${providerLabel(editorProvider)} settings for new addresses. Changing active parameters can clear trust.`
          : 'Template parameters.'}
      </Sheet.Description>
    </Sheet.Header>
    <div class="flex-1 overflow-y-auto p-4">
      {#if templates.isPending}
        <Skeleton class="h-40 w-full" />
      {:else if editorProvider && editorSchema}
        {#key templateParam.value}
          <TemplateEditor
            template={editing}
            provider={editorProvider}
            schema={editorSchema}
            accounts={accounts
              .filter((a) => a.provider === editorProvider)
              .map((a) => ({ id: a.id, name: a.name }))}
            onsaved={() => closeEditor()}
            ondelete={editing ? () => askDelete(editing) : undefined}
            oncancel={closeEditor}
          />
        {/key}
      {:else}
        <AdminListState
          emptyText="This template no longer exists. Close this panel and pick another."
        />
      {/if}
    </div>
  </Sheet.Content>
</Sheet.Root>

<DeleteDialog
  bind:open={deleteOpen}
  kind="template"
  name={deleting?.name ?? ''}
  body="Addresses in use keep their parameters. New addresses use another template."
  run={() => deleteTemplate(deleting!.id)}
  ondeleted={afterDelete}
>
  {#if deletingUsers.length > 0}
    <p>
      {deletingUsers.map((a) => a.name).join(', ')}
      {deletingUsers.length === 1 ? 'names' : 'name'} this template. After the delete
      {deletingUsers.length === 1 ? 'it falls' : 'they fall'} back to the provider default and must be
      trusted again.
    </p>
  {/if}
</DeleteDialog>
