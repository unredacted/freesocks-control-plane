<script lang="ts">
  /**
   * The header's More menu of a node page: Edit, Restart (or Turn on), Pause
   * (turns the node off), Retire and the two removes. With `layout="list"` the
   * same actions are a list with one line each (Advanced, Pause or remove). Removing is two different things
   * and both are named: "Stop and remove" needs the node to be off already;
   * "Remove from the backend only" says that the node process may keep running.
   *
   * An enrolled node adds "Retire node…" after a separator (typed-name confirm
   * that says members lose it at once); the retirement's steps then show in
   * its activation section. Retiring is offered even when backend changes are
   * off (`canWrite` false): the menu then holds only that.
   *
   * With `onFront` the menu opens on "Front this node…" (a node nothing fronts
   * yet): the Front a node dialog, the same one Ways in opens.
   *
   * Props: slug, node, canWrite, intent (the enrolled node behind it, if any), onFront?
   */
  import { tick } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { toast } from 'svelte-sonner';
  import {
    deleteNode,
    invalidateServers,
    nodeAction,
    renameNode,
    retireNode,
    updateNode,
  } from '@client/lib/serversApi';
  import type { NodeIntentView, NodeView } from '../../../../../shared/contracts/servers';
  import ConfirmDialog from '../../edges/components/ConfirmDialog.svelte';
  import { codeOf, runWrite } from '../lib/run';
  import { retireConfirmWords, serverErrorWords } from '../lib/words';

  let {
    slug,
    node,
    canWrite = true,
    intent = null,
    layout = 'menu',
    onFront,
  }: {
    slug: string;
    node: NodeView;
    canWrite?: boolean;
    intent?: NodeIntentView | null;
    /** 'menu': the header's More menu; 'list': Advanced, Pause or remove (each action explained). */
    layout?: 'menu' | 'list';
    /** Front this node (the menu's first item; absent: not offered). */
    onFront?: () => void;
  } = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  let busy = $state(false);
  let restartOpen = $state(false);
  let offOpen = $state(false);
  let removeOpen = $state(false);
  let removeOnlyOpen = $state(false);
  let retireOpen = $state(false);
  let editOpen = $state(false);
  let name = $state('');
  let address = $state('');
  let port = $state('');
  let country = $state('');

  async function act(write: Parameters<typeof runWrite>[1]) {
    busy = true;
    try {
      await runWrite(qc, write);
    } finally {
      busy = false;
    }
  }

  let reviewing = $state(false);
  let original = $state<NodeView>();
  let editError = $state('');
  let heading = $state<HTMLElement>();
  let trigger = $state<HTMLButtonElement | null>(null);
  const stale = $derived(
    original &&
      (original.nodeUuid !== node.nodeUuid ||
        original.name !== node.name ||
        original.port !== node.port ||
        original.countryCode !== node.countryCode ||
        original.address !== node.address),
  );
  const changes = $derived(
    [
      { label: 'Name', from: node.name, to: name.trim() },
      { label: 'Address', from: node.address ?? '', to: address.trim() },
      {
        label: 'Port',
        from: String(node.port ?? ''),
        to: port.trim() ? String(Number(port)) : String(node.port ?? ''),
      },
      { label: 'Country code', from: node.countryCode ?? '', to: country.trim().toUpperCase() },
    ].filter((c) => c.from !== c.to),
  );
  async function step(review: boolean) {
    reviewing = review;
    editError = '';
    await tick();
    heading?.focus();
  }
  function startEdit() {
    original = node;
    reviewing = false;
    editError = '';
    name = node.name;
    address = node.address ?? '';
    port = node.port === null ? '' : String(node.port);
    country = node.countryCode ?? '';
    editOpen = true;
  }

  /**
   * Only what changed is sent: an untouched field cannot restart the node. A
   * new name is a rename of its own (it moves every reference to the name).
   */
  async function saveEdit() {
    if (busy || !canWrite || stale || !changes.length || !name.trim()) return;
    if (!reviewing) {
      await step(true);
      return;
    }
    const fields: Parameters<typeof updateNode>[2] = {};
    const newName = name.trim();
    if (address.trim() !== (node.address ?? '')) fields.address = address.trim();
    if (port.trim() !== '' && Number(port) !== node.port) fields.port = Number(port);
    if (country.trim().toUpperCase() !== (node.countryCode ?? ''))
      fields.countryCode = country.trim().toUpperCase();
    // One Save: a rename starts only when the rest of the edit went through
    // (or there was none), never after a refused one.
    if (Object.keys(fields).length > 0) {
      busy = true;
      let op: Awaited<ReturnType<typeof runWrite>> = null;
      try {
        op = await runWrite(qc, () => updateNode(slug, node.nodeUuid, fields));
      } finally {
        busy = false;
      }
      if (!op) {
        editError = 'Could not confirm the update. Check the backend before trying again.';
        return;
      }
      if (op.state === 'refused') {
        editError = 'The backend did not accept the changes. Review your entries and try again.';
        return;
      }
      if (op.state === 'outcome_unknown') {
        editOpen = false;
        return;
      }
    }
    if (newName !== node.name) await rename(newName);
    else editOpen = false;
  }

  async function rename(to: string) {
    busy = true;
    try {
      await renameNode(slug, node.nodeUuid, to);
      editOpen = false;
      toast.success(`Renaming ${node.name} to ${to}. Members keep connecting.`);
    } catch (e) {
      editError = serverErrorWords(codeOf(e));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }

  // A role-requested retirement is decided in the activation section instead.
  let retirable = $derived(!!intent && !intent.retirement);
  async function retire() {
    if (!intent || !retirable) return;
    retireOpen = false;
    busy = true;
    try {
      await retireNode(slug, intent.id);
      toast.success(`Retiring ${intent.name}. Members no longer get it.`);
    } catch (e) {
      toast.error(serverErrorWords(codeOf(e)));
    } finally {
      busy = false;
      invalidateServers(qc);
    }
  }

  let restarts = $derived(
    address.trim() !== (node.address ?? '') || (port.trim() !== '' && Number(port) !== node.port),
  );
</script>

{#if layout === 'list'}
  <!-- Advanced, Pause or remove: each action with what it does. -->
  <ul
    class="divide-border/70 divide-y text-[13.5px] max-sm:[&_button]:min-h-11"
    aria-label="Pause or remove"
  >
    {#if canWrite}
      {#if node.isDisabled}
        <li class="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-[18px]">
          <span class="min-w-0 flex-1 basis-60">
            <b class="font-semibold">Turn on</b>
            <span class="text-muted-foreground block">
              Re-enables this node on the backend. Check its status after turning it on.
            </span>
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onclick={() => act(() => nodeAction(slug, node.nodeUuid, 'enable'))}
          >
            Turn on
          </Button>
        </li>
      {:else}
        <li class="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-[18px]">
          <span class="min-w-0 flex-1 basis-60">
            <b class="font-semibold">Pause</b>
            <span class="text-muted-foreground block">
              Disconnects members until you turn the node back on. Their keys stay assigned.
            </span>
          </span>
          <Button size="sm" variant="outline" disabled={busy} onclick={() => (offOpen = true)}>
            Pause
          </Button>
        </li>
      {/if}
    {/if}
    {#if retirable}
      <li class="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-[18px]">
        <span class="min-w-0 flex-1 basis-60">
          <b class="font-semibold">Retire</b>
          <span class="text-muted-foreground block">
            Stops member access immediately. FCP removes the addresses and backend record, then
            waits for machine cleanup.
          </span>
        </span>
        <Button
          size="sm"
          variant="outline"
          class="text-destructive"
          disabled={busy}
          onclick={() => (retireOpen = true)}
        >
          Retire node…
        </Button>
      </li>
    {/if}
    {#if canWrite}
      {#if node.isDisabled}
        <li class="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-[18px]">
          <span class="min-w-0 flex-1 basis-60">
            <b class="font-semibold">Stop and remove</b>
            <span class="text-muted-foreground block">
              Removes the paused node from the backend.
            </span>
          </span>
          <Button
            size="sm"
            variant="outline"
            class="text-destructive"
            disabled={busy}
            onclick={() => (removeOpen = true)}
          >
            Stop and remove
          </Button>
        </li>
      {/if}
      <li class="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-[18px]">
        <span class="min-w-0 flex-1 basis-60">
          <b class="font-semibold">Remove from the backend only</b>
          <span class="text-muted-foreground block">
            Deletes the backend record. The process on the machine may keep running.
          </span>
        </span>
        <Button
          size="sm"
          variant="outline"
          class="text-destructive"
          disabled={busy}
          onclick={() => (removeOnlyOpen = true)}
        >
          Remove
        </Button>
      </li>
    {/if}
    {#if !canWrite && !retirable}
      <li class="text-muted-foreground px-4 py-3 sm:px-[18px]">
        Changes from here are off, so nothing on this node can be paused or removed here.
      </li>
    {/if}
  </ul>
{:else if canWrite || retirable || onFront}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger>
      {#snippet child({ props })}
        <Button {...props} bind:ref={trigger} variant="outline" disabled={busy}>
          More <ChevronDown aria-hidden="true" />
        </Button>
      {/snippet}
    </DropdownMenu.Trigger>
    <DropdownMenu.Content
      align="end"
      class="w-64 max-w-[calc(100vw-1rem)] max-sm:[&_[role=menuitem]]:min-h-11"
    >
      {#if onFront}
        <DropdownMenu.Item onSelect={onFront}>Front this node…</DropdownMenu.Item>
        {#if canWrite || retirable}<DropdownMenu.Separator />{/if}
      {/if}
      {#if canWrite}
        <DropdownMenu.Item onSelect={startEdit}>Edit or rename…</DropdownMenu.Item>
        {#if node.isDisabled}
          <DropdownMenu.Item onSelect={() => act(() => nodeAction(slug, node.nodeUuid, 'enable'))}>
            Turn on
          </DropdownMenu.Item>
        {:else}
          <DropdownMenu.Item onSelect={() => (restartOpen = true)}>Restart…</DropdownMenu.Item>
          <DropdownMenu.Item onSelect={() => (offOpen = true)}>Pause…</DropdownMenu.Item>
        {/if}
      {/if}
      {#if retirable}
        {#if canWrite}<DropdownMenu.Separator />{/if}
        <DropdownMenu.Item variant="destructive" onSelect={() => (retireOpen = true)}>
          Retire node…
        </DropdownMenu.Item>
      {/if}
      {#if canWrite}
        <DropdownMenu.Separator />
        {#if node.isDisabled}
          <DropdownMenu.Item variant="destructive" onSelect={() => (removeOpen = true)}>
            Stop and remove…
          </DropdownMenu.Item>
        {/if}
        <DropdownMenu.Item variant="destructive" onSelect={() => (removeOnlyOpen = true)}>
          Remove from the backend only…
        </DropdownMenu.Item>
      {/if}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{/if}

<ConfirmDialog
  bind:open={restartOpen}
  title={`Restart ${node.name}?`}
  body={`The backend last reported ${node.usersOnline} online. Restarting briefly disconnects them. Their apps should reconnect automatically.`}
  confirmLabel="Restart"
  onConfirm={() => {
    restartOpen = false;
    if (!canWrite || node.isDisabled) return;
    void act(() => nodeAction(slug, node.nodeUuid, 'restart'));
  }}
/>
<ConfirmDialog
  bind:open={offOpen}
  title={`Pause ${node.name}?`}
  body={`Members cannot connect through this node until you turn it on again. Their keys stay assigned. The backend last reported ${node.usersOnline} online.`}
  confirmLabel="Pause"
  danger
  onConfirm={() => {
    offOpen = false;
    if (!canWrite || node.isDisabled) return;
    void act(() => nodeAction(slug, node.nodeUuid, 'disable'));
  }}
/>
<ConfirmDialog
  bind:open={removeOpen}
  title={`Stop and remove ${node.name}?`}
  body="This node is paused. Removing its backend record keeps the node role from adding it back unless you ask."
  typed={node.name}
  confirmLabel="Stop and remove"
  danger
  onConfirm={() => {
    removeOpen = false;
    if (!node.isDisabled || !canWrite) return;
    void act(() => deleteNode(slug, node.nodeUuid, false));
  }}
/>
<ConfirmDialog
  bind:open={removeOnlyOpen}
  title={`Remove ${node.name} from the backend only?`}
  body="This deletes the backend record. The process may keep running on the machine. To stop it first, pause the node and choose Stop and remove."
  typed={node.name}
  confirmLabel="Remove from backend"
  danger
  onConfirm={() => {
    removeOnlyOpen = false;
    if (!canWrite) return;
    void act(() => deleteNode(slug, node.nodeUuid, true));
  }}
/>

{#if intent}
  <ConfirmDialog
    bind:open={retireOpen}
    title={`Retire ${intent.name}?`}
    body={retireConfirmWords(intent)}
    typed={intent.name}
    confirmLabel="Retire node"
    danger
    onConfirm={retire}
  />
{/if}

<Dialog.Root bind:open={editOpen}>
  <Dialog.Content
    onCloseAutoFocus={(event) => {
      if (trigger) {
        event.preventDefault();
        trigger.focus();
      }
    }}
    class="max-h-[90dvh] overflow-y-auto [overflow-wrap:anywhere] sm:max-w-md max-sm:[&_button]:min-h-11"
  >
    <Dialog.Header>
      <Dialog.Title class="pe-6">
        <span bind:this={heading} tabindex="-1">
          {reviewing ? 'Review changes to' : 'Edit'}
          {node.name}
        </span>
      </Dialog.Title>
      <Dialog.Description>
        These settings control how the backend reaches the node. Member addresses stay the same.
      </Dialog.Description>
    </Dialog.Header>
    <form
      class="space-y-3"
      onsubmit={(e) => {
        e.preventDefault();
        void saveEdit();
      }}
    >
      {#if reviewing}
        <dl class="divide-y rounded-lg border px-3" aria-label="Changes">
          {#each changes as change (change.label)}
            <div class="py-2">
              <dt class="text-muted-foreground text-xs">{change.label}</dt>
              <dd class="m-0 font-mono text-sm">
                {change.from || 'Unset'} → <strong>{change.to || 'Unset'}</strong>
              </dd>
            </div>
          {/each}
        </dl>
      {:else}
        <div class="space-y-1.5">
          <Label for={`${uid}-name`}>Name</Label>
          <Input
            id={`${uid}-name`}
            bind:value={name}
            required
            autocomplete="off"
            spellcheck={false}
          />
        </div>
        <div class="grid grid-cols-3 gap-3">
          <div class="col-span-2 space-y-1.5">
            <Label for={`${uid}-address`}>Address</Label>
            <Input
              id={`${uid}-address`}
              bind:value={address}
              autocomplete="off"
              spellcheck={false}
            />
          </div>
          <div class="space-y-1.5">
            <Label for={`${uid}-port`}>Port</Label>
            <Input
              id={`${uid}-port`}
              bind:value={port}
              inputmode="numeric"
              pattern={'[0-9]{1,5}'}
              autocomplete="off"
            />
          </div>
        </div>
        <div class="space-y-1.5">
          <Label for={`${uid}-country`}>Country code</Label>
          <Input
            id={`${uid}-country`}
            bind:value={country}
            maxlength={2}
            class="w-24 uppercase"
            autocomplete="off"
          />
        </div>
      {/if}
      {#if restarts}
        <p class="text-warning text-sm">
          Changing the address or port restarts the node and briefly disconnects members.
        </p>
      {/if}
      {#if name.trim() !== node.name}
        <p class="text-muted-foreground text-sm">
          FCP updates the name on the backend, addresses and assigned keys. The node role can still
          use the old name.
        </p>
      {/if}
      {#if stale || !canWrite}
        <p class="text-destructive" role="alert">
          The node or your permissions changed. Close this dialog and check the latest settings.
        </p>
      {:else if editError}
        <p class="text-destructive" role="alert">{editError}</p>
      {/if}
      <Dialog.Footer>
        {#if reviewing}<Button
            type="button"
            disabled={busy}
            variant="outline"
            onclick={() => step(false)}
          >
            Back
          </Button>{/if}
        <Button type="button" variant="outline" onclick={() => (editOpen = false)}>Cancel</Button>
        <Button
          type="submit"
          disabled={busy || !canWrite || !!stale || !changes.length || !name.trim()}
        >
          {busy ? 'Saving…' : reviewing ? 'Save changes' : 'Review changes'}
        </Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
