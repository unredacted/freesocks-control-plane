<script lang="ts">
  /**
   * Move one transport to another port: write, preview (which nodes must let the
   * new port in, and who confirms each), then stage. Nothing is sent until every
   * node has confirmed its firewall: the node role reports it on its next run,
   * an admin confirms a node no role runs (docs/servers.md "Firewall
   * acknowledgement"). The nodes on the transport then close for maintenance
   * and come back once verified and approved on the new port.
   *
   * Props: open (bindable), slug, profileUuid, transport
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { invalidateServers, previewProfilePatch, stagePortChange } from '@client/lib/serversApi';
  import type { ProfilePatchPreview, TransportView } from '../../../../../shared/contracts/servers';
  import { portChangeTitle, portLabel, portChangeWords } from '../lib/words';
  import { DIALOG_FIT, STICKY_FOOTER } from '../../edges/lib/dialogLayout';
  import TransportNotice from './TransportNotice.svelte';
  import { transportIssue, type TransportIssue } from '../lib/transportEdit';

  interface Props {
    open: boolean;
    slug: string;
    profileUuid: string;
    inbound: TransportView;
  }
  let { open = $bindable(false), slug, profileUuid, inbound }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  let port = $state('');
  let preview = $state<ProfilePatchPreview | null>(null);
  let typed = $state('');
  let unmanaged = $state<'hold' | 'acknowledge'>('hold');
  let busy = $state(false);
  let issue = $state<TransportIssue | null>(null);
  let title = $state<HTMLDivElement | null>(null);

  $effect(() => {
    if (!open) return;
    issue = null;
    port = '';
    preview = null;
    typed = '';
    unmanaged = 'hold';
  });

  let portOk = $derived(/^\d{1,5}$/.test(port.trim()) && +port >= 1 && +port <= 65535);
  let fw = $derived(preview?.firewall ?? null);
  // Nodes FCP does not manage need a treatment, as for every shared change.
  let unenrolled = $derived(fw?.nodes.filter((n) => !n.enrolled) ?? []);
  // More than one node restarting is a typed confirmation, as for every profile edit.
  let needsTyped = $derived((fw?.nodes.length ?? 0) > 1);
  let canStage = $derived(!!preview?.changed && (!needsTyped || typed.trim() === inbound.tag));

  async function doPreview() {
    if (!portOk || busy || issue?.uncertain) return;
    issue = null;
    typed = '';
    unmanaged = 'hold';
    busy = true;
    try {
      preview = await previewProfilePatch(slug, profileUuid, [
        { op: 'setInboundPort', transportTag: inbound.tag, port: Number(port) },
      ]);
    } catch (e) {
      issue = transportIssue(e);
    } finally {
      title?.focus();
      busy = false;
    }
  }

  async function stage() {
    if (!preview || !canStage || busy) return;
    busy = true;
    try {
      const change = await stagePortChange(
        slug,
        profileUuid,
        preview,
        unenrolled.length > 0 ? unmanaged : undefined,
      );
      if (
        change.op?.state === 'outcome_unknown' ||
        change.state === 'refused' ||
        change.state === 'recovered'
      ) {
        issue =
          change.op?.state === 'outcome_unknown'
            ? { message: 'The backend has not confirmed the port change.', uncertain: true }
            : { message: portChangeWords(change).sentence, uncertain: false };
        preview = null;
      } else {
        toast.success(
          change.state === 'waiting'
            ? 'Port change staged. Check each firewall below.'
            : portChangeTitle(change),
        );
        open = false;
      }
    } catch (e) {
      issue = transportIssue(e, true);
      preview = null;
    } finally {
      busy = false;
      if (issue) title?.focus();
      invalidateServers(qc);
    }
  }
</script>

<Dialog.Root
  {open}
  onOpenChange={(next) => {
    if (!busy) open = next;
  }}
>
  <Dialog.Content
    class={`${DIALOG_FIT} sm:max-w-lg [overflow-wrap:anywhere] max-sm:[&_[data-slot=dialog-footer]_button]:min-h-11`}
    showCloseButton={!busy}
  >
    <Dialog.Header class="pe-8">
      <Dialog.Title bind:ref={title} tabindex={-1} class="outline-none">
        {preview ? 'Review port change' : 'Change listening port'}
      </Dialog.Title>
      <Dialog.Description>
        <b>{inbound.tag}</b> · {#if preview?.changed}
          {inbound.port} → {portLabel(fw?.port ?? Number(port), fw?.protocol)}
          · {preview.profileName}
        {:else}
          Currently on port {inbound.port}. Every node serving this transport moves together.
        {/if}
      </Dialog.Description>
    </Dialog.Header>

    {#if issue}<TransportNotice {issue} {slug} />{/if}
    {#if !preview}
      <div class="space-y-1.5">
        <Label for={uid}>New port</Label>
        <Input
          id={uid}
          bind:value={port}
          inputmode="numeric"
          placeholder="8443"
          autocomplete="off"
          disabled={busy || issue?.uncertain}
          aria-invalid={!!port && !portOk}
          aria-describedby={`${uid}-hint`}
        />
        <p
          id={`${uid}-hint`}
          class={port && !portOk ? 'text-destructive' : 'text-muted-foreground'}
        >
          {port && !portOk
            ? 'Enter a number from 1 to 65535.'
            : 'Preview the affected nodes and addresses before making changes.'}
        </p>
      </div>
    {:else if !preview.changed}
      <p role="status">This transport already listens on that port. Nothing will change.</p>
    {:else}
      <div class="grid min-w-0 grid-cols-1 gap-3 text-sm" aria-live="polite">
        {#if fw && fw.nodes.length}
          <p>
            Members keep port {inbound.port} until every firewall allows {portLabel(
              fw.port,
              fw.protocol,
            )}. Managed nodes then close for maintenance until verified and approved.
          </p>
          <ul class="m-0 list-none divide-y rounded-lg border p-0">
            {#each fw.nodes as n (n.name)}
              <li class="px-3 py-2">
                <b class="font-medium">{n.name}</b>{n.enrolled ? '' : ' · Unmanaged'}
                <span class="text-muted-foreground block">
                  {n.confirmedBy === 'operator'
                    ? 'Open the port yourself, then confirm it here.'
                    : 'Run the node role to open and confirm the port.'}
                </span>
              </li>
            {/each}
          </ul>
        {:else}
          <p>No node serves this transport. Applying sends the change immediately.</p>
        {/if}
        {#if preview.restartsNodes.length}
          <p><b>Connections restart on</b> {preview.restartsNodes.join(', ')}</p>
        {/if}
        {#if fw && preview.movedAddresses.length}
          <div>
            <b>Moving to port {fw.port}</b>
            {#each preview.movedAddresses as h}
              <div class="text-muted-foreground">{h.remark} · {h.address}:{h.port} ({h.node})</div>
            {/each}
          </div>
        {/if}
        {#if preview.otherAddresses.length}
          <div class="border-warning border-s-2 ps-3">
            <b>Port stays the same</b>
            {#each preview.otherAddresses as h}
              <div>{h.remark} · {h.address}:{h.port}</div>
            {/each}
            <p class="text-muted-foreground m-0">
              Update these yourself unless a forwarder maps the port.
            </p>
          </div>
        {/if}
        {#if unenrolled.length}
          <div class="min-w-0 space-y-1.5">
            <Label for={`${uid}-unmanaged`}>Unmanaged nodes</Label>
            <select
              id={`${uid}-unmanaged`}
              class="bg-background w-full min-w-0 rounded-md border px-2 py-2 text-sm max-sm:min-h-11"
              bind:value={unmanaged}
              disabled={busy}
            >
              <option value="hold">Hold closed until I release them</option>
              <option value="acknowledge">I accept changing them in place</option>
            </select>
          </div>
        {/if}
        {#if needsTyped}
          <div class="space-y-1.5">
            <Label class="block" for={`${uid}-typed`}>
              Type <b class="font-mono">{inbound.tag}</b> to confirm
            </Label>
            <Input
              id={`${uid}-typed`}
              bind:value={typed}
              autocomplete="off"
              autocapitalize="off"
              spellcheck={false}
              disabled={busy}
            />
          </div>
        {/if}
      </div>
    {/if}
    <Dialog.Footer class={`${STICKY_FOOTER} flex-row flex-wrap justify-end`}>
      <Button variant="ghost" disabled={busy} onclick={() => (open = false)}>
        {issue?.uncertain ? 'Close' : 'Cancel'}
      </Button>
      {#if preview}
        <Button
          variant="outline"
          disabled={busy}
          onclick={() => {
            preview = null;
            title?.focus();
          }}
        >
          Back
        </Button>
        {#if preview.changed}
          <Button disabled={!canStage || busy} onclick={stage}>
            {busy ? 'Working…' : fw?.nodes.length ? 'Stage change' : 'Apply now'}
          </Button>
        {/if}
      {:else if !issue?.uncertain}
        <Button disabled={!portOk || busy} onclick={doPreview}>
          {busy ? 'Checking…' : 'Preview'}
        </Button>
      {/if}
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
