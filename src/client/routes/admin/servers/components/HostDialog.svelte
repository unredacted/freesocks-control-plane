<script lang="ts">
  /**
   * Add or change one address members are given for a transport (a backend Host).
   * An address that belongs to an origin is changed from Edges; the server
   * refuses it here and says so.
   *
   * Props:
   *   open (bindable), slug, transportUuid, transportTag
   *   host?: the Host being changed; absent = a new one
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import * as Dialog from '@client/components/ui/dialog';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { createAddress, deleteAddress, updateAddress } from '@client/lib/serversApi';
  import type { AddressView } from '../../../../../shared/contracts/servers';
  import ConfirmDialog from '../../edges/components/ConfirmDialog.svelte';
  import { DIALOG_FIT, STICKY_FOOTER } from '../../edges/lib/dialogLayout';
  import { saveTransportEdit, type TransportIssue } from '../lib/transportEdit';
  import TransportNotice from './TransportNotice.svelte';

  interface Props {
    open: boolean;
    slug: string;
    transportUuid: string;
    transportTag: string;
    host?: AddressView | null;
  }
  let { open = $bindable(false), slug, transportUuid, transportTag, host = null }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  let remark = $state('');
  let address = $state('');
  let port = $state('443');
  let sni = $state('');
  let fingerprint = $state('');
  let disabled = $state(false);
  let restore = $state(false);
  let busy = $state(false);
  let issue = $state<TransportIssue | null>(null);
  let title = $state<HTMLDivElement | null>(null);
  let removeOpen = $state(false);

  // A fresh form every time it opens.
  $effect(() => {
    if (!open) return;
    issue = null;
    remark = host?.remark ?? '';
    address = host?.address ?? '';
    port = String(host?.port ?? 443);
    sni = host?.sni ?? '';
    fingerprint = host?.fingerprint ?? '';
    disabled = host?.isDisabled ?? false;
    restore = false;
  });

  let portOk = $derived(/^\d{1,5}$/.test(port.trim()) && +port >= 1 && +port <= 65535);
  let valid = $derived(remark.trim().length > 0 && address.trim().length > 0 && portOk);
  const orNull = (s: string) => (s.trim() === '' ? null : s.trim());

  async function save() {
    if (!valid || busy || issue?.uncertain) return;
    busy = true;
    try {
      const fields = {
        remark: remark.trim(),
        address: address.trim(),
        port: Number(port),
        sni: orNull(sni),
        fingerprint: orNull(fingerprint),
        isDisabled: disabled,
      };
      issue = await saveTransportEdit(qc, () =>
        host
          ? updateAddress(slug, host.addressUuid, fields)
          : createAddress(slug, { ...fields, transportUuid, restore }),
      );
      if (!issue) open = false;
      else title?.focus();
    } finally {
      busy = false;
    }
  }

  async function remove() {
    if (!host || busy || issue?.uncertain) return;
    const uuid = host.addressUuid;
    busy = true;
    try {
      issue = await saveTransportEdit(qc, () => deleteAddress(slug, uuid));
      removeOpen = false;
      if (!issue) open = false;
      else title?.focus();
    } finally {
      busy = false;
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
    class={`${DIALOG_FIT} sm:max-w-md [overflow-wrap:anywhere] max-sm:[&_[data-slot=dialog-footer]_button]:min-h-11`}
    showCloseButton={!busy}
  >
    <Dialog.Header class="pe-7">
      <Dialog.Title bind:ref={title} tabindex={-1} class="outline-none">
        {host ? 'Edit address' : 'Add an address'}
      </Dialog.Title>
      <Dialog.Description>
        {transportTag} · Changes reach apps at their next update. The listening port stays the same.
      </Dialog.Description>
    </Dialog.Header>
    {#if issue}<TransportNotice {slug} {issue} />{/if}
    <form
      class="min-w-0 space-y-3"
      onsubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <fieldset class="min-w-0 space-y-3" disabled={busy || issue?.uncertain}>
        <div class="space-y-1.5">
          <Label for={`${uid}-remark`}>Name shown in the app</Label>
          <Input id={`${uid}-remark`} bind:value={remark} autocomplete="off" spellcheck={false} />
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
              autocomplete="off"
              aria-invalid={!portOk}
            />
          </div>
        </div>
        {#if !portOk}
          <p role="alert" class="text-destructive text-sm">Enter a port from 1 to 65535.</p>
        {/if}
        <div class="space-y-1.5">
          <Label for={`${uid}-sni`}>Server name (SNI, optional)</Label>
          <Input id={`${uid}-sni`} bind:value={sni} autocomplete="off" spellcheck={false} />
        </div>
        <div class="space-y-1.5">
          <Label for={`${uid}-fp`}>Browser fingerprint (optional)</Label>
          <Input
            id={`${uid}-fp`}
            bind:value={fingerprint}
            placeholder="chrome"
            autocomplete="off"
            spellcheck={false}
          />
        </div>
        <div class="flex items-center gap-2">
          <Checkbox id={`${uid}-off`} bind:checked={disabled} />
          <Label for={`${uid}-off`} class="leading-snug font-normal">
            Keep this address out of subscriptions
          </Label>
        </div>
        {#if !host}
          <div class="flex items-start gap-2">
            <Checkbox id={`${uid}-restore`} bind:checked={restore} />
            <Label for={`${uid}-restore`} class="leading-snug font-normal">
              Restore this exact address if it was deliberately removed
            </Label>
          </div>
        {/if}
      </fieldset>
      <Dialog.Footer
        class={`${STICKY_FOOTER} flex-row flex-wrap items-center justify-between gap-2`}
      >
        {#if host && !issue?.uncertain}
          <Button
            type="button"
            variant="ghost"
            class="text-destructive"
            disabled={busy}
            onclick={() => (removeOpen = true)}
          >
            Remove
          </Button>
        {:else}
          <span></span>
        {/if}
        <span class="flex gap-2">
          <Button type="button" variant="outline" disabled={busy} onclick={() => (open = false)}>
            {issue?.uncertain ? 'Close' : 'Cancel'}
          </Button>
          {#if !issue?.uncertain}<Button type="submit" disabled={!valid || busy}>
              {busy ? 'Working…' : 'Save'}
            </Button>{/if}
        </span>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>

<ConfirmDialog
  bind:open={removeOpen}
  title={`Remove ${host?.remark ?? ''}?`}
  body={`Members stop getting ${host?.address}:${host?.port} at their next update.`}
  confirmLabel="Remove"
  danger
  onConfirm={remove}
/>
