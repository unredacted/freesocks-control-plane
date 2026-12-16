<script lang="ts">
  /**
   * Add a transport to a profile from the catalogue the nodes are built for
   * (the same shapes as "Set up this backend"): write, preview, apply. A
   * REALITY transport takes its target and names from a server-name family,
   * and its key is made when the change is sent, never shown or stored. A
   * Hysteria 2 transport (QUIC, UDP) takes one server name; its self-signed
   * certificate is made when the change is sent, and members verify it by pin.
   *
   * No node serves a new transport until one is assigned to it (measured), so
   * the add opens no port anywhere and closes no node. Setting the backend up
   * again with a mode of this tag adopts it.
   *
   * Props: open (bindable), slug, profileUuid, profileName
   *   preset?: { tag, port, path }   opens as an encrypted WebSocket transport
   *                                   with these (a mode's encrypted twin)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import Link from '@client/components/Link.svelte';
  import { edgesPaths } from '../../edges/lib/routes';
  import { DIALOG_FIT, STICKY_FOOTER } from '../../edges/lib/dialogLayout';
  import ProfileImpact from './ProfileImpact.svelte';
  import ProfileResultNotice from './ProfileResult.svelte';
  import { profileResult, writeFailure, type ProfileResult } from '../lib/profileChange';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import * as Dialog from '@client/components/ui/dialog';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { familiesQuery } from '@client/lib/sniApi';
  import {
    applyProfilePatch,
    previewProfilePatch,
    invalidateServers,
  } from '@client/lib/serversApi';
  import type {
    ProfilePatchPreview,
    TransportTemplateOp,
  } from '../../../../../shared/contracts/servers';
  import { transportIssue, type TransportIssue } from '../lib/transportEdit';
  import TransportNotice from './TransportNotice.svelte';
  import { templateWords } from '../lib/words';

  interface Props {
    open: boolean;
    slug: string;
    profileUuid: string;
    profileName: string;
    preset?: { tag: string; port: number; path: string } | null;
  }
  let { open = $bindable(false), slug, profileUuid, profileName, preset = null }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();
  const families = familiesQuery();

  let tag = $state('');
  let kind = $state<'reality' | 'xhttp-reality' | 'ws' | 'hysteria'>('reality');
  let port = $state('443');
  let familySlug = $state('');
  let path = $state('/ws');
  let proxyProtocol = $state(false);
  let serverName = $state('');
  let salamander = $state(false);
  let encrypted = $state(false);
  let preview = $state<ProfilePatchPreview | null>(null);
  let busy = $state(false);
  let result = $state<ProfileResult | null>(null);
  const submitted = $derived(!!result && !result.refused);
  let issue = $state<TransportIssue | null>(null);
  let title = $state<HTMLDivElement | null>(null);

  $effect(() => {
    if (!open) return;
    result = null;
    issue = null;
    tag = preset?.tag ?? '';
    kind = preset ? 'ws' : 'reality';
    port = preset ? String(preset.port) : '443';
    familySlug = '';
    path = preset?.path ?? '/ws';
    proxyProtocol = false;
    serverName = '';
    salamander = false;
    encrypted = !!preset;
    preview = null;
  });
  // Suggest the default only when switching kinds. Never rewrite a port while typing.
  function changeKind(next: typeof kind) {
    if (next === 'ws' && port === '443') port = '8443';
    if (kind === 'ws' && next !== 'ws' && port === '8443') port = '443';
    kind = next;
  }

  let familyRows = $derived((families.data?.families ?? []).filter((f) => f.enabled));
  let tagOk = $derived(/^[A-Za-z0-9_-]{2,40}$/.test(tag.trim()));
  let portOk = $derived(/^\d{1,5}$/.test(port.trim()) && +port >= 1 && +port <= 65535);
  let validPort = $derived(portOk && (kind !== 'ws' || +port >= 1024));
  let valid = $derived(
    tagOk &&
      validPort &&
      (kind === 'ws'
        ? /^\/\S*$/.test(path.trim())
        : kind === 'hysteria'
          ? /^[a-z0-9.-]{1,253}$/i.test(serverName.trim())
          : !families.isError && familyRows.some((f) => f.slug === familySlug)),
  );
  let added = $derived(
    preview?.ops[0]?.op === 'addInboundFromTemplate' ? preview.ops[0].template : null,
  );

  function template(): TransportTemplateOp {
    if (kind === 'ws')
      return {
        kind,
        port: Number(port),
        path: path.trim(),
        ...(encrypted ? { encrypted: true } : {}),
      };
    if (kind === 'hysteria')
      return { kind, port: Number(port), serverName: serverName.trim().toLowerCase(), salamander };
    return { kind, port: Number(port), familySlug, acceptProxyProtocol: proxyProtocol };
  }

  async function doPreview() {
    if (!valid || busy || submitted || issue?.uncertain) return;
    issue = null;
    result = null;
    busy = true;
    try {
      preview = await previewProfilePatch(slug, profileUuid, [
        { op: 'addInboundFromTemplate', transportTag: tag.trim(), template: template() },
      ]);
    } catch (e) {
      issue = transportIssue(e);
    } finally {
      busy = false;
      if (open) title?.focus();
    }
  }

  async function apply() {
    if (!preview?.changed || busy) return;
    busy = true;
    try {
      result = profileResult(await applyProfilePatch(slug, profileUuid, preview));
    } catch (e) {
      result = writeFailure(e);
    } finally {
      preview = null;
      invalidateServers(qc);
      busy = false;
      if (open) title?.focus();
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
    class={`${DIALOG_FIT} sm:max-w-lg [overflow-wrap:anywhere] max-sm:[&_[data-slot=dialog-footer]_button]:min-h-11 max-sm:[&_select]:min-h-11`}
    showCloseButton={!busy}
  >
    <Dialog.Header class="pe-7">
      <Dialog.Title bind:ref={title} tabindex={-1} class="outline-none">
        {submitted ? tag : preview ? 'Review transport' : 'Add a transport'}
      </Dialog.Title>
      <Dialog.Description>
        Add to {profileName}. Assign the transport to nodes separately.
      </Dialog.Description>
    </Dialog.Header>
    {#if issue}<TransportNotice {issue} {slug} />{/if}
    {#if result}<ProfileResultNotice {slug} bind:result bind:busy />{/if}

    {#if submitted}
      <!-- The result replaces the form until closed. -->
    {:else if !preview}
      <fieldset class="min-w-0 space-y-3" disabled={busy || issue?.uncertain}>
        <div class="space-y-1.5">
          <Label for={`${uid}-kind`}>Kind</Label>
          <select
            id={`${uid}-kind`}
            class="bg-background w-full rounded-md border px-3 py-2 text-sm"
            value={kind}
            onchange={(e) => changeKind(e.currentTarget.value as typeof kind)}
          >
            <option value="reality">TCP with REALITY</option>
            <option value="xhttp-reality">XHTTP with REALITY</option>
            <option value="ws">WebSocket on loopback</option>
            <option value="hysteria">Hysteria 2 over QUIC</option>
          </select>
        </div>
        <div class="grid grid-cols-[minmax(0,1fr)_5rem] gap-3 sm:grid-cols-2">
          <div class="space-y-1.5">
            <Label for={`${uid}-tag`}>Transport name</Label>
            <Input
              id={`${uid}-tag`}
              bind:value={tag}
              aria-invalid={!!tag && !tagOk}
              placeholder="FREEDOM_XHTTP"
              autocomplete="off"
              spellcheck={false}
            />
          </div>
          <div class="space-y-1.5">
            <Label for={`${uid}-port`}>Port</Label>
            <Input
              id={`${uid}-port`}
              bind:value={port}
              aria-invalid={!!port && !validPort}
              inputmode="numeric"
              autocomplete="off"
            />
          </div>
        </div>
        {#if tag && !tagOk}
          <p role="alert" class="text-destructive text-xs">
            Use 2–40 letters, digits, underscores or hyphens.
          </p>
        {:else}
          <p class="text-muted-foreground text-xs">
            To match a mode at setup, use its group name in capitals.
          </p>
        {/if}
        {#if port && !validPort}
          <p role="alert" class="text-destructive text-xs">
            Enter a port from {kind === 'ws' ? '1024' : '1'} to 65535.
          </p>
        {/if}
        {#if kind === 'ws'}
          <div class="space-y-1.5">
            <Label for={`${uid}-path`}>Path</Label>
            <Input id={`${uid}-path`} bind:value={path} autocomplete="off" spellcheck={false} />
            {#if !/^\/\S*$/.test(path.trim())}
              <p role="alert" class="text-destructive text-xs">
                Start the path with / and remove spaces.
              </p>
            {/if}
          </div>
          <div class="flex items-start gap-2">
            <Checkbox id={`${uid}-enc`} bind:checked={encrypted} />
            <Label for={`${uid}-enc`} class="leading-snug font-normal">
              Use VLESS Encryption. Apps without support cannot connect. Keep the plain transport
              and choose a different port and path.
            </Label>
          </div>
        {:else if kind === 'hysteria'}
          <div class="space-y-1.5">
            <Label for={`${uid}-sni`}>Server name (SNI)</Label>
            <Input
              id={`${uid}-sni`}
              bind:value={serverName}
              placeholder="quic.example"
              autocomplete="off"
              spellcheck={false}
            />
            <p class="text-xs">
              {#if serverName && !/^[a-z0-9.-]{1,253}$/i.test(serverName.trim())}
                <span role="alert" class="text-destructive">
                  Use letters, digits, dots and hyphens, up to 253 characters.
                </span>
              {:else}
                <span class="text-muted-foreground">
                  Apps verify the certificate for this name by its fingerprint.
                </span>
              {/if}
            </p>
          </div>
          <div class="flex items-center gap-2">
            <Checkbox id={`${uid}-obfs`} bind:checked={salamander} />
            <Label for={`${uid}-obfs`} class="leading-snug font-normal">
              Obfuscate the packets (Salamander). Off, it looks like ordinary HTTP/3.
            </Label>
          </div>
        {:else}
          <div class="space-y-1.5">
            {#if families.isError}
              <p role="alert">
                Could not load SNI lists. <Button
                  variant="outline"
                  size="sm"
                  onclick={() => families.refetch()}
                >
                  Retry
                </Button>
              </p>
            {:else if !families.isPending && !familyRows.length}
              <p>
                No enabled list is available. <Link
                  class="text-primary underline"
                  href={edgesPaths.sniLists()}
                >
                  Set up an SNI list
                </Link> first.
              </p>
            {:else}
              <Label for={`${uid}-family`}>SNI list</Label>
              <select
                id={`${uid}-family`}
                class="bg-background w-full rounded-md border px-3 py-2 text-sm"
                bind:value={familySlug}
              >
                <option value="" disabled>Pick an SNI list</option>
                {#each familyRows as f (f.id)}
                  <option value={f.slug}>{f.label}</option>
                {/each}
              </select>
              <p class="text-muted-foreground text-xs">
                Supplies the target site and usable server names.
              </p>
            {/if}
          </div>
          <div class="flex items-center gap-2">
            <Checkbox id={`${uid}-proxy`} bind:checked={proxyProtocol} />
            <Label for={`${uid}-proxy`} class="leading-snug font-normal">
              The forwarder adds a PROXY protocol header
            </Label>
          </div>
        {/if}
      </fieldset>
    {:else}
      <div class="space-y-3 text-sm" aria-live="polite">
        {#if added}
          <div class="bg-muted/30 space-y-1 rounded-md border p-3">
            <p class="font-medium break-all">{preview.ops[0]?.transportTag}</p>
            <p>{templateWords(added.kind)}, port {added.port}</p>
            {#if added.kind === 'hysteria'}
              <p class="text-muted-foreground break-all">
                SNI {added.serverName}{added.salamander ? ', Salamander on' : ''}
              </p>
            {:else if added.kind !== 'ws'}
              <p class="text-muted-foreground [overflow-wrap:anywhere]">
                {added.serverNames?.length ?? 0}
                {added.serverNames?.length === 1 ? 'SNI' : 'SNIs'}, from {added.target} · PROXY header
                {added.acceptProxyProtocol ? 'on' : 'off'}
              </p>
            {:else}
              <p class="text-muted-foreground break-all">
                Path {added.path} · Encryption {added.encrypted ? 'on' : 'off'}
              </p>
            {/if}
          </div>
        {/if}
        {#if added && added.kind === 'hysteria'}
          <p class="text-muted-foreground">
            Its certificate and key are made when the change is sent. The key is never shown or
            stored here. Nodes need UDP {added.port} open before they serve it.
          </p>
        {:else if added && added.kind !== 'ws'}
          <p class="text-muted-foreground">
            FCP generates the REALITY key on submission and never displays or stores it here.
          </p>
        {/if}
        {#if !preview.changed}
          <p>Nothing would change. Check the transport name and settings.</p>
        {:else}
          <ProfileImpact {preview} />
          <p>Existing nodes keep their transport assignments.</p>
        {/if}
      </div>
    {/if}
    <Dialog.Footer class={`${STICKY_FOOTER} flex-row flex-wrap justify-end`}>
      <Button variant="ghost" disabled={busy} onclick={() => (open = false)}>
        {submitted || issue?.uncertain ? 'Close' : 'Cancel'}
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
          <Button disabled={busy} onclick={apply}>{busy ? 'Adding…' : 'Add transport'}</Button>
        {/if}
      {:else if !submitted && !issue?.uncertain}
        <Button disabled={!valid || busy} onclick={doPreview}>
          {busy ? 'Checking…' : 'Preview'}
        </Button>
      {/if}
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
