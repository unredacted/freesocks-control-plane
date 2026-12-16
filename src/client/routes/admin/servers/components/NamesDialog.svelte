<script lang="ts">
  /**
   * Edit the server names and the target of one REALITY transport: write, preview
   * (what changes, which nodes restart, which origins feel it), then apply. The
   * apply is conditioned on the profile still being what the preview read.
   *
   * A name listed on the backend is not yet a name a node accepts, so new names
   * are NOT given to members by this edit (docs/servers.md).
   *
   * Props: open (bindable), slug, profileUuid, transport
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import ProfileImpact from './ProfileImpact.svelte';
  import ProfileResultNotice from './ProfileResult.svelte';
  import { profileResult, writeFailure, type ProfileResult } from '../lib/profileChange';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import {
    applyProfilePatch,
    previewProfilePatch,
    invalidateServers,
  } from '@client/lib/serversApi';
  import type {
    TransportView,
    ProfilePatchOp,
    ProfilePatchPreview,
  } from '../../../../../shared/contracts/servers';
  import { DIALOG_FIT, STICKY_FOOTER } from '../../edges/lib/dialogLayout';
  import { transportIssue, type TransportIssue } from '../lib/transportEdit';
  import TransportNotice from './TransportNotice.svelte';
  import { namesDelta, parseNames } from '../lib/words';

  interface Props {
    open: boolean;
    slug: string;
    profileUuid: string;
    inbound: TransportView;
  }
  let { open = $bindable(false), slug, profileUuid, inbound }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  let title = $state<HTMLDivElement | null>(null);
  let issue = $state<TransportIssue | null>(null);
  let namesText = $state('');
  let target = $state('');
  let preview = $state<ProfilePatchPreview | null>(null);
  let typed = $state('');
  let busy = $state(false);
  let result = $state<ProfileResult | null>(null);
  const submitted = $derived(!!result && !result.refused);

  $effect(() => {
    if (!open) return;
    result = null;
    unmanaged = 'hold';
    issue = null;
    namesText = (inbound.serverNames ?? []).join('\n');
    target = inbound.realityTarget ?? '';
    preview = null;
    typed = '';
  });

  let names = $derived(parseNames(namesText));
  let before = $derived(inbound.serverNames ?? []);
  let namesChanged = $derived(names.join('\n') !== before.join('\n'));
  let targetChanged = $derived(target.trim() !== (inbound.realityTarget ?? ''));
  let dirty = $derived(namesChanged || targetChanged);
  // More than one node restarting is a typed confirmation.
  let needsTyped = $derived((preview?.restartsNodes.length ?? 0) > 1);
  let canApply = $derived(!!preview?.changed && (!needsTyped || typed.trim() === inbound.tag));

  let unmanaged = $state<'hold' | 'acknowledge'>('hold');

  async function doPreview() {
    if (!dirty || busy || submitted || issue?.uncertain) return;
    issue = null;
    typed = '';
    unmanaged = 'hold';
    result = null;
    const ops: ProfilePatchOp[] = [];
    if (namesChanged) ops.push({ op: 'setRealityServerNames', transportTag: inbound.tag, names });
    if (targetChanged)
      ops.push({ op: 'setRealityTarget', transportTag: inbound.tag, target: target.trim() });
    busy = true;
    try {
      preview = await previewProfilePatch(slug, profileUuid, ops);
    } catch (e) {
      issue = transportIssue(e);
    } finally {
      title?.focus();
      busy = false;
    }
  }

  async function apply() {
    if (!preview || !canApply || busy) return;
    busy = true;
    try {
      result = profileResult(await applyProfilePatch(slug, profileUuid, preview, unmanaged));
    } catch (e) {
      result = writeFailure(e);
    } finally {
      busy = false;
      preview = null;
      typed = '';
      title?.focus();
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
    class={DIALOG_FIT +
      ' sm:max-w-lg [overflow-wrap:anywhere] max-sm:[&_[data-slot=dialog-footer]_button]:min-h-11'}
    showCloseButton={!busy}
  >
    <Dialog.Header class="pe-8">
      <Dialog.Title bind:ref={title} tabindex={-1} class="outline-none">
        {preview ? 'Review server names' : 'Server names'} · {inbound.tag}
      </Dialog.Title>
      <Dialog.Description>
        {submitted
          ? 'Profile change'
          : preview
            ? 'Check the changes and service impact before applying.'
            : 'The target site must serve every SNI. Preview the affected nodes before applying.'}
      </Dialog.Description>
    </Dialog.Header>
    {#if issue}<TransportNotice {slug} {issue} />{/if}
    {#if result}<ProfileResultNotice {slug} bind:result bind:busy />{/if}

    {#if submitted || issue?.uncertain}
      <Dialog.Footer class={STICKY_FOOTER}>
        <Button variant="outline" disabled={busy} onclick={() => (open = false)}>Close</Button>
      </Dialog.Footer>
    {:else if !preview}
      <fieldset class="min-w-0 space-y-3" disabled={busy}>
        <div class="space-y-1.5">
          <Label for={`${uid}-names`}>SNIs, one per line</Label>
          <textarea
            id={`${uid}-names`}
            bind:value={namesText}
            rows="8"
            spellcheck="false"
            autocapitalize="off"
            class="border-input focus-visible:ring-ring/50 w-full rounded-md border bg-transparent px-3 py-2 font-mono text-sm outline-none focus-visible:ring-3"
          ></textarea>
          <p class="text-muted-foreground text-sm">
            {names.length}
            {names.length === 1 ? 'SNI' : 'SNIs'}{namesChanged
              ? ` · ${namesDelta(before, names)}`
              : ''}
          </p>
        </div>
        <div class="space-y-1.5">
          <Label for={`${uid}-target`}>Target site</Label>
          <Input
            id={`${uid}-target`}
            bind:value={target}
            placeholder="site.example:443"
            autocomplete="off"
            spellcheck={false}
          />
        </div>
      </fieldset>
      <Dialog.Footer class={STICKY_FOOTER}>
        <Button variant="outline" disabled={busy} onclick={() => (open = false)}>Cancel</Button>
        <Button disabled={!dirty || busy} onclick={doPreview}>
          {busy ? 'Reading the backend…' : 'Preview'}
        </Button>
      </Dialog.Footer>
    {:else}
      <div class="space-y-3 text-sm" aria-live="polite">
        {#if !preview.changed}
          <p>The backend already has exactly this. There is nothing to apply.</p>
        {:else}
          <ul class="space-y-2">
            {#each preview.changes as c (c.transportTag + c.field)}
              <li class="bg-muted/30 rounded-md border p-3">
                {#if c.field === 'serverNames'}
                  {@const was = Array.isArray(c.before) ? c.before : []}
                  {@const now = Array.isArray(c.after) ? c.after : []}
                  <p class="font-medium">SNIs · {namesDelta(was, now)}</p>
                  {#each now.filter((n) => !was.includes(n)) as n (n)}
                    <p class="break-all text-emerald-700 dark:text-emerald-400">+ {n}</p>
                  {/each}
                  {#each was.filter((n) => !now.includes(n)) as n (n)}
                    <p class="text-destructive break-all">- {n}</p>
                  {/each}
                {:else}
                  <p class="font-medium">Target site</p>
                  <p class="text-muted-foreground break-all">{c.before ?? 'None'}</p>
                  <p class="break-all">{c.after}</p>
                {/if}
              </li>
            {/each}
          </ul>

          <ProfileImpact {preview} />
          {#if preview.affectedRelays.length && targetChanged}
            <p>Test the affected addresses again for the new target.</p>
          {/if}
          {#if namesChanged}
            <p class="text-muted-foreground">
              New SNIs reach members only after a node proves it accepts them.
            </p>
          {/if}
          {#if preview.restartsNodes.length > 0}
            <div class="space-y-1.5">
              <Label for={`${uid}-unmanaged`}>Unmanaged nodes</Label>
              <select
                id={`${uid}-unmanaged`}
                class="bg-background w-full min-w-0 rounded-md border px-2 py-2 text-sm max-sm:min-h-11"
                disabled={busy}
                bind:value={unmanaged}
              >
                <option value="hold">Hold closed until I release them</option>
                <option value="acknowledge">I accept changing them in place</option>
              </select>
              <p class="text-muted-foreground text-xs">
                Enrolled nodes close by themselves and reopen once verified and approved.
              </p>
            </div>
          {/if}
          {#if needsTyped}
            <div class="space-y-1.5">
              <Label for={`${uid}-typed`}>
                Type <span class="font-mono font-semibold">{inbound.tag}</span> to confirm
              </Label>
              <Input
                id={`${uid}-typed`}
                bind:value={typed}
                disabled={busy}
                autocomplete="off"
                spellcheck={false}
              />
            </div>
          {/if}
        {/if}
      </div>
      <Dialog.Footer class={STICKY_FOOTER + ' flex-row flex-wrap justify-end'}>
        <Button variant="ghost" disabled={busy} onclick={() => (open = false)}>Cancel</Button>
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
        <Button disabled={!canApply || busy} onclick={apply}>
          {busy ? 'Submitting…' : 'Apply'}
        </Button>
      </Dialog.Footer>
    {/if}
  </Dialog.Content>
</Dialog.Root>
