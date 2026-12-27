<script lang="ts">
  import { untrack } from 'svelte';
  import * as Dialog from '@client/components/ui/dialog';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import type {
    AdminConnectionMode,
    AdminConnectionModeFamily,
  } from '../../../shared/contracts/connectionModes';
  import { ADMIN_BACKEND_LABELS } from '../../lib/backendLabels';
  import { BACKEND_IDS } from '../../../shared/contracts/backends';
  import { createMutation } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { ModeSlug } from '@shared/contracts/connectionModes';
  import { adminFamilyName, adminModeName } from '@client/lib/connectionModeCopy';
  import { z } from 'zod';
  import { isHysteriaMode } from '@shared/hysteriaModes';
  import { isXhttpMode } from '@shared/xhttpModes';

  /**
   * Modal editor for one connection MODE (a transport leaf). The slug is the
   * immutable wire id (it is what member rows store) — set once at create. A
   * label is required for admin-created modes; built-ins may leave it blank to
   * keep the translated copy. Placement pools are NOT edited here (they are
   * backend-specific and write-only). A Freedom mode may combine other Freedom
   * modes (a bundle, "Automatic"): it then has no pool of its own.
   */
  interface Props {
    mode?: AdminConnectionMode;
    families: AdminConnectionModeFamily[];
    /** Every mode, to pick a backup from. */
    modes?: AdminConnectionMode[];
    onClose: () => void;
    onSaved: () => void;
  }
  let { mode, families, modes = [], onClose, onSaved }: Props = $props();

  let open = $state(true);
  const isEdit = $derived(!!mode);

  const init = ((m: Props['mode']) => ({
    slug: m?.id ?? '',
    label: m?.label ?? '',
    description: m?.description ?? '',
    family: m?.family ?? families[0]?.id ?? '',
    deliveryStyle: m?.deliveryStyle ?? 'url',
    enabled: m?.ownEnabled ?? true,
    isFamilyDefault: m?.isFamilyDefault ?? false,
    isCensorshipRecommended: m?.isCensorshipRecommended ?? false,
    backends: new Set<string>(m?.backends ?? ['remnawave']),
    order: m?.order ?? 0,
    fallbackModeSlug: m?.fallbackModeSlug ?? '',
    bundle: new Set<string>(m?.bundleModeSlugs ?? []),
  }))(untrack(() => mode));

  let slug = $state(init.slug);
  let label = $state(init.label);
  let description = $state(init.description);
  let family = $state(init.family);
  let deliveryStyle = $state<'url' | 'rawConfig'>(init.deliveryStyle);
  let enabled = $state(init.enabled);
  let isFamilyDefault = $state(init.isFamilyDefault);
  let isCensorshipRecommended = $state(init.isCensorshipRecommended);
  let backends = $state(init.backends);
  let order = $state(init.order);
  let fallbackModeSlug = $state(init.fallbackModeSlug);
  let bundle = $state(init.bundle);
  const FREEDOM = 'freedom';
  // What a bundle may combine: other Freedom modes that are not bundles, have
  // no backup and are not Hysteria (the server checks the same rules).
  let bundleChoices = $derived(
    modes.filter(
      (m) =>
        m.id !== (mode?.id ?? slug.trim()) &&
        m.family === FREEDOM &&
        !m.bundleModeSlugs?.length &&
        !m.fallbackModeSlug &&
        !isHysteriaMode(m.id),
    ),
  );
  const isBundle = $derived(family === FREEDOM && bundle.size > 0);
  const bundlers = $derived(
    modes.filter((m) => !!mode && (m.bundleModeSlugs ?? []).includes(mode.id)),
  );
  const bundleError = $derived(
    !isBundle
      ? null
      : bundle.size < 2
        ? 'Choose at least two modes.'
        : deliveryStyle !== 'url'
          ? 'Automatic is delivered by subscription link.'
          : fallbackModeSlug
            ? 'Automatic cannot have a backup mode.'
            : [...bundle].every((id) => isXhttpMode(id))
              ? 'Include a mode other than XHTTP.'
              : null,
  );
  // A backup is another mode of the same family that has no backup of its own.
  let backupChoices = $derived(
    modes.filter(
      (m) => m.id !== (mode?.id ?? slug.trim()) && m.family === family && !m.fallbackModeSlug,
    ),
  );

  const group = $derived(families.find((f) => f.id === family));
  const backup = $derived(backupChoices.find((m) => m.id === fallbackModeSlug));
  const dependents = $derived(modes.filter((m) => m.fallbackModeSlug === mode?.id && !!mode));
  const conflict = $derived(
    dependents.find((m) => m.family !== family || m.backends.some((b) => !backends.has(b))),
  );
  const backupError = $derived(
    conflict
      ? `${adminModeName(conflict)} uses this backup. Keep its group and all its backends.`
      : fallbackModeSlug && dependents.length
        ? 'A mode used as a backup cannot have its own backup.'
        : fallbackModeSlug && !backup
          ? 'Select a backup in this group or choose None.'
          : backup && [...backends].some((b) => !backup.backends.includes(b))
            ? 'Choose a backup that supports every selected backend.'
            : null,
  );
  const pool = $derived(mode?.placements.find((p) => p.backendId === 'remnawave'));

  function toggleBundle(id: string, on: boolean) {
    const next = new Set(bundle);
    if (on) next.add(id);
    else next.delete(id);
    bundle = next;
  }

  function toggleBackend(id: string, on: boolean) {
    const next = new Set(backends);
    if (on) next.add(id);
    else next.delete(id);
    backends = next;
  }

  const invalidSlug = $derived(!isEdit && !ModeSlug.safeParse(slug.trim()).success);

  const save = createMutation(() => ({
    mutationFn: async () => {
      const payload: Record<string, unknown> = {
        label: label.trim() || null,
        description: description.trim() || null,
        family,
        deliveryStyle,
        enabled,
        isFamilyDefault,
        isCensorshipRecommended,
        backends: [...backends],
        order,
        fallbackModeSlug: fallbackModeSlug || null,
        // In catalog order: the first one a member's country prefers leads.
        bundleModeSlugs: isBundle ? modes.filter((m) => bundle.has(m.id)).map((m) => m.id) : null,
      };
      if (isEdit) {
        return apiClient.patch(
          `/api/v1/admin/connection-modes/${encodeURIComponent(mode!.id)}`,
          payload,
          z.object({ ok: z.boolean() }),
        );
      }
      return apiClient.post(
        '/api/v1/admin/connection-modes',
        { ...payload, slug: slug.trim(), label: label.trim() },
        z.object({ id: z.string(), slug: z.string() }),
      );
    },
    onSuccess: () => {
      open = false;
      onSaved();
      toast.success(isEdit ? 'Mode updated' : 'Mode created');
    },
  }));

  function onOpenChange(next: boolean) {
    open = next;
    if (!next) onClose();
  }
</script>

<Dialog.Root bind:open {onOpenChange}>
  <Dialog.Content
    class="sm:max-w-lg max-h-[90dvh] overflow-y-auto grid-cols-1 [overflow-wrap:anywhere] max-sm:[&_button:not([role=checkbox])]:min-h-11 max-sm:[&_select]:min-h-11 max-sm:[&_input]:min-h-11 max-sm:[&_label:has(button)]:min-h-11"
  >
    <Dialog.Header class="pe-8 text-start">
      <Dialog.Title>{mode ? `Edit ${adminModeName(mode)}` : 'Add a mode'}</Dialog.Title>
      <Dialog.Description>
        {#if mode}<code>{mode.id}</code>{:else}Choose how members connect and receive their
          settings.{/if}
      </Dialog.Description>
    </Dialog.Header>

    <div class="space-y-4">
      {#if !isEdit}
        <div>
          <label class="text-[13px] font-medium mb-1 block" for="cm-slug">Permanent ID</label>
          <Input
            id="cm-slug"
            bind:value={slug}
            aria-invalid={!!slug && invalidSlug}
            aria-describedby="mode-id-help"
            placeholder="e.g. stealth-x"
            autocomplete="off"
          />
          <p
            id="mode-id-help"
            class="text-xs mt-1 {slug && invalidSlug
              ? 'text-destructive'
              : 'text-muted-foreground'}"
          >
            Use 1 to 32 lowercase letters, digits or hyphens. Start with a letter or digit.
          </p>
        </div>
      {/if}
      <div>
        <label class="text-[13px] font-medium mb-1 block" for="cm-label">Label</label>
        <Input id="cm-label" bind:value={label} placeholder="e.g. Stealth X" maxlength={64} />
        {#if mode?.builtIn}
          <p class="text-xs text-muted-foreground mt-1">
            Leave blank for the translated name. A custom label appears in every language.
          </p>
        {:else}
          <p class="text-xs text-muted-foreground mt-1">
            Required. Shown verbatim in every language.
          </p>
        {/if}
      </div>
      <div>
        <label class="text-[13px] font-medium mb-1 block" for="cm-desc">Description</label>
        <textarea
          id="cm-desc"
          bind:value={description}
          rows={2}
          maxlength={500}
          placeholder="Shown under the mode name."
          class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"></textarea>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label class="text-[13px] font-medium mb-1 block" for="cm-family">Group</label>
          <select
            id="cm-family"
            bind:value={family}
            class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
          >
            {#if !group}<option value={family} disabled>Choose a group</option>{/if}
            {#each families as f (f.id)}
              <option value={f.id}>{adminFamilyName(f)}{f.enabled ? '' : ' (off)'}</option>
            {/each}
          </select>
        </div>
        <label class="flex items-center gap-3 text-sm sm:pt-5">
          <Checkbox checked={enabled} onCheckedChange={(v) => (enabled = v === true)} />
          <span>Enabled</span>
        </label>
      </div>
      {#if !group}
        <p class="text-destructive text-sm">Choose an existing group to restore this mode.</p>
      {:else if !enabled && mode?.ownEnabled}
        <p class="rounded-md bg-warning-soft p-3 text-sm">
          Members keep their keys and see “Currently unavailable” until they switch. Pool
          assignments stay in place.
          {#if mode.isDefault}
            New members will need another default.{/if}
        </p>
      {:else if enabled && !group.enabled}
        <p class="text-warning text-sm">
          Turn on {adminFamilyName(group)} for members to see this mode.
        </p>
      {:else if enabled && !init.enabled}
        <p class="text-muted-foreground text-sm">
          Members can choose this mode again where its backend requirements are met.
        </p>
      {/if}
      <div>
        <span class="text-[13px] font-medium mb-1 block">Backends</span>
        <div class="flex flex-wrap gap-3">
          {#each BACKEND_IDS as b (b)}
            <label class="flex items-center gap-2 text-sm">
              <Checkbox
                checked={backends.has(b)}
                onCheckedChange={(v) => toggleBackend(b, v === true)}
              />
              <span>{ADMIN_BACKEND_LABELS[b]}</span>
            </label>
          {/each}
        </div>
        {#if !backends.size}
          <p class="text-destructive text-sm">Select at least one backend.</p>
        {:else if !backends.has('remnawave') && init.backends.has('remnawave') && mode}
          <p class="mt-1 text-warning text-sm">
            Removing Xray keeps its pool assignments. Selecting it again reuses them.
          </p>
        {:else if backends.has('remnawave') && isBundle}
          <p class="mt-1 text-muted-foreground text-xs">
            Automatic has no pool of its own. It uses the pools of the modes it combines.
          </p>
        {:else if backends.has('remnawave')}
          <p class="mt-1 text-muted-foreground text-xs">
            {#if pool?.bound}
              Xray keeps its {pool.boundCount} assigned {pool.boundCount === 1
                ? 'group'
                : 'groups'}.{#if !pool.hasNode}
                Check that a node serves this pool and has a Host on the panel.{/if}
            {:else if mode && !init.backends.has('remnawave')}
              Xray reuses any saved pool. Check Mode pools after saving.
            {:else}
              After saving, assign groups in Mode pools. Xray needs a node in the pool.
            {/if}
          </p>
        {/if}
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_6rem] gap-3">
        <div>
          <label class="text-[13px] font-medium mb-1 block" for="cm-delivery">Delivery</label>
          <select
            id="cm-delivery"
            bind:value={deliveryStyle}
            class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
          >
            <option value="url">Subscription link (auto-updating)</option>
            <option value="rawConfig">Raw config (manual copy)</option>
          </select>
          {#if deliveryStyle === 'rawConfig'}<p class="text-xs text-muted-foreground mt-1">
              Hides the CDN link and suppresses public mirrors.
            </p>{/if}
        </div>
        <div>
          <label class="text-[13px] font-medium mb-1 block" for="cm-order">Order</label>
          <Input
            id="cm-order"
            type="number"
            value={order}
            oninput={(e) => (order = parseInt((e.target as HTMLInputElement).value, 10) || 0)}
          />
        </div>
      </div>
      <div>
        <label class="text-[13px] font-medium mb-1 block" for="cm-backup">Backup mode</label>
        <select
          id="cm-backup"
          bind:value={fallbackModeSlug}
          class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
        >
          <option value="">None</option>
          {#if fallbackModeSlug && !backup}<option disabled value={fallbackModeSlug}>
              {fallbackModeSlug} (outside group)
            </option>{/if}
          {#each backupChoices as m (m.id)}<option value={m.id}>{adminModeName(m)}</option>{/each}
        </select>
        {#if backupError}
          <p class="mt-1 text-sm text-destructive">{backupError}</p>
        {:else if backup}
          <p class="mt-1 text-xs text-muted-foreground">
            Members get both entries. A node must serve both modes.{#if !backup.enabled}
              Enable {adminModeName(backup)} first.{/if}
          </p>
        {:else if dependents.length}
          <p class="mt-1 text-xs text-muted-foreground">
            Backup for {dependents.map(adminModeName).join(', ')}. Turning this off also makes those
            modes unavailable.
          </p>
        {/if}
      </div>
      {#if family === FREEDOM && !dependents.length}
        <div>
          <span class="text-[13px] font-medium mb-1 block">Combines modes</span>
          {#if bundlers.length}
            <p class="text-xs text-muted-foreground">
              Part of {bundlers.map(adminModeName).join(', ')}, so it cannot combine modes itself.
            </p>
          {:else}
            <div class="flex flex-wrap gap-3">
              {#each bundleChoices as m (m.id)}
                <label class="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={bundle.has(m.id)}
                    onCheckedChange={(v) => toggleBundle(m.id, v === true)}
                  />
                  <span>{adminModeName(m)}</span>
                </label>
              {/each}
            </div>
            {#if bundleError}
              <p class="mt-1 text-sm text-destructive">{bundleError}</p>
            {:else if isBundle}
              <p class="mt-1 text-xs text-muted-foreground">
                Members get entries from every mode chosen here, and their app picks one that works.
                Offered where at least two of them are available.
              </p>
            {:else}
              <p class="mt-1 text-xs text-muted-foreground">Leave empty for a normal mode.</p>
            {/if}
          {/if}
        </div>
      {/if}
      <label class="flex items-center gap-3 text-sm">
        <Checkbox
          checked={isFamilyDefault}
          onCheckedChange={(v) => (isFamilyDefault = v === true)}
        />
        <span>Select first in this group</span>
      </label>
      <label class="flex items-center gap-3 text-sm">
        <Checkbox
          checked={isCensorshipRecommended}
          onCheckedChange={(v) => (isCensorshipRecommended = v === true)}
        />
        <span>Censorship recommendation</span>
      </label>
      <p class="text-xs text-muted-foreground/80 -mt-2">
        Suggest in listed countries when available on the member’s backend.
      </p>
    </div>

    {#if save.isError}
      <p role="alert" class="text-destructive text-sm">{apiErrorMessage(save.error)}</p>
    {/if}
    <Dialog.Footer>
      <Button variant="ghost" onclick={() => onOpenChange(false)} disabled={save.isPending}>
        Cancel
      </Button>
      <Button
        onclick={() => save.mutate()}
        disabled={save.isPending ||
          backends.size === 0 ||
          !group ||
          !!backupError ||
          !!bundleError ||
          invalidSlug ||
          (!isEdit && !label.trim()) ||
          (isEdit && !mode?.builtIn && !label.trim())}
      >
        {save.isPending ? 'Saving…' : isEdit ? 'Save changes' : 'Create mode'}
      </Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
