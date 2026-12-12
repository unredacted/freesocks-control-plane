<script lang="ts">
  import { untrack } from 'svelte';
  import * as Dialog from '@client/components/ui/dialog';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import type { AdminConnectionModeFamily } from '../../../shared/contracts/connectionModes';
  import { MODE_ICON_IDS } from '../../lib/connectionModeIconIds';
  import { resolveModeIcon } from '../../lib/connectionModeIcons';
  import { createMutation } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { ModeSlug } from '@shared/contracts/connectionModes';
  import { adminFamilyName } from '@client/lib/connectionModeCopy';
  import { z } from 'zod';

  /**
   * Modal editor for one connection-mode FAMILY (the parent card in the member
   * picker). The slug is the immutable wire id — set once at create. A label is
   * required for admin-created families (new ids have no built-in translation);
   * built-ins may leave it blank to keep the translated copy.
   */
  interface Props {
    family?: AdminConnectionModeFamily;
    childNames?: string[];
    onClose: () => void;
    onSaved: () => void;
  }
  let { family, childNames = [], onClose, onSaved }: Props = $props();

  let open = $state(true);
  const isEdit = $derived(!!family);

  const init = ((f: Props['family']) => ({
    slug: f?.id ?? '',
    label: f?.label ?? '',
    description: f?.description ?? '',
    audience: f?.audience ?? '',
    iconId: f?.iconId ?? 'zap',
    enabled: f?.enabled ?? true,
    order: f?.order ?? 0,
  }))(untrack(() => family));

  let slug = $state(init.slug);
  let label = $state(init.label);
  let description = $state(init.description);
  let audience = $state(init.audience);
  let iconId = $state(init.iconId);
  let enabled = $state(init.enabled);
  let order = $state(init.order);

  let PreviewIcon = $derived(resolveModeIcon(iconId));

  const invalidSlug = $derived(!isEdit && !ModeSlug.safeParse(slug.trim()).success);

  const save = createMutation(() => ({
    mutationFn: async () => {
      const payload: Record<string, unknown> = {
        label: label.trim() || null,
        description: description.trim() || null,
        audience: audience.trim() || null,
        iconId,
        enabled,
        order,
      };
      if (isEdit) {
        return apiClient.patch(
          `/api/v1/admin/connection-mode-families/${encodeURIComponent(family!.id)}`,
          payload,
          z.object({ ok: z.boolean() }),
        );
      }
      return apiClient.post(
        '/api/v1/admin/connection-mode-families',
        { ...payload, slug: slug.trim(), label: label.trim() },
        z.object({ id: z.string(), slug: z.string() }),
      );
    },
    onSuccess: () => {
      open = false;
      onSaved();
      toast.success(isEdit ? 'Group updated' : 'Group created');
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
      <Dialog.Title>{family ? `Edit ${adminFamilyName(family)}` : 'Add a group'}</Dialog.Title>
      <Dialog.Description>
        Members choose a group first, then a connection mode.
        {#if family}<code class="block text-xs">{family.id}</code>{/if}
      </Dialog.Description>
    </Dialog.Header>

    <div class="space-y-4">
      {#if !isEdit}
        <div>
          <label class="text-[13px] font-medium mb-1 block" for="fam-slug">Permanent ID</label>
          <Input
            id="fam-slug"
            bind:value={slug}
            aria-invalid={!!slug && invalidSlug}
            aria-describedby="family-id-help"
            placeholder="e.g. stealth"
            autocomplete="off"
          />
          <p
            id="family-id-help"
            class="text-xs mt-1 {slug && invalidSlug
              ? 'text-destructive'
              : 'text-muted-foreground'}"
          >
            Use 1 to 32 lowercase letters, digits or hyphens. Start with a letter or digit.
          </p>
        </div>
      {/if}
      <div>
        <label class="text-[13px] font-medium mb-1 block" for="fam-label">Label</label>
        <Input id="fam-label" bind:value={label} placeholder="e.g. Stealth Mode" maxlength={64} />
        {#if family?.builtIn}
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
        <label class="text-[13px] font-medium mb-1 block" for="fam-desc">Description</label>
        <textarea
          id="fam-desc"
          bind:value={description}
          rows={2}
          maxlength={500}
          placeholder="What is this group for?"
          class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"></textarea>
      </div>
      <div>
        <label class="text-[13px] font-medium mb-1 block" for="fam-audience"> Audience </label>
        <Input
          id="fam-audience"
          bind:value={audience}
          placeholder="e.g. For heavily censored networks"
          maxlength={80}
        />
        <p class="text-xs text-muted-foreground mt-1">
          Optional short note on the group card. Leave blank for the built-in text.
        </p>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label class="text-[13px] font-medium mb-1 block" for="fam-icon">Icon</label>
          <div class="flex items-center gap-2">
            <select
              id="fam-icon"
              bind:value={iconId}
              class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
            >
              {#each MODE_ICON_IDS as id (id)}<option value={id}>{id}</option>{/each}
            </select>
            <span class="rounded-md border border-border p-2">
              <PreviewIcon class="size-4 text-primary" />
            </span>
          </div>
        </div>
        <div>
          <label class="text-[13px] font-medium mb-1 block" for="fam-order">Order</label>
          <Input
            id="fam-order"
            type="number"
            value={order}
            oninput={(e) => (order = parseInt((e.target as HTMLInputElement).value, 10) || 0)}
          />
        </div>
      </div>
      <label class="flex items-center gap-3 text-sm">
        <Checkbox checked={enabled} onCheckedChange={(v) => (enabled = v === true)} />
        <span>Enabled</span>
      </label>
      {#if !enabled}
        <p class="bg-warning-soft rounded-md p-3 text-sm">
          Members won’t see this group{childNames.length ? ' or these modes' : ''}.
          {childNames.join(', ')}{#if childNames.length}
            · Existing keys and pool assignments stay in place.{/if}
        </p>
      {:else if family && !family.enabled}
        <p class="text-muted-foreground text-sm">
          Only modes that are individually enabled can appear again.
        </p>
      {/if}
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
          invalidSlug ||
          (!isEdit && !label.trim()) ||
          (isEdit && !family?.builtIn && !label.trim())}
      >
        {save.isPending ? 'Saving…' : isEdit ? 'Save changes' : 'Create family'}
      </Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
