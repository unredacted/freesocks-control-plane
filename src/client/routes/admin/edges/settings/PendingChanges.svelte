<script lang="ts" module>
  /** Only display-safe descriptions belong here. Never pass a secret value. */
  export type ChangeLine = { label: string; from?: string; to?: string };
</script>

<script lang="ts">
  import { Button } from '@client/components/ui/button';
  import DirtyNavigationGuard from '@client/lib/DirtyNavigationGuard.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import { keepFocusVisible } from './keepFocusVisible';

  let {
    label,
    changes,
    invalid = false,
    saving,
    error,
    note,
    onDiscard,
    onSave,
  }: {
    label: string;
    changes: ChangeLine[];
    invalid?: boolean;
    saving: boolean;
    error?: string | null;
    note?: string;
    onDiscard: () => void;
    onSave: () => void;
  } = $props();
  let reviewing = $state(false);
  const dirty = $derived(invalid || changes.length > 0);
  const canSave = $derived(!invalid && !saving && changes.length > 0);

  export function review() {
    if (canSave) reviewing = true;
  }

  function shortcut(event: KeyboardEvent) {
    if (
      !canSave ||
      event.defaultPrevented ||
      reviewing ||
      event.key !== 'Enter' ||
      !(event.ctrlKey || event.metaKey)
    )
      return;
    if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
    event.preventDefault();
    review();
  }
</script>

{#snippet diff(c: ChangeLine)}
  <span>{c.label}</span>
  {#if c.to !== undefined}
    <span class="ms-1 tabular-nums">
      {c.from} <span aria-hidden="true">→</span><span class="sr-only"> becomes </span>
      <strong class="text-foreground">{c.to}</strong>
    </span>
  {/if}
{/snippet}

<svelte:window onkeydown={shortcut} />

{#if dirty || saving}
  <div
    class="bg-popover sticky bottom-3 z-20 mt-3 flex flex-wrap items-center gap-x-5 gap-y-2 rounded-xl border px-4 py-3 text-sm shadow-md [overflow-wrap:anywhere]"
    data-slot="pending-changes"
    use:keepFocusVisible
  >
    <div class="min-w-0 flex-1 basis-80">
      <div role="status">
        <p class="m-0 font-semibold">
          {saving
            ? 'Saving…'
            : invalid
              ? 'Check your input'
              : `${changes.length} pending ${changes.length === 1 ? 'change' : 'changes'}`} · {label}
        </p>
        {#if invalid}
          <p class="text-destructive m-0 text-[13px]">Fix the highlighted fields before saving.</p>
        {:else if changes[0]}
          <p class="text-muted-foreground m-0 line-clamp-2 text-[13px]">
            {@render diff(changes[0])}
            {#if changes.length > 1}
              · +{changes.length - 1} more{/if}
          </p>
        {/if}
      </div>
      {#if error}
        <p class="text-destructive m-0 text-[13px]" role="alert">Save failed. {error}</p>
      {/if}
    </div>
    <div class="flex grow flex-wrap items-center justify-between gap-2 sm:grow-0">
      <Button variant="ghost" class="max-sm:h-11 px-2" disabled={saving} onclick={onDiscard}>
        Discard edit{changes.length > 1 ? 's' : ''}
      </Button>
      <Button
        class="max-sm:h-11"
        disabled={!canSave}
        aria-keyshortcuts="Control+Enter Meta+Enter"
        title="Review changes (Ctrl or ⌘ + Enter)"
        onclick={review}
      >
        {saving ? 'Saving…' : 'Review & save'}
      </Button>
    </div>
  </div>

  <ConfirmDialog
    bind:open={reviewing}
    title="Save only {label}?"
    body="Only the changes shown here will be saved."
    cancelLabel="Keep editing"
    confirmLabel="Save"
    confirmDisabled={!canSave}
    onConfirm={() => {
      reviewing = false;
      if (canSave) onSave();
    }}
  >
    <ul class="divide-y text-sm [overflow-wrap:anywhere]" aria-label="Pending changes in {label}">
      {#each changes as c}
        <li class="py-2">{@render diff(c)}</li>
      {/each}
    </ul>
    {#if note}<p class="mt-2 text-sm font-medium">{note}</p>{/if}
  </ConfirmDialog>
{/if}

<DirtyNavigationGuard {dirty} {saving} {label} {onDiscard} />
