<script lang="ts">
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { t } from '../lib/i18n/index.svelte';

  /**
   * Confirmation dialog for rotating the account number - the most destructive
   * member action (it invalidates the only credential immediately). Mirrors
   * RegenerateModal/SwitchBackendModal so all three destructive account actions
   * share one shape: Dialog with focus trap + Escape, consequences up front,
   * destructive commit button, close blocked while the mutation is in flight.
   * The reveal of the NEW number afterwards stays in AccountNumberReveal.
   *
   * When the member has a key, a checkbox (ticked by default) also replaces the
   * key after the number changes: a leaked number usually means the key's link
   * was seen too, and changing the number alone leaves that link working. The
   * caller runs the regenerate; this dialog only carries the choice.
   */
  interface Props {
    open: boolean;
    onCancel: () => void;
    onConfirm: () => void;
    busy: boolean;
    /** The member has a key: offer to replace it too. */
    hasKey?: boolean;
    replaceKey?: boolean;
  }

  let {
    open = $bindable(),
    onCancel,
    onConfirm,
    busy,
    hasKey = false,
    replaceKey = $bindable(true),
  }: Props = $props();

  function onOpenChange(next: boolean) {
    if (!next && busy) return;
    open = next;
    if (!next) onCancel();
  }
</script>

<Dialog.Root bind:open {onOpenChange}>
  <Dialog.Content class="sm:max-w-md">
    <Dialog.Header>
      <Dialog.Title>{t('account.rotateTitle')}</Dialog.Title>
      <Dialog.Description>{t('account.rotateBody')}</Dialog.Description>
    </Dialog.Header>
    {#if hasKey}
      <label class="flex items-start gap-2 text-sm">
        <input
          id="rotate-replace-key"
          type="checkbox"
          class="mt-1"
          bind:checked={replaceKey}
          disabled={busy}
        />
        <span>
          <span class="font-medium">{t('account.rotateReplaceKey')}</span>
          <span class="mt-0.5 block text-xs text-muted-foreground">
            {t('account.rotateReplaceKeyHint')}
          </span>
        </span>
      </label>
    {/if}
    <Dialog.Footer>
      <Button variant="ghost" onclick={onCancel} disabled={busy}>{t('common.cancel')}</Button>
      <Button onclick={onConfirm} disabled={busy} variant="destructive">
        {busy ? t('account.rotating') : t('account.rotateConfirm')}
      </Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
