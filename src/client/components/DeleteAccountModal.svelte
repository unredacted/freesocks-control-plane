<script lang="ts">
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import * as Dialog from '@client/components/ui/dialog';
  import { t } from '../lib/i18n/index.svelte';
  import { confirmWordMatches } from '../lib/confirmWord';

  /**
   * Confirmation for deleting the account: the one member action that cannot
   * be undone at all. Same shape as the other destructive account dialogs
   * (consequences up front, destructive commit, close blocked while busy),
   * plus a typed confirm word in the member's language and, with a paid
   * membership still current, a warning that it ends now.
   */
  interface Props {
    open: boolean;
    /** The paid membership's end date (formatted), when one is current. */
    paidUntil: string | null;
    onCancel: () => void;
    onConfirm: () => void;
    busy: boolean;
  }

  let { open = $bindable(), paidUntil, onCancel, onConfirm, busy }: Props = $props();

  let typed = $state('');
  const word = $derived(t('account.deleteAccount.word'));
  const matches = $derived(confirmWordMatches(typed, word));

  function onOpenChange(next: boolean) {
    if (!next && busy) return;
    open = next;
    if (!next) {
      typed = '';
      onCancel();
    }
  }
</script>

<Dialog.Root bind:open {onOpenChange}>
  <Dialog.Content class="sm:max-w-md">
    <Dialog.Header>
      <Dialog.Title>{t('account.deleteAccount.dialogTitle')}</Dialog.Title>
      <Dialog.Description>{t('account.deleteAccount.dialogBody')}</Dialog.Description>
    </Dialog.Header>
    {#if paidUntil}
      <p
        class="rounded-sm border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm"
        role="alert"
      >
        {t('account.deleteAccount.paidWarning', { date: paidUntil })}
      </p>
    {/if}
    <p class="text-xs text-muted-foreground">{t('account.deleteAccount.signInAgain')}</p>
    <form
      class="space-y-2"
      onsubmit={(e) => {
        e.preventDefault();
        if (matches && !busy) onConfirm();
      }}
    >
      <label for="delete-account-word" class="block text-sm">
        {t('account.deleteAccount.typeLabel', { word })}
      </label>
      <Input
        id="delete-account-word"
        bind:value={typed}
        autocomplete="off"
        autocapitalize="off"
        spellcheck={false}
        maxlength={64}
        class="min-h-11"
        disabled={busy}
      />
      <Dialog.Footer class="pt-2">
        <Button type="button" variant="ghost" onclick={() => onOpenChange(false)} disabled={busy}>
          {t('common.cancel')}
        </Button>
        <Button type="submit" variant="destructive" disabled={!matches || busy}>
          {busy ? t('account.deleteAccount.deleting') : t('account.deleteAccount.confirm')}
        </Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
