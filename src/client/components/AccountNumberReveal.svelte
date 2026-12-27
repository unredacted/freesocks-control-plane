<script lang="ts">
  /**
   * A2 (launch P0): the reveal-once account-number moment. The 32-digit number
   * is the user's ONLY credential and we can't recover it, so this is the one
   * screen that must not be clicked through by habit. One step:
   *  - the number, with "Save as a file" and "Copy" (and it can be written down),
   *  - a box to tick that it is saved; Continue waits for it. Ticked with
   *    nothing saved or copied here, the first Continue asks once whether all
   *    32 digits were written down. Copying alone is not enough: the next thing
   *    a new member copies is their key, over the number.
   *  - blocking AlertDialog: dismissal is refused until the box is ticked,
   *  - a `beforeunload` guard until then (refresh/close/back intercepted),
   *  - Copy is AWAITED with a manual-copy fallback (never a false "Copied"),
   *  - digits grouped into quads for transcription; copy/save use the raw form.
   * It used to require a download and then the number pasted back, which on a
   * phone means leaving the page to find the file. What still catches a lost
   * number: this browser stays signed in, and a signed-in member can change to
   * a new number from their account page.
   *
   * Used for BOTH the initial reveal (GetAccount) and the rotate reveal
   * (Account) - losing the new number after a rotation is equally fatal.
   */
  import * as AlertDialog from '@client/components/ui/alert-dialog';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { toast } from 'svelte-sonner';
  import { t } from '../lib/i18n/index.svelte';
  import { copyText } from '../lib/utils';
  import Copy from '@lucide/svelte/icons/copy';
  import Check from '@lucide/svelte/icons/check';
  import Download from '@lucide/svelte/icons/download';
  import ShieldAlert from '@lucide/svelte/icons/shield-alert';

  interface Props {
    open: boolean;
    accountId: string;
    /** Optional extra line (e.g. for the rotate flow: the old number stopped working). */
    rotated?: boolean;
    onClose: () => void;
  }

  let { open = $bindable(), accountId, rotated = false, onClose }: Props = $props();

  let saved = $state(false); // the box
  let downloaded = $state(false);
  let copied = $state(false);
  let askedOnce = $state(false);

  const grouped = $derived(accountId.replace(/(\d{4})(?=\d)/g, '$1 '));

  // Fresh state every time the modal (re)opens.
  $effect(() => {
    if (open) {
      saved = false;
      downloaded = false;
      copied = false;
      askedOnce = false;
    }
  });

  // beforeunload guard: until the box is ticked, warn before a refresh / tab
  // close / back-forward unload.
  $effect(() => {
    if (!open || saved) return;
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  });

  async function copy() {
    if (await copyText(accountId)) copied = true;
    else toast.error(t('common.copyFailed'));
  }

  function download() {
    try {
      const blob = new Blob(
        [`FreeSocks account number\n\n${accountId}\n\n${t('reveal.cannotRecover')}\n`],
        { type: 'text/plain' },
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = t('reveal.downloadFilename');
      a.click();
      URL.revokeObjectURL(url);
      downloaded = true;
    } catch {
      toast.error(t('common.copyFailed'));
    }
  }

  function onOpenChange(next: boolean) {
    if (!next && !saved) {
      toast.warning(t('reveal.leaveWarning'));
      open = true;
      return;
    }
    open = next;
    if (!next) onClose();
  }

  function done() {
    if (!saved) return;
    if (!downloaded && !copied && !askedOnce) {
      askedOnce = true;
      return;
    }
    open = false;
    onClose();
  }
</script>

<AlertDialog.Root bind:open {onOpenChange}>
  <AlertDialog.Content>
    <AlertDialog.Header>
      <AlertDialog.Title class="flex items-center gap-2">
        <ShieldAlert class="size-5 text-amber-600 dark:text-amber-500" aria-hidden="true" />
        {t('reveal.title')}
      </AlertDialog.Title>
      <AlertDialog.Description>
        {t('reveal.subtitle')}
        {#if rotated}
          <span class="mt-1 block font-medium">{t('reveal.cannotRecover')}</span>
        {/if}
      </AlertDialog.Description>
    </AlertDialog.Header>

    <!-- Deliberately NOT aria-live: auto-announcing the only credential aloud is a
         shoulder-surf/shared-device hazard. The dialog title gives SR users context;
         the number stays plain focusable, select-all text. -->
    <p
      dir="ltr"
      class="block select-all rounded-md border border-border bg-muted px-3 py-4 text-center font-mono text-lg tracking-wider break-words"
      data-testid="account-number"
      oncopy={() => (copied = true)}
    >
      {grouped}
    </p>

    <div class="flex flex-wrap gap-2">
      <Button
        onclick={download}
        variant={downloaded || copied ? 'outline' : 'default'}
        size="sm"
        class="min-h-11"
      >
        {#if downloaded}<Check class="size-4" />{:else}<Download class="size-4" />{/if}
        {t('reveal.saveFile')}
      </Button>
      <Button onclick={copy} variant="outline" size="sm" class="min-h-11">
        {#if copied}<Check class="size-4" />{:else}<Copy class="size-4" />{/if}
        {t('common.copy')}
      </Button>
    </div>
    <p class="text-sm text-muted-foreground" role="status">
      {copied && !downloaded ? t('reveal.copiedHint') : t('reveal.saveHint')}
    </p>

    <label class="flex min-h-11 cursor-pointer select-none items-center gap-3 text-[15px]">
      <Checkbox bind:checked={saved} data-testid="reveal-saved" />
      {t('reveal.savedCheckbox')}
    </label>
    {#if askedOnce && saved && !downloaded && !copied}
      <p class="text-sm font-semibold text-amber-700 dark:text-amber-400" role="alert">
        {t('reveal.notSavedHere')}
      </p>
    {/if}

    <AlertDialog.Footer>
      <Button onclick={done} disabled={!saved} class="min-h-11" data-testid="reveal-done">
        {t('reveal.continue')}
      </Button>
    </AlertDialog.Footer>
  </AlertDialog.Content>
</AlertDialog.Root>
