<script lang="ts">
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import PrivacyWarning from './PrivacyWarning.svelte';
  import { t } from '../lib/i18n/index.svelte';

  /**
   * Confirmation dialog for `/api/v1/account/switch-mode` (the connection-mode /
   * transport choice). Private destinations require a separate opt-in to
   * preserve unsealed subscription links.
   */
  interface Props {
    open: boolean;
    /** Human label of the mode being switched TO (localized title). */
    targetLabel: string;
    privateTarget: boolean;
    /** The member leaves a mode that handed out a raw configuration: what they
     *  copied into their app stops working, and they add the link instead. */
    leavingRaw?: boolean;
    /** Set when the target is a Privacy mode and the member connects from a
     *  censored country (lib/privacyWarning.ts): staying becomes the main button. */
    warning?: { mode: string; country: string; freedom: string } | null;
    deviceCount: number;
    onCancel: () => void;
    onConfirm: (keepUnsealedUrls: boolean) => void;
    busy: boolean;
  }

  let {
    open = $bindable(),
    targetLabel,
    privateTarget,
    leavingRaw = false,
    warning = null,
    deviceCount,
    onCancel,
    onConfirm,
    busy,
  }: Props = $props();

  let keepUnsealedUrls = $state(false);
  const confirm = () => onConfirm(privateTarget && keepUnsealedUrls);

  function onOpenChange(next: boolean) {
    // Don't allow Escape / outside-click while the switch is in flight: a
    // mid-request close could leave the user unsure whether the new key issued.
    if (!next && busy) return;
    open = next;
    if (!next) onCancel();
  }
</script>

<Dialog.Root bind:open {onOpenChange}>
  <Dialog.Content class="sm:max-w-md">
    <Dialog.Header>
      <Dialog.Title>{t('delivery.confirmTitle', { label: targetLabel })}</Dialog.Title>
      <Dialog.Description>
        {privateTarget
          ? t('delivery.privateSwitchBody')
          : t(leavingRaw ? 'delivery.leaveRawBody' : 'delivery.confirmBody', {
              label: targetLabel,
            })}
      </Dialog.Description>
    </Dialog.Header>
    {#if warning}
      <PrivacyWarning {...warning} />
    {/if}
    {#if privateTarget}
      <label class="flex items-start gap-2 text-sm">
        <input type="checkbox" bind:checked={keepUnsealedUrls} disabled={busy} />
        {t('delivery.keepUnsealedUrls')}
      </label>
    {:else}
      <ul class="text-sm space-y-1 list-disc ps-5">
        {#if !leavingRaw}
          <li>{t('delivery.confirmPoint1', { label: targetLabel })}</li>
        {/if}
        <li>{t('delivery.confirmPoint2')}</li>
        {#if deviceCount > 0}
          <li>{t('delivery.confirmPointDevices', { count: deviceCount })}</li>
        {/if}
      </ul>
    {/if}
    <Dialog.Footer>
      {#if warning}
        <Button variant="outline" onclick={confirm} disabled={busy}>
          {busy ? t('delivery.working') : t('delivery.privacyWarnAnyway', { mode: warning.mode })}
        </Button>
        <Button onclick={onCancel} disabled={busy}>
          {t('delivery.privacyWarnStay', { freedom: warning.freedom })}
        </Button>
      {:else}
        <Button variant="ghost" onclick={onCancel} disabled={busy}>{t('common.cancel')}</Button>
        <Button onclick={confirm} disabled={busy} variant="default">
          {busy ? t('delivery.working') : t('delivery.confirm')}
        </Button>
      {/if}
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
