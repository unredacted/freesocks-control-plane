<script lang="ts">
  /**
   * A payment from a bank account was submitted and is still clearing, which
   * takes days. Shown on the checkout return page and, for a signed-in member,
   * on every later account visit until it settles. No spinner: nothing will
   * change while they watch.
   */
  import Clock from '@lucide/svelte/icons/clock';
  import { t } from '../lib/i18n/index.svelte';

  interface Props {
    /** What the payment buys. */
    kind: 'self' | 'gift' | 'donation';
  }
  let { kind }: Props = $props();
</script>

<div class="space-y-2 rounded-xl border border-primary/30 bg-primary/5 p-4 text-[15px] sm:p-5">
  <p class="flex items-center gap-2 font-bold text-foreground">
    <Clock class="size-4 shrink-0 text-primary" aria-hidden="true" />
    {t('upgrade.bankTitle')}
  </p>
  <p class="text-body">{t('upgrade.bankWait')}</p>
  <p class="text-body">
    {kind === 'gift'
      ? t('upgrade.bankThenGift')
      : kind === 'donation'
        ? t('upgrade.bankThenDonation')
        : t('upgrade.bankThenSelf')}
  </p>
  <p class="text-sm text-muted-foreground">{t('upgrade.bankVerify')}</p>
</div>
