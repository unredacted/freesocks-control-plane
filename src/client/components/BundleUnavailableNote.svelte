<script lang="ts">
  /**
   * The account page's note that an Automatic key has ways to connect that no
   * server offers right now (the account view's `subscription.bundleUnavailable`,
   * convex/lib/bundleDelivery.ts). Informational: the member's app uses the
   * other ways meanwhile; copying the configuration again later brings them back.
   */
  import Info from '@lucide/svelte/icons/info';
  import { t } from '../lib/i18n/index.svelte';

  /** The names of the ways that are off, as one list. */
  let { modes }: { modes: string } = $props();
</script>

<div
  role="note"
  aria-labelledby="bundle-unavailable-title"
  class="flex items-start gap-3 rounded-lg border border-border bg-muted/40 px-5 py-4"
>
  <Info class="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden="true" />
  <div class="min-w-0 space-y-1">
    <p id="bundle-unavailable-title" class="font-bold">
      {t('account.bundleUnavailable.title')}
    </p>
    <p class="text-[15px] text-muted-foreground">
      {t('account.bundleUnavailable.body', { modes })}
    </p>
  </div>
</div>
