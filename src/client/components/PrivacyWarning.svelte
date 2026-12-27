<script lang="ts">
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import type { Snippet } from 'svelte';
  import { countryName } from '../lib/countries';
  import { getLocale, t } from '../lib/i18n/index.svelte';

  /**
   * "Privacy Mode probably won't connect from Iran" (lib/privacyWarning.ts),
   * in the sign-up picker and in the switch dialog. `mode` and `freedom` are
   * the two families' names as the picker shows them.
   */
  interface Props {
    mode: string;
    freedom: string;
    /** A country code. */
    country: string;
    /** The way out, where the caller has no button of its own for it. */
    action?: Snippet;
  }
  let { mode, freedom, country, action }: Props = $props();
</script>

<div
  class="flex items-start gap-3 rounded-lg border border-amber-600/40 bg-amber-500/10 px-4 py-3 text-[15px]"
  data-testid="privacy-warning"
  role="status"
>
  <TriangleAlert class="mt-0.5 size-4 shrink-0 text-amber-700 dark:text-amber-400" />
  <div class="min-w-0 space-y-2">
    <p class="font-bold text-foreground">
      {t('delivery.privacyWarnTitle', { mode, country: countryName(country, getLocale()) })}
    </p>
    <p class="text-muted-foreground">{t('delivery.privacyWarnBody', { freedom })}</p>
    {@render action?.()}
  </div>
</div>
