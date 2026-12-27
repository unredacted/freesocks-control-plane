<script lang="ts">
  /**
   * The note that a key names no server right now: every group it is in serves
   * nothing (the account view's `subscription.noServers`,
   * convex/lib/remnawavePlacement.ts `keyHasNoServers`), so no app can connect
   * with it, however healthy the machines behind it look. The way out is
   * another connection mode: the account page has the picker beside the note,
   * so only the sign-up page passes `href` to it.
   */
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import Link from './Link.svelte';
  import { t } from '../lib/i18n/index.svelte';

  let { href }: { href?: string } = $props();
</script>

<div
  role="alert"
  class="flex items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-5 py-4"
>
  <TriangleAlert
    class="mt-0.5 size-5 shrink-0 text-amber-700 dark:text-amber-300"
    aria-hidden="true"
  />
  <div class="min-w-0 space-y-1">
    <p class="font-bold">{t('account.noServers.title')}</p>
    <p class="text-[15px]">{t('account.noServers.body')}</p>
    {#if href}
      <p class="text-[15px]">
        <Link {href} class="link-brand font-semibold text-foreground">
          {t('account.noServers.action')}
        </Link>
      </p>
    {/if}
  </div>
</div>
