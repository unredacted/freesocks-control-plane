<script lang="ts">
  import { slide } from 'svelte/transition';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import { Label } from '@client/components/ui/label';
  import { Switch } from '@client/components/ui/switch';
  import SlidersHorizontal from '@lucide/svelte/icons/sliders-horizontal';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import { queryKeys, setProfileSettings } from '../lib/queries';
  import { t } from '../lib/i18n/index.svelte';
  import { apiErrorMessage } from '../lib/errors';
  import type { ProfileSettings } from '../../shared/contracts/account';

  /**
   * The member's own profile settings (convex/lib/profileSettings.ts): options
   * FCP applies to the configuration their apps fetch. Opt-in: collapsed until
   * the member opens it, and the first open on each visit asks them to confirm
   * a warning, like the raw configuration. Each option is one switch row, so
   * more can join the list later.
   *
   * Only options FCP really controls belong here. The apps write their own TUN
   * block (its DNS hijack among it), so the DNS option says so beside it.
   */
  interface Props {
    settings: ProfileSettings;
  }
  let { settings }: Props = $props();

  const qc = useQueryClient();
  const uid = $props.id();
  let open = $state(false);
  let acknowledged = $state(false);
  let confirmOpen = $state(false);
  let saving = $state(false);
  // Set while a save is in flight, so the switch shows the member's pick at once.
  let pending = $state<ProfileSettings | null>(null);
  const current = $derived(pending ?? settings);
  const anyOn = $derived(Object.values(current).some((v) => v === true));

  function toggle() {
    if (open) {
      open = false;
      return;
    }
    if (!acknowledged) {
      confirmOpen = true;
      return;
    }
    open = true;
  }

  function confirmOpenSettings() {
    acknowledged = true;
    confirmOpen = false;
    open = true;
  }

  async function save(next: ProfileSettings) {
    saving = true;
    pending = next;
    try {
      await setProfileSettings(next);
      await qc.invalidateQueries({ queryKey: queryKeys.account });
      toast.success(t('advanced.saved'));
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      pending = null;
      saving = false;
    }
  }
</script>

<div class="rounded-lg border border-border/70 bg-card">
  <button
    type="button"
    class="flex min-h-14 w-full items-center justify-between gap-2 rounded-lg px-5 py-3 text-start font-bold text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background"
    onclick={toggle}
    aria-expanded={open}
  >
    <span class="flex items-center gap-2 text-muted-foreground">
      <SlidersHorizontal class="size-4 shrink-0" />
      {t('advanced.disclosure')}
      {#if anyOn}
        <span class="rounded-sm border border-border px-1.5 text-xs font-normal">
          {t('advanced.someOn')}
        </span>
      {/if}
    </span>
    <ChevronDown class="size-4 shrink-0 transition-transform {open ? 'rotate-180' : ''}" />
  </button>

  {#if open}
    <div class="space-y-4 px-5 pb-5 text-sm" transition:slide={{ duration: 180 }}>
      <p class="text-muted-foreground">{t('advanced.explainer')}</p>

      <div class="flex items-start gap-3 rounded-md border border-border p-4">
        <Switch
          id={`${uid}-own-resolver`}
          class="mt-0.5"
          checked={current.ownResolver}
          disabled={saving}
          aria-describedby={`${uid}-own-resolver-help ${uid}-own-resolver-hint`}
          onCheckedChange={(v) => void save({ ...current, ownResolver: v })}
        />
        <div class="min-w-0 flex-1 space-y-1">
          <Label for={`${uid}-own-resolver`}>{t('advanced.ownResolver.label')}</Label>
          <p id={`${uid}-own-resolver-help`} class="text-xs text-muted-foreground">
            {t('advanced.ownResolver.help')}
          </p>
          <p id={`${uid}-own-resolver-hint`} class="text-xs text-muted-foreground">
            {t('advanced.ownResolver.appHint')}
          </p>
        </div>
      </div>

      <p class="text-xs text-muted-foreground">{t('advanced.applyHint')}</p>
    </div>
  {/if}
</div>

<!-- First open on each visit: what these settings do, acknowledged explicitly. -->
<Dialog.Root bind:open={confirmOpen}>
  <Dialog.Content class="sm:max-w-md">
    <Dialog.Header>
      <Dialog.Title>{t('advanced.confirmTitle')}</Dialog.Title>
      <Dialog.Description>{t('advanced.confirmBody')}</Dialog.Description>
    </Dialog.Header>
    <Dialog.Footer>
      <Button variant="ghost" onclick={() => (confirmOpen = false)}>{t('common.cancel')}</Button>
      <Button onclick={confirmOpenSettings}>{t('advanced.confirmCta')}</Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
