<script lang="ts">
  /**
   * SNIs -> Settings (`/admin/servers/snis/settings`): the two switches (SNI
   * lists, testing new SNIs with FCP's client check), then the checks from
   * inside countries (CountryChecksCard) and the numbers behind it all
   * (SniSettings), as sections of one view.
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Label } from '@client/components/ui/label';
  import { Switch } from '@client/components/ui/switch';
  import { ApiCallError } from '@client/lib/api';
  import { invalidateSni, patchSniConfig, sniConfigQuery } from '@client/lib/sniApi';
  import CountryChecksCard from './CountryChecksCard.svelte';
  import SniSettings from './SniSettings.svelte';
  import SnisHeader from './SnisHeader.svelte';
  import { autoTestSwitchLine, namesSwitchLine } from './lib/listWords';
  import { routerSwitchLine } from './lib/routerWords';
  import { sniErrorWords } from './lib/words';

  const qc = useQueryClient();
  const uid = $props.id();
  const config = sniConfigQuery();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);

  let on = $derived(config.data?.config.enabled ?? false);
  let autoOn = $derived(config.data?.config.autoConfirm ?? false);
  let routerOn = $derived(config.data?.config.routerEnabled ?? false);
  let saving = $state(false);
  async function patch(
    p: { enabled?: boolean; autoConfirm?: boolean; routerEnabled?: boolean },
    done: string,
  ) {
    saving = true;
    try {
      await patchSniConfig(p);
      toast.success(done);
    } catch (e) {
      toast.error(sniErrorWords(codeOf(e)));
    } finally {
      saving = false;
      invalidateSni(qc);
    }
  }
</script>

<SnisHeader current="settings" />

<section class="mb-8 space-y-4 text-sm" aria-label="Switches">
  <div class="flex items-start gap-3">
    <Switch
      id={`${uid}-on`}
      class="mt-0.5"
      checked={on}
      disabled={saving || config.isPending}
      aria-describedby={`${uid}-on-help`}
      onCheckedChange={(v) =>
        void patch({ enabled: v }, v ? 'SNI lists are on.' : 'SNI lists are off.')}
    />
    <div>
      <Label for={`${uid}-on`} class="font-medium">SNI lists</Label>
      <p id={`${uid}-on-help`} class="text-muted-foreground">{namesSwitchLine(on)}</p>
    </div>
  </div>
  {#if on}
    <div class="flex items-start gap-3">
      <Switch
        id={`${uid}-auto`}
        class="mt-0.5"
        checked={autoOn}
        disabled={saving || config.isPending}
        aria-describedby={`${uid}-auto-help`}
        onCheckedChange={(v) =>
          void patch(
            { autoConfirm: v },
            v
              ? 'FCP tests new SNIs on each node by itself.'
              : 'FCP no longer tests new SNIs. A send waits for a test on each node.',
          )}
      />
      <div>
        <Label for={`${uid}-auto`} class="font-medium">Test new SNIs with FCP's client check</Label>
        <p id={`${uid}-auto-help`} class="text-muted-foreground">
          {autoTestSwitchLine(autoOn, config.data?.clientCheck)}
        </p>
      </div>
    </div>
    <div class="flex items-start gap-3">
      <Switch
        id={`${uid}-router`}
        class="mt-0.5"
        checked={routerOn}
        disabled={saving || config.isPending}
        aria-describedby={`${uid}-router-help`}
        onCheckedChange={(v) =>
          void patch(
            { routerEnabled: v },
            v
              ? 'Lists with a site per SNI are on. A port uses one only once you turn its router on.'
              : 'Lists with a site per SNI are off. Routers already on keep running until you turn them off.',
          )}
      />
      <div>
        <Label for={`${uid}-router`} class="font-medium">Lists with a site per SNI</Label>
        <p id={`${uid}-router-help`} class="text-muted-foreground">{routerSwitchLine(routerOn)}</p>
      </div>
    </div>
  {/if}
</section>

<div class="space-y-10">
  <div><CountryChecksCard level={2} /></div>
  <div><SniSettings level={2} /></div>
</div>
