<script lang="ts">
  /**
   * Settings -> Advanced -> SNIs, its switches: testing new SNIs with FCP's
   * client check (`edge.sni.autoConfirm`) and lists with a site per SNI
   * (`edge.sni.routerEnabled`). The SNI lists switch itself is on Everyday;
   * while it is off these two say so and wait. Each saves when flipped
   * (`PATCH sni/config`).
   *
   * Props:
   *   showAuto?: boolean     default true (a search can hide one switch)
   *   showRouter?: boolean
   *   autoId?: string        element ids of the two lines (`?field=` scrolls to them)
   *   routerId?: string
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Label } from '@client/components/ui/label';
  import { Switch } from '@client/components/ui/switch';
  import Link from '@client/components/Link.svelte';
  import { ApiCallError } from '@client/lib/api';
  import { invalidateSni, patchSniConfig, sniConfigQuery } from '@client/lib/sniApi';
  import { edgesPaths } from '../lib/routes';
  import { autoTestSwitchLine } from '../names/lib/listWords';
  import { routerSwitchLine } from '../names/lib/routerWords';
  import { sniErrorWords } from '../names/lib/words';

  interface Props {
    showAuto?: boolean;
    showRouter?: boolean;
    autoId?: string;
    routerId?: string;
  }
  let { showAuto = true, showRouter = true, autoId, routerId }: Props = $props();

  const qc = useQueryClient();
  const uid = $props.id();
  const config = sniConfigQuery();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);

  const on = $derived(config.data?.config.enabled ?? false);
  const autoOn = $derived(config.data?.config.autoConfirm ?? false);
  const routerOn = $derived(config.data?.config.routerEnabled ?? false);
  let saving = $state(false);
  async function patch(p: { autoConfirm?: boolean; routerEnabled?: boolean }, done: string) {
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

<div class="space-y-4 text-sm">
  {#if config.data && !on}
    <p class="text-muted-foreground m-0">
      SNI lists are off, so these wait.
      <Link
        href={edgesPaths.settings({ field: 'sni.enabled' })}
        class="text-primary underline underline-offset-4"
      >
        Turn them on in Everyday
      </Link>
    </p>
  {/if}
  {#if showAuto}
    <div id={autoId} class="flex items-start gap-3">
      <Switch
        id={`${uid}-auto`}
        class="mt-0.5"
        checked={autoOn}
        disabled={saving || !config.data || !on}
        aria-describedby={`${uid}-auto-help`}
        onCheckedChange={(v) =>
          void patch(
            { autoConfirm: v },
            v
              ? 'FCP tests new SNIs on each node by itself.'
              : 'FCP no longer tests new SNIs. A send waits for a test on each node.',
          )}
      />
      <div class="min-w-0">
        <Label for={`${uid}-auto`} class="font-medium">Test new SNIs with the app check</Label>
        <p id={`${uid}-auto-help`} class="text-muted-foreground m-0 text-xs">
          {autoTestSwitchLine(autoOn, config.data?.clientCheck)}
        </p>
      </div>
    </div>
  {/if}
  {#if showRouter}
    <div id={routerId} class="flex items-start gap-3">
      <Switch
        id={`${uid}-router`}
        class="mt-0.5"
        checked={routerOn}
        disabled={saving || !config.data || !on}
        aria-describedby={`${uid}-router-help`}
        onCheckedChange={(v) =>
          void patch(
            { routerEnabled: v },
            v
              ? 'Lists with a site per SNI are on. A transport uses one only once you turn its router on.'
              : 'Lists with a site per SNI are off. Routers already on keep running until you turn them off.',
          )}
      />
      <div class="min-w-0">
        <Label for={`${uid}-router`} class="font-medium">Lists with a site per SNI</Label>
        <p id={`${uid}-router-help`} class="text-muted-foreground m-0 text-xs">
          {routerSwitchLine(routerOn)}
        </p>
      </div>
    </div>
  {/if}
</div>
