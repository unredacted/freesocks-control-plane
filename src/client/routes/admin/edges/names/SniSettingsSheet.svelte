<script lang="ts">
  /**
   * SNI settings (`?settings=1` over the SNIs tab): what the SNIs tab's old
   * Settings view held, until it moves to Settings. The switches (SNI lists,
   * testing new SNIs with FCP's client check, lists with a site per SNI),
   * then Checks from inside (CountryChecksCard), Finding SNIs (networks, the
   * top-sites search, imports: NamesAdvanced) and the numbers behind it all
   * (SniSettings), each a section of one sheet.
   *
   * Props:
   *   open      shown
   *   onClose   the sheet was closed
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Label } from '@client/components/ui/label';
  import * as Sheet from '@client/components/ui/sheet';
  import { Switch } from '@client/components/ui/switch';
  import { ApiCallError } from '@client/lib/api';
  import { invalidateSni, patchSniConfig, sniConfigQuery } from '@client/lib/sniApi';
  import CountryChecksCard from './CountryChecksCard.svelte';
  import NamesAdvanced from './NamesAdvanced.svelte';
  import SniSettings from './SniSettings.svelte';
  import { autoTestSwitchLine, namesSwitchLine } from './lib/listWords';
  import { routerSwitchLine } from './lib/routerWords';
  import { sniErrorWords } from './lib/words';

  let { open, onClose }: { open: boolean; onClose: () => void } = $props();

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

{#snippet heading(title: string)}
  <h2 class="text-muted-foreground mb-3 text-[11px] font-semibold tracking-wide uppercase">
    {title}
  </h2>
{/snippet}

<Sheet.Root
  {open}
  onOpenChange={(o) => {
    if (!o) onClose();
  }}
>
  <Sheet.Content side="right" class="gap-0 sm:max-w-2xl">
    <Sheet.Header class="border-b">
      <Sheet.Title>SNI settings</Sheet.Title>
      <Sheet.Description>
        The switches, checks from inside countries, finding SNIs and the numbers behind them.
      </Sheet.Description>
    </Sheet.Header>

    <div class="flex-1 space-y-10 overflow-y-auto p-4 sm:p-6">
      <section class="space-y-4 text-sm" aria-labelledby={`${uid}-switches`}>
        <h2 id={`${uid}-switches`} class="sr-only">Switches</h2>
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
              <Label for={`${uid}-auto`} class="font-medium">
                Test new SNIs with FCP's client check
              </Label>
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
                    ? 'Lists with a site per SNI are on. A transport uses one only once you turn its router on.'
                    : 'Lists with a site per SNI are off. Routers already on keep running until you turn them off.',
                )}
            />
            <div>
              <Label for={`${uid}-router`} class="font-medium">Lists with a site per SNI</Label>
              <p id={`${uid}-router-help`} class="text-muted-foreground">
                {routerSwitchLine(routerOn)}
              </p>
            </div>
          </div>
        {/if}
      </section>

      <section>
        <CountryChecksCard level={2} />
      </section>
      <section>
        {@render heading('Finding SNIs')}
        <NamesAdvanced />
      </section>
      <section>
        <SniSettings level={2} />
      </section>
    </div>
  </Sheet.Content>
</Sheet.Root>
