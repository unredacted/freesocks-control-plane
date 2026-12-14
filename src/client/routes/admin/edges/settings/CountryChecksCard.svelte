<script lang="ts">
  /**
   * Checks from inside (docs/edges.md "Checks from inside a country"), a
   * section of the SNI settings sheet (`/admin/servers/snis?settings=1`,
   * SniSettingsSheet): the switch for `edge.sni.vantage.enabled`
   * with its residual risk beside it, the countries they run from (read only:
   * changed on the Countries tab), the services, "Apply suggestions by
   * themselves", real-site checks, and the budget in one line (its numbers
   * are further down the same sheet).
   */
  import AutoSaveStatus from './AutoSaveStatus.svelte';
  import DirtyNavigationGuard from '@client/lib/DirtyNavigationGuard.svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Card, CardContent } from '@client/components/ui/card';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Label } from '@client/components/ui/label';
  import { Switch } from '@client/components/ui/switch';
  import Link from '@client/components/Link.svelte';
  import { ApiCallError } from '@client/lib/api';
  import { invalidateSni, patchSniConfig, sniConfigQuery } from '@client/lib/sniApi';
  import type { SniConfigPatch } from '../../../../../shared/contracts/sni';
  import SectionHeader from '../components/SectionHeader.svelte';
  import { edgesPaths } from '../lib/routes';
  import { sniErrorWords, vantageState } from '../names/lib/words';

  const qc = useQueryClient();
  /** `level`: 2 under the SNIs tab's Settings view, where they sit as sections. */
  let { level = 1 }: { level?: 1 | 2 } = $props();
  const uid = $props.id();
  const config = sniConfigQuery();
  const codeOf = (e: unknown) => (e instanceof ApiCallError ? e.payload.error.code : null);

  let on = $derived(config.data?.config.enabled ?? false);
  let writing = $state('');
  const saving = $derived(!!writing);
  let failures = $state<Record<string, string>>({});
  let vantage = $derived(config.data?.vantage);
  let curated = $derived(config.data?.config.curatedCountries ?? []);
  let checkedIn = $derived((vantage?.countries ?? []).filter((c) => curated.includes(c)));
  async function patchVantage(
    key: string,
    patch: NonNullable<SniConfigPatch['vantage']>,
    done?: string,
  ) {
    writing = key;
    delete failures[key];
    try {
      await patchSniConfig({ vantage: patch });
      if (done) toast.success(done);
    } catch (e) {
      failures[key] = sniErrorWords(codeOf(e));
    } finally {
      writing = '';
      invalidateSni(qc);
    }
  }
</script>

<DirtyNavigationGuard label="SNI settings" dirty={false} {saving} onDiscard={() => {}} />
{#snippet status(key: string)}
  <AutoSaveStatus saving={writing === key} error={failures[key]} />
{/snippet}

<SectionHeader
  {level}
  title="Checks from inside"
  description="Measurement services try each SNI on one of your published addresses from inside the countries you turn on. SNI list pages then suggest where an SNI works or is blocked, and you decide what is applied."
/>

{#if config.isPending}
  <p class="text-muted-foreground text-sm">Loading…</p>
{:else if config.isError}
  <p class="text-destructive text-sm">{sniErrorWords(codeOf(config.error))}</p>
{:else if vantage}
  <Card>
    <CardContent class="space-y-4 py-5 text-sm">
      <p class="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2">
        These checks run on other people's machines in those countries, often home connections. Each
        is one member-like handshake with an SNI a large site serves, at most every few days per
        SNI. Nothing in it names FreeSocks, but whoever runs a vantage sees the address and the SNI.
        Turn a country on only if that is acceptable there.
      </p>
      <div class="flex items-start gap-3">
        <Switch
          id={`${uid}-vantage`}
          class="mt-0.5"
          disabled={saving}
          bind:checked={
            () => vantage.enabled,
            (v) =>
              void patchVantage('enabled', { enabled: v }, v ? 'Checks are on.' : 'Checks are off.')
          }
        />
        <div>
          <Label for={`${uid}-vantage`}>Run checks</Label>
          <p class="text-muted-foreground">
            {vantageState(on, vantage.enabled, checkedIn)}
          </p>
          {@render status('enabled')}
        </div>
      </div>
      <div class="space-y-1">
        <p class="font-medium">Countries</p>
        <p class="text-muted-foreground">
          {checkedIn.length > 0 ? `${checkedIn.join(', ')}.` : 'None.'}
          These are the countries on the censored-country list with "Check SNIs from inside" on.
          <Link
            href={edgesPaths.settings({ group: 'countries' })}
            class="underline underline-offset-2"
          >
            Change them under Countries.
          </Link>
        </p>
      </div>
      <fieldset class="space-y-2">
        <legend class="font-medium">Services</legend>
        <div class="flex flex-wrap items-center gap-2">
          <Checkbox
            id={`${uid}-gp`}
            disabled={saving}
            bind:checked={
              () => vantage.sources.globalping,
              (v) => void patchVantage('globalping', { sources: { globalping: v === true } })
            }
          />
          <Label for={`${uid}-gp`} class="font-normal">Globalping</Label>
          {@render status('globalping')}
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <Checkbox
            id={`${uid}-ra`}
            disabled={saving}
            bind:checked={
              () => vantage.sources.ripeatlas,
              (v) => void patchVantage('ripeatlas', { sources: { ripeatlas: v === true } })
            }
          />
          <Label for={`${uid}-ra`} class="font-normal">RIPE Atlas</Label>
          {@render status('ripeatlas')}
          {#if vantage.sources.ripeatlas && !config.data?.vantageSources.ripeatlas}
            <span class="text-muted-foreground">
              Needs its key under
              <Link
                href={edgesPaths.settings({ section: 'probes' })}
                class="underline underline-offset-2"
              >
                Settings, Probes
              </Link>.
            </span>
          {/if}
        </div>
      </fieldset>
      <div class="flex items-start gap-3">
        <Switch
          id={`${uid}-auto`}
          class="mt-0.5"
          disabled={saving}
          bind:checked={
            () => vantage.autoApply, (v) => void patchVantage('autoApply', { autoApply: v })
          }
        />
        <div>
          <Label for={`${uid}-auto`}>Apply suggestions by themselves</Label>
          <p class="text-muted-foreground">
            Only where nobody has judged the SNI in that country. Never over an operator's mark, and
            never a block that would leave a node with no usable SNI there.
          </p>
          {@render status('autoApply')}
        </div>
      </div>
      <div class="flex items-start gap-3">
        <Switch
          id={`${uid}-real`}
          class="mt-0.5"
          disabled={saving}
          bind:checked={
            () => vantage.realHost,
            (v) =>
              void patchVantage(
                'realHost',
                { realHost: v },
                v ? 'Real-site checks are on.' : 'Real-site checks are off.',
              )
          }
        />
        <div>
          <Label for={`${uid}-real`}>Also check each SNI against its real site</Label>
          <p class="text-muted-foreground">
            The same vantages also try each SNI on its real site. That tells a blocked SNI from a
            blocked address. It is an ordinary visit to that site, but it doubles the checks each
            batch spends. Results show on Countries and are never applied.
          </p>
          {@render status('realHost')}
        </div>
      </div>
      <p class="text-muted-foreground">
        At most {vantage.hourlyBudget} checks an hour, each SNI again after
        {vantage.intervalHours} hours, from up to {vantage.perCountryLimit} vantages.
        <Link
          href={edgesPaths.settings({ field: 'sni.knob.checks.hourlyBudget' })}
          class="underline underline-offset-2"
        >
          Change these numbers.
        </Link>
      </p>
    </CardContent>
  </Card>
{/if}
