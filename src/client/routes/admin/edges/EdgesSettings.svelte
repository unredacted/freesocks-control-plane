<script lang="ts">
  /**
   * Settings (`/admin/servers/settings`): ONE page for every knob. Without a
   * group it shows one search, the Common lines (settings/EverydaySettings.svelte,
   * each saving on its own) and then the topic groups (settings/groups.ts) as a
   * list; `?group=` opens one topic's editor, which saves a section at a time.
   * The search (`?q=`, `?changed=1`) covers the Common lines and every group.
   * `?field=` opens what holds a knob: a Common line (scrolled to and marked) or
   * its group's section. The old `/settings/advanced` redirects here.
   *
   * The index links into a single mounted editor. Searching inside a topic
   * leaves the editor mounted until the operator follows a result.
   */
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Search from '@lucide/svelte/icons/search';
  import { router } from '@client/stores/router.svelte';
  import { sniConfigQuery } from '@client/lib/sniApi';
  import { KNOBS, knobValue } from './names/lib/sniKnobs';
  import { topicsFor } from './settings/topics';
  import { tick, untrack } from 'svelte';
  import { Skeleton } from '@client/components/ui/skeleton';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Badge } from '@client/components/ui/badge';
  import { Button } from '@client/components/ui/button';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { cn } from '@client/lib/utils';
  import { searchParam, setSearchParams } from '@client/lib/urlState.svelte';
  import { edgeConfigQuery, freedomDeliveryQuery } from '@client/lib/edgesApi';
  import { drainWarningCodes } from '@shared/contracts/edgeCodes';
  import AdminListState from '../AdminListState.svelte';
  import PageHeader from '../servers/ui/PageHeader.svelte';
  import Link from '@client/components/Link.svelte';
  import { edgesPaths } from './lib/routes';
  import CodeNote from './components/CodeNote.svelte';
  import ConfigField from './settings/ConfigField.svelte';
  import SettingsSectionCard, { type ExtraChanges } from './settings/SettingsSectionCard.svelte';
  import RenderRules from './settings/RenderRules.svelte';
  import DeliveryBindingsCard from './settings/DeliveryBindingsCard.svelte';
  import FreedomDeliveryCard from './settings/FreedomDeliveryCard.svelte';
  import ClientCheckCard from './settings/ClientCheckCard.svelte';
  import CensoredCountriesCard from './settings/CensoredCountriesCard.svelte';
  import CountryDeliveryCard from './settings/CountryDeliveryCard.svelte';
  import CountryChecksCard from './settings/CountryChecksCard.svelte';
  import NamesAdvanced from './settings/NamesAdvanced.svelte';
  import SniSettings from './settings/SniSettings.svelte';
  import SniSwitches from './settings/SniSwitches.svelte';
  import EverydaySettings from './settings/EverydaySettings.svelte';
  import {
    COMMON_LABEL,
    EVERYDAY,
    EVERYDAY_IDS,
    everydayMatches,
    isEverydayField,
  } from './settings/everyday';
  import { CENSORED_LIST_USES } from './countries/censored';
  import CountryBudgets from './settings/CountryBudgets.svelte';
  import TrustCounts from './settings/TrustCounts.svelte';
  import { ConfigForm } from './settings/form.svelte';

  import {
    ALL_GROUPS,
    SETTINGS_GROUPS,
    groupLabel,
    parseGroup,
    type SettingsGroupId,
  } from './settings/groups';
  import {
    AUTO_PROVISION,
    BASIC_NUMBERS,
    BASIC_SWITCHES,
    COUNTRY_FIELDS,
    DETECTOR_FIELDS,
    ENTRY_IDS as E,
    L7_FIELDS,
    LIST_FIELDS,
    NAMES_FIELDS,
    NAME_ZONES_PATH,
    PROBE_FIELDS,
    PROBE_SOURCE_FIELDS,
    RENDER_GLOBAL_FIELDS,
    REPLACEMENT_FIELDS,
    TRUST_FIELDS,
    settingEntries,
    sniKnobEntryId,
    type Field,
    type SettingEntry,
  } from './settings/fields';
  import { changedFromDefault, fieldDomId, settingsView } from './settings/search';

  const config = edgeConfigQuery();
  const form = new ConfigForm(() => config.data);
  // The switch outside the edge config, for "Changed" (it defaults to off).
  const freedom = freedomDeliveryQuery();
  const sni = sniConfigQuery();

  const families = $derived(config.data?.families ?? []);
  // The Common lines are drawn by EverydaySettings (a search names them, with a link).
  const entries = $derived(settingEntries(families).filter((e) => !EVERYDAY_IDS.has(e.id)));
  // A country's own replacement budget: one number per listed country, blank = the fleet's.
  const censoredCountries = $derived(config.data?.censoredCountries ?? []);

  const groupParam = searchParam('group', ALL_GROUPS);
  const changedParam = searchParam('changed');
  const fieldParam = searchParam('field');
  const qParam = searchParam('q');
  // A `?field=` that is a Common line opens the page itself, with no filter over it.
  const commonField = $derived(isEverydayField(fieldParam.value));
  const changedOnly = $derived(!commonField && changedParam.value === '1');
  const field = $derived(
    entries.find(
      (e) => e.id === fieldParam.value.replace(/^edge\./, '') || e.key === fieldParam.value,
    ),
  );
  const group = $derived(
    commonField
      ? ALL_GROUPS
      : (field?.group ?? (qParam.value || changedOnly ? ALL_GROUPS : parseGroup(groupParam.value))),
  );
  const topics = $derived(group === ALL_GROUPS ? [] : topicsFor(group, entries));
  const selected = $derived(topics.find((t) => field && t.ids.includes(field.id)) ?? topics[0]);
  const show = (id: string) => selected?.ids.includes(id) ?? false;
  const anyShown = (fields: readonly Field[]) => fields.some((f) => show(f.path));
  const activePaths = $derived(entries.filter((e) => show(e.id)).flatMap((e) => e.paths));
  const knob = $derived(KNOBS.find((k) => show(sniKnobEntryId(k.id))));
  let localSearch = $state('');
  // Editing a setting or refreshing data should leave the search alone.
  $effect(() => {
    void router.search;
    localSearch = '';
  });
  const query = $derived(group === ALL_GROUPS ? (commonField ? '' : qParam.value) : localSearch);
  const searching = $derived(query.trim() !== '');
  function setQuery(q: string) {
    if (group !== ALL_GROUPS) localSearch = q;
    else setSearchParams({ q, group: null, field: null });
  }
  function clearFilters() {
    if (group !== ALL_GROUPS) localSearch = '';
    else setSearchParams({ q: null, changed: null, field: null, group: null });
  }
  const defaults = $derived(config.data?.defaults ?? {});
  function isChanged(e: SettingEntry): boolean {
    if (e.id === E.freedom) return freedom.data?.on === true;
    if (e.group === 'snis' && sni.data) {
      if (e.id === E.sniAutoTest) return sni.data.config.autoConfirm;
      if (e.id === E.sniRouter) return !!sni.data.config.routerEnabled;
      if (e.id === E.sniChecksInside) return sni.data.vantage.enabled;
      if (e.id === E.sniFinding) return !!sni.data.hunt?.enabled;
      const k = KNOBS.find((k) => sniKnobEntryId(k.id) === e.id);
      return !!k && knobValue(sni.data, k) !== k.default;
    }
    return changedFromDefault(form.base, defaults, e.paths);
  }
  const view = $derived(
    settingsView(entries, { group: ALL_GROUPS, query, changedOnly, isChanged }),
  );
  const onEveryday = $derived(
    (searching ? everydayMatches(query) : changedOnly ? EVERYDAY : []).filter(
      (r) =>
        !changedOnly ||
        (r.kind === 'sni'
          ? sni.data?.config.enabled
          : changedFromDefault(form.base, defaults, [
              ...('path' in r ? [r.path] : []),
              // A line that covers a topic knob (automation: `autoRotate`) is changed with it.
              ...(r.covers ?? []),
            ])),
    ),
  );
  const matches = $derived(view.total + onEveryday.length);

  let globalpingToken = $state('');
  let ripeAtlasKey = $state('');
  let flash = $state<string | null>(null);
  $effect(() => {
    const raw = fieldParam.value;
    const current = groupParam.value;
    if (!raw || !config.data) return;
    if (isEverydayField(raw)) {
      if (current || qParam.value || changedParam.value)
        untrack(() => setSearchParams({ group: null, q: null, changed: null }));
      return;
    }
    if (!field) return;
    if (current !== field.group || qParam.value || changedOnly) {
      untrack(() => setSearchParams({ group: field?.group, q: null, changed: null }));
    }
  });
  // Read only the resolved ID so a background refetch cannot steal focus.
  const targetId = $derived(
    config.data && !(field?.group === 'snis' && sni.isPending) ? field?.id : undefined,
  );
  $effect(() => {
    const id = targetId;
    if (!id) return;
    let cancelled = false;
    void tick().then(() => {
      if (cancelled) return;
      const el = document.getElementById(fieldDomId(id));
      el?.scrollIntoView({ block: el.offsetHeight > window.innerHeight ? 'start' : 'center' });
      el?.querySelector<HTMLElement>('input, button, select, textarea')?.focus({
        preventScroll: true,
      });
      flash = id;
    });
    const timer = setTimeout(() => {
      flash = null;
    }, 2500);
    return () => {
      cancelled = true;
      clearTimeout(timer);
      flash = null;
    };
  });
  const rowClass = (id: string) =>
    cn(
      'scroll-mt-24 rounded-md transition-shadow duration-300 motion-reduce:transition-none',
      flash === id && 'ring-ring/60 ring-offset-card ring-2 ring-offset-4',
    );

  // --- group details --------------------------------------------------------------
  // Drains members' apps cannot outlive at the refresh interval, judged on the
  // values as typed (the save answers with the same rule as warnings).
  const drainCodes = $derived.by(() => {
    const values = {
      drainMinutes: form.num('drainMinutes'),
      burnedDrainMinutes: form.num('burnedDrainMinutes'),
      updateIntervalHours: form.num('updateIntervalHours'),
    };
    return Object.values(values).every(Number.isFinite) ? drainWarningCodes(values) : [];
  });

  // What one Globalping run costs, as typed (lib/edgeConfig `globalpingTestsPerRun` on the server).
  const controlCount = $derived(
    form
      .str('country.controlCountries')
      .split(/[\s,]+/)
      .filter(
        (c) => /^[A-Za-z]{2}$/.test(c) && !form.list('probe.countries').includes(c.toUpperCase()),
      ).length,
  );
  const globalpingTestsPerRun = $derived(
    form.list('probe.countries').length *
      Math.max(1, Math.min(form.num('probe.perCountryLimit') || 1, 10)) +
      (form.bool('country.enabled') ? controlCount : 0),
  );

  // Address hostnames: the zones of every DNS account, ticked when eligible.
  const nameZones = $derived(config.data?.nameZones ?? []);
  const toggleZone = (id: string, on: boolean) => {
    const now = form.list(NAME_ZONES_PATH).filter((z) => z !== id);
    form.set(NAME_ZONES_PATH, on ? [...now, id] : now);
  };

  function secretChanges(): ExtraChanges | null {
    const secrets: Record<string, string> = {};
    const lines: string[] = [];
    if (globalpingToken.trim()) {
      secrets.globalpingToken = globalpingToken.trim();
      lines.push('Globalping token: a new value will be stored');
    }
    if (ripeAtlasKey.trim()) {
      secrets.ripeAtlasKey = ripeAtlasKey.trim();
      lines.push('RIPE Atlas key: a new value will be stored');
    }
    return lines.length > 0 ? { patch: { secrets }, lines } : null;
  }
  function clearSecrets() {
    globalpingToken = '';
    ripeAtlasKey = '';
  }

  const descriptionOf = (g: SettingsGroupId) =>
    SETTINGS_GROUPS.find((x) => x.id === g)?.description ?? '';
  const totalFor = (g: SettingsGroupId) => entries.filter((e) => e.group === g).length;
  const changedFor = (g: SettingsGroupId) =>
    entries.filter((e) => e.group === g && isChanged(e)).length;
</script>

{#snippet row(field: Field)}
  {#if show(field.path)}
    <div id={fieldDomId(field.path)} class={rowClass(field.path)}>
      <ConfigField {field} {form} />
    </div>
  {/if}
{/snippet}

{#snippet grid(fields: readonly Field[], cls = '')}
  {#if anyShown(fields)}
    <div class={cn('grid gap-5 sm:grid-cols-2', cls)}>
      {#each fields as field (field.path)}
        {@render row(field)}
      {/each}
    </div>
  {/if}
{/snippet}

{#snippet subhead(title: string, first = false)}
  <h3 class={cn('mb-2 text-sm font-medium', !first && 'mt-6')}>{title}</h3>
{/snippet}

{#snippet card(
  g: SettingsGroupId,
  body: import('svelte').Snippet,
  extra?: Partial<{
    note: string;
    extra: () => ExtraChanges | null;
    onSaved: () => void;
  }>,
)}
  <SettingsSectionCard
    id={g}
    title={selected?.label ?? groupLabel(g)}
    scope={topics.length > 1 ? groupLabel(g) : undefined}
    description={topics.length > 1
      ? `${groupLabel(g)} · Review and save this section separately.`
      : 'Review changes before saving this group.'}
    {form}
    paths={activePaths}
    note={extra?.note}
    extra={extra?.extra}
    onSaved={extra?.onSaved}
  >
    {@render body()}
  </SettingsSectionCard>
{/snippet}

{#snippet automatic()}
  {#if anyShown(BASIC_SWITCHES)}
    <div class="space-y-5">
      {#each BASIC_SWITCHES as field (field.path)}
        {@render row(field)}
      {/each}
    </div>
  {/if}
  {@render grid(BASIC_NUMBERS, anyShown(BASIC_SWITCHES) ? 'mt-6' : '')}
  {#if drainCodes.includes('drain_below_refresh') && show('drainMinutes')}
    <CodeNote issue={{ code: 'drain_below_refresh' }} tone="warning" class="mt-4" />
  {/if}
  {#if show(AUTO_PROVISION.path)}
    <div
      id={fieldDomId(AUTO_PROVISION.path)}
      class={cn(
        rowClass(AUTO_PROVISION.path),
        'rounded-lg border border-amber-500/40 bg-amber-500/5 p-3',
        (anyShown(BASIC_SWITCHES) || anyShown(BASIC_NUMBERS)) && 'mt-6',
      )}
    >
      <ConfigField field={AUTO_PROVISION} {form} />
    </div>
  {/if}
{/snippet}

{#snippet replacement()}
  {@render grid(REPLACEMENT_FIELDS)}
  {#if show(E.countryBudgets)}
    <div id={fieldDomId(E.countryBudgets)} class={rowClass(E.countryBudgets)}>
      <CountryBudgets codes={censoredCountries} {form} />
    </div>
  {/if}
  {#each drainCodes as code (code)}
    <CodeNote issue={{ code }} tone="warning" class="mt-4" />
  {/each}
{/snippet}

{#snippet trust()}
  {@render grid(TRUST_FIELDS)}
  {#if show(E.trustCounts)}
    <div id={fieldDomId(E.trustCounts)} class={rowClass(E.trustCounts)}>
      <TrustCounts />
    </div>
  {/if}
{/snippet}

{#snippet detection()}
  {@render grid(DETECTOR_FIELDS)}
{/snippet}

{#snippet probes()}
  {@const secrets = config.data!.secrets}
  {@const credentials = show(E.globalpingToken) || show(E.ripeAtlasKey)}
  {@const coverage = show(E.probeCountries) || anyShown(PROBE_FIELDS)}
  {#if !form.bool('probe.enabled')}
    <p class="text-muted-foreground mb-4 text-sm">
      <Link
        href={edgesPaths.settings({ field: 'probe.enabled' })}
        class="text-primary underline underline-offset-4"
      >
        Turn on reachability checks
      </Link> under Common to use these settings.
    </p>
  {/if}
  {#if anyShown(PROBE_SOURCE_FIELDS)}
    {@render subhead('Sources', true)}
    {@render grid(PROBE_SOURCE_FIELDS)}
  {/if}

  {#if credentials}
    {@render subhead('Credentials', !anyShown(PROBE_SOURCE_FIELDS))}
    <div class="grid gap-5 sm:grid-cols-2">
      {#if show(E.globalpingToken)}
        <div
          id={fieldDomId(E.globalpingToken)}
          class={cn('space-y-1.5', rowClass(E.globalpingToken))}
        >
          <div class="flex items-center gap-2">
            <Label for="edge-secret-globalping">Globalping token</Label>
            <Badge variant={secrets.globalpingToken ? 'success' : 'muted'}>
              {secrets.globalpingToken ? 'Set' : 'Not set'}
            </Badge>
          </div>
          <Input
            id="edge-secret-globalping"
            type="password"
            autocomplete="off"
            placeholder={secrets.globalpingToken
              ? 'Enter a new token to replace it'
              : 'Paste the token'}
            bind:value={globalpingToken}
          />
          <p class="text-muted-foreground text-xs">
            Write only. Leave empty to keep the stored token.
          </p>
        </div>
      {/if}
      {#if show(E.ripeAtlasKey)}
        <div id={fieldDomId(E.ripeAtlasKey)} class={cn('space-y-1.5', rowClass(E.ripeAtlasKey))}>
          <div class="flex items-center gap-2">
            <Label for="edge-secret-ripeatlas">RIPE Atlas key</Label>
            <Badge variant={secrets.ripeAtlasKey ? 'success' : 'muted'}>
              {secrets.ripeAtlasKey ? 'Set' : 'Not set'}
            </Badge>
          </div>
          <Input
            id="edge-secret-ripeatlas"
            type="password"
            autocomplete="off"
            placeholder={secrets.ripeAtlasKey ? 'Enter a new key to replace it' : 'Paste the key'}
            bind:value={ripeAtlasKey}
          />
          <p class="text-muted-foreground text-xs">
            Write only. Leave empty to keep the stored key.
          </p>
        </div>
      {/if}
    </div>
  {/if}

  {#if coverage}
    {#if show(E.probeCountries)}
      <div
        id={fieldDomId(E.probeCountries)}
        class={cn('space-y-1 text-sm', rowClass(E.probeCountries))}
      >
        <p class="font-medium">Countries to check from</p>
        <p class="text-muted-foreground">
          {form.list('probe.countries').length > 0
            ? `${form.list('probe.countries').join(', ')}.`
            : 'None.'}
          The censored countries with "Check addresses from here" on.
          <button
            type="button"
            class="underline underline-offset-2"
            onclick={() => router.navigate(edgesPaths.settings({ group: 'countries' }))}
          >
            Change them under Countries.
          </button>
        </p>
      </div>
    {/if}
    {@render grid(PROBE_FIELDS, show(E.probeCountries) ? 'mt-5' : '')}
  {/if}
{/snippet}

{#snippet countryChecks()}
  {#if show(E.runCost)}
    <p
      id={fieldDomId(E.runCost)}
      class={cn('text-muted-foreground mb-4 text-sm', rowClass(E.runCost))}
    >
      One Globalping run for an IPv4 address asks {globalpingTestsPerRun} vantage points ({form.list(
        'probe.countries',
      ).length} countries, {form.num('probe.perCountryLimit')} each{form.bool('country.enabled')
        ? `, plus ${controlCount} controls`
        : ''}). A failing source gives no evidence and never reads as a block.
    </p>
  {/if}
  {@render grid(COUNTRY_FIELDS)}
{/snippet}

{#snippet subscriptions()}
  {@render grid(RENDER_GLOBAL_FIELDS)}
  {#if show(E.clientRules)}
    <div id={fieldDomId(E.clientRules)} class={rowClass(E.clientRules)}>
      <RenderRules {form} families={config.data?.families ?? []} />
    </div>
  {/if}
{/snippet}

{#snippet cdnFronts()}
  {@render grid(L7_FIELDS)}
{/snippet}

{#snippet hostnames()}
  <p class="text-muted-foreground mb-4 text-sm">
    A censor can see and fake DNS answers, and blocking a zone stops every hostname in it. Addresses
    are spread over the zones you pick, and apps with an Auto group keep the IP as a fallback. Older
    addresses keep their IPs until you open one and press Give it a hostname.
  </p>
  {@render grid(NAMES_FIELDS)}
  {#if show(E.nameZones)}
    <div id={fieldDomId(E.nameZones)} class={rowClass(E.nameZones)}>
      {@render subhead('Zones for hostnames', !anyShown(NAMES_FIELDS))}
      {#if nameZones.length === 0}
        <p class="text-muted-foreground text-sm">
          No DNS account has a zone yet. Add one under Providers, DNS providers.
        </p>
      {:else}
        <ul class="space-y-2">
          {#each nameZones as z (z.id)}
            <li class="flex items-center gap-2 text-sm">
              <Checkbox
                id={`name-zone-${z.id}`}
                checked={form.list(NAME_ZONES_PATH).includes(z.id)}
                onCheckedChange={(v) => toggleZone(z.id, v === true)}
              />
              <Label for={`name-zone-${z.id}`} class="font-normal">
                {z.zone} <span class="text-muted-foreground">({z.account})</span>
              </Label>
            </li>
          {/each}
        </ul>
        <p class="text-muted-foreground mt-2 text-xs">
          Use two or more zones kept for nothing else, so a blocked zone takes out only part of a
          node's addresses.
        </p>
      {/if}
    </div>
  {/if}
{/snippet}

{#snippet countryLists()}
  <p class="text-muted-foreground mb-4 text-sm">
    The lists themselves are under
    <Link href={edgesPaths.lists()} class="underline underline-offset-2">Countries, Lists</Link>. A
    version that looks wrong waits for you there.
  </p>
  {@render grid(LIST_FIELDS)}
{/snippet}

{#snippet countriesGroup()}
  <div class="space-y-5">
    {#if show(E.censored)}
      <p class="text-muted-foreground mb-3 text-sm">{CENSORED_LIST_USES}</p>
      <div id={fieldDomId(E.censored)} class={rowClass(E.censored)}>
        <CensoredCountriesCard id="censored-countries" />
      </div>
    {/if}
    {#if show(E.countryDelivery)}
      <div id={fieldDomId(E.countryDelivery)} class={rowClass(E.countryDelivery)}>
        <CountryDeliveryCard id="country-delivery" />
      </div>
    {/if}
  </div>
{/snippet}

{#snippet related()}
  {#if topics.length > 1}
    <nav aria-label="Other sections" class="bg-card divide-y overflow-hidden rounded-xl border">
      {#each topics.filter((t) => t !== selected) as topic (topic.label)}
        {@render result(topic.ids[0]!, topic.label)}
      {/each}
    </nav>
  {/if}
{/snippet}

{#snippet snisGroup()}
  <div class="space-y-3">
    {#if show(E.sniAutoTest) || show(E.sniRouter)}
      <SniSwitches
        showAuto={show(E.sniAutoTest)}
        showRouter={show(E.sniRouter)}
        autoId={fieldDomId(E.sniAutoTest)}
        routerId={fieldDomId(E.sniRouter)}
      />
    {/if}
    {#if show(E.sniChecksInside)}
      <div id={fieldDomId(E.sniChecksInside)} class={rowClass(E.sniChecksInside)}>
        <CountryChecksCard level={2} />
      </div>
    {/if}
    {#if show(E.sniFinding)}
      <div id={fieldDomId(E.sniFinding)} class={rowClass(E.sniFinding)}>
        {@render subhead('Finding SNIs', true)}
        <NamesAdvanced />
      </div>
    {/if}
    {#if knob}
      <SniSettings group={knob.group} field={field?.id} {flash} {related} />
    {/if}
  </div>
{/snippet}

{#snippet deliveryGroup()}
  <div class="space-y-5">
    {#if show(E.freedom)}
      <div id={fieldDomId(E.freedom)} class={rowClass(E.freedom)}><FreedomDeliveryCard /></div>
    {/if}
    {#if show(E.deliveryPlaces)}
      <div id={fieldDomId(E.deliveryPlaces)} class={rowClass(E.deliveryPlaces)}>
        <DeliveryBindingsCard />
      </div>
    {/if}
  </div>
{/snippet}

{#snippet clientCheckGroup()}
  <div id={fieldDomId(E.clientCheck)} class={rowClass(E.clientCheck)}><ClientCheckCard /></div>
{/snippet}

{#snippet group_(g: SettingsGroupId)}
  {#if g === 'automatic'}
    {@render card(g, automatic)}
  {:else if g === 'replacement'}
    {@render card(g, replacement)}
  {:else if g === 'trust'}
    {@render card(g, trust)}
  {:else if g === 'detection'}
    {@render card(g, detection)}
  {:else if g === 'probes'}
    {@render card(g, probes, { extra: secretChanges, onSaved: clearSecrets })}
  {:else if g === 'country-checks'}
    {@render card(g, countryChecks)}
  {:else if g === 'subscriptions'}
    {@render card(g, subscriptions, {
      note: 'A change here alters what every member gets. Cached subscriptions renew and stored mirrors are rebuilt once.',
    })}
  {:else if g === 'cdn-fronts'}
    {@render card(g, cdnFronts)}
  {:else if g === 'address-hostnames'}
    {@render card(g, hostnames)}
  {:else if g === 'country-lists'}
    {@render card(g, countryLists)}
  {:else if g === 'countries'}
    {@render countriesGroup()}
  {:else if g === 'snis'}
    {@render snisGroup()}
  {:else if g === 'delivery'}
    {@render deliveryGroup()}
  {:else if g === 'client-check'}
    {@render clientCheckGroup()}
  {/if}
{/snippet}

{#snippet result(id: string, label: string, detail?: string)}
  <Link
    href={edgesPaths.settings({ field: id })}
    class="hover:bg-muted/50 focus-visible:ring-ring flex min-h-11 items-center justify-between gap-2 px-4 py-2 text-sm focus-visible:ring-2 focus-visible:ring-inset"
  >
    <span class="min-w-0 [overflow-wrap:anywhere]">
      <span class="font-medium">{label}</span>
      {#if detail}<span class="text-muted-foreground mt-0.5 block text-xs">{detail}</span>{/if}
    </span>
    <ChevronRight class="text-muted-foreground size-4 shrink-0 rtl:rotate-180" aria-hidden="true" />
  </Link>
{/snippet}

{#if group !== ALL_GROUPS}
  <PageHeader
    title={group === 'snis' ? 'SNI settings' : groupLabel(group)}
    back={{ href: edgesPaths.settings(), label: 'Settings' }}
    class="mb-3"
  >
    {#snippet meta()}
      <span>
        {totalFor(group)}
        {totalFor(group) === 1 ? 'setting' : 'settings'} · {group === 'snis'
          ? 'Changes apply across lists'
          : descriptionOf(group)}
      </span>
    {/snippet}
  </PageHeader>
{:else}
  <PageHeader title="Settings" class="mb-3">
    {#snippet meta()}<span>
        Search every setting. The common ones come first, then each topic.
      </span>{/snippet}
  </PageHeader>
{/if}

{#if config.isPending}
  <div class="space-y-4">
    <Skeleton class="h-10 max-w-md" /><Skeleton class="h-16" /><Skeleton class="h-16" />
  </div>
{:else if config.isError && !config.data}
  <AdminListState error={config.error} onRetry={() => config.refetch()} />
{:else if config.data}
  <div class="min-w-0 space-y-3">
    <div class="flex flex-wrap items-center gap-x-5 gap-y-1">
      <div class="relative min-w-0 flex-1 basis-64">
        <Search
          class="text-muted-foreground pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2"
          aria-hidden="true"
        />
        <Label for="settings-search" class="sr-only">Search settings</Label>
        <Input
          id="settings-search"
          type="search"
          autocomplete="off"
          class="bg-background h-11 ps-9 text-sm"
          placeholder="Find a setting by name or key"
          value={query}
          oninput={(e) => setQuery(e.currentTarget.value)}
        />
      </div>
      {#if group === ALL_GROUPS}
        <div class="flex items-center gap-2">
          <Checkbox
            id="settings-changed"
            checked={changedOnly}
            onCheckedChange={(v) =>
              setSearchParams({ changed: v ? '1' : null, group: null, field: null })}
          />
          <Label for="settings-changed" class="min-h-11 font-normal">Show changed only</Label>
        </div>
      {/if}
    </div>

    {#if searching || changedOnly}
      <div class="flex flex-wrap items-center justify-between gap-2 text-sm" role="status">
        <span>
          {matches}
          {matches === 1 ? 'setting' : 'settings'}
          {changedOnly ? 'changed from default' : matches === 1 ? 'matches' : 'match'}
        </span>
        <Button variant="ghost" size="sm" class="text-primary max-sm:h-11" onclick={clearFilters}>
          Clear filters
        </Button>
      </div>
      {#if matches}
        <div
          class={cn(
            'bg-card divide-y overflow-hidden rounded-xl border',
            group !== ALL_GROUPS && 'max-h-64 overflow-y-auto',
          )}
        >
          {#if onEveryday.length}
            <h2 class="bg-muted/40 m-0 px-4 py-2 text-[13px] font-semibold">{COMMON_LABEL}</h2>
            {#each onEveryday as r (r.id)}
              {@render result(r.id, r.label, r.hint)}
            {/each}
          {/if}
          {#each view.groups as g (g)}
            <h2 class="bg-muted/40 m-0 px-4 py-2 text-[13px] font-semibold">{groupLabel(g)}</h2>
            {#each entries.filter((e) => e.group === g && view.shown.has(e.id)) as e (e.id)}
              {@render result(e.id, e.label, e.key ?? e.helper)}
            {/each}
          {/each}
        </div>
      {:else}
        <div class="text-muted-foreground rounded-xl border border-dashed p-6 text-center text-sm">
          <p>
            {changedOnly && !searching
              ? 'No differences found for settings with a known default.'
              : 'No setting here matches. Try another word.'}
          </p>
          <Button variant="outline" size="sm" class="mt-3" onclick={clearFilters}>
            {group === ALL_GROUPS ? 'Show every setting' : 'Return to editor'}
          </Button>
        </div>
      {/if}
    {:else if group === ALL_GROUPS}
      <div class="pt-2"><EverydaySettings /></div>
      <h2 class="m-0 pt-4 text-base font-semibold">Topics</h2>
      <nav aria-label="Settings topics" class="bg-card divide-y overflow-hidden rounded-xl border">
        {#each view.groups as g (g)}
          {@const n = view.counts[g]}
          {@const changed = changedFor(g)}
          <Link
            href={edgesPaths.settings({ group: g })}
            class="hover:bg-muted/40 focus-visible:ring-ring flex items-center gap-3 px-4 py-3 outline-none focus-visible:ring-2 focus-visible:ring-inset"
          >
            <span class="min-w-0 flex-1 lg:grid lg:grid-cols-[38%_1fr] lg:items-center lg:gap-4">
              <span class="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span class="text-[15px] font-semibold">{groupLabel(g)}</span>
                <span class="text-muted-foreground text-[12.5px]">
                  {n}
                  {n === 1 ? 'setting' : 'settings'}
                </span>
                {#if changed}<Badge variant="info">{changed} changed</Badge>{/if}
              </span>
              <span class="text-muted-foreground mt-0.5 block text-[13px] lg:mt-0">
                {descriptionOf(g)}
              </span>
            </span>
            <ChevronRight
              class="text-muted-foreground size-4 shrink-0 rtl:rotate-180"
              aria-hidden="true"
            />
          </Link>
        {/each}
      </nav>
    {/if}
    {#if group !== ALL_GROUPS && selected}
      {#key selected.label}
        {@render group_(group)}
      {/key}
      {#if !knob}{@render related()}{/if}
    {/if}
  </div>
{/if}
