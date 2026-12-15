<script lang="ts">
  /**
   * An account page's Locations tab: one compact row per location (a CDN
   * account's are its DNS zones). A row: the flag of where members are told it
   * is, its name (Default when there are several), ONE pill (Off / Check failed
   * / Trusted / Trust removed / Not trusted), "2 in use · 1 spare · limit 8"
   * with what one address there costs a month, the checked country results
   * (a summary for more than four), how full it is, and a More menu with every
   * action (trust, check again, prices, rename, default, switch off, remove).
   * Opening a row shows its details: trust, plan, countries it is meant for,
   * the name in apps, the network, how each country sees it (with Mark for a
   * country), the zone's checks and shared certificate, and the cost note.
   *
   * Counts are the providers/usage split per location (they add up to the
   * account's In use / spare / retiring; providerWords.ts). `?location=`
   * opens one row (Action needed links here).
   *
   * Props:
   *   account: EdgeProviderAccountAdmin
   *   counts?: usage rows per location ({ id, published, standby, draining })
   *   accountNames?: Record<string, string>   account id -> name (a front's DNS account)
   *   openId?: string | null                  the row shown open
   *   onUse?: (location) => void              "Use on a node" in a row's menu (absent: none)
   */
  import { DIALOG_FIT } from '../lib/dialogLayout';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import MapPin from '@lucide/svelte/icons/map-pin';
  import Plus from '@lucide/svelte/icons/plus';
  import { Button } from '@client/components/ui/button';
  import * as Dialog from '@client/components/ui/dialog';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import InlineError from '@client/components/InlineError.svelte';
  import { cn } from '@client/lib/utils';
  import type {
    EdgeLocationAdmin,
    EdgeProviderAccountAdmin,
  } from '../../../../../shared/contracts/edges';
  import {
    checkProviderLocation,
    deleteProviderLocation,
    edgeCountriesQuery,
    invalidateProviders,
    providersQuery,
    qualifyProviderLocation,
    refreshLocationPlans,
    removeSharedCertificate,
    updateProviderLocation,
  } from '../../../../lib/edgesApi';
  import { codeFix, codeLabel } from '../../../../lib/edgeCodes';
  import { EDGE_PROVIDER_META } from '../../../../lib/edgeProviderMeta';
  import { countryName } from '@client/lib/countries';
  import { invalidateSni, networksQuery, setLocationNetwork } from '../../../../lib/sniApi';
  import Card from '../../servers/ui/Card.svelte';
  import Chip from '../../servers/ui/Chip.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import LoadMeter from '../../servers/ui/LoadMeter.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { toneOfBadge } from '../../servers/ui/parts';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import MoreText from '../components/MoreText.svelte';
  import Link from '@client/components/Link.svelte';
  import { edgesPaths } from '../lib/routes';
  import CountryMarkDialog from '../components/CountryMarkDialog.svelte';
  import NameDialog from '../components/NameDialog.svelte';
  import LocationPicker from '../forms/LocationPicker.svelte';
  import { hasLocations } from '../forms/providerFields';
  import { locationGrades, locationGroupKey } from '../lib/countryChecks';
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { costWords, sourceWords, trafficWords } from '../lib/planWords';
  import { gradeWords } from '../lib/statusWords';
  import { relativeTime } from '../lib/time';
  import MeantForDialog from './MeantForDialog.svelte';
  import MemberPlaceDialog from './MemberPlaceDialog.svelte';
  import OnlyForDialog from './OnlyForDialog.svelte';
  import PlanDialog from './PlanDialog.svelte';
  import QualifyDialog from './QualifyDialog.svelte';
  import {
    holdsAddresses,
    locationTrustWords,
    networkSourceWords,
    sharedCertificateWords,
  } from './accountWords';
  import { meantForLine, onlyForWords } from './meantForWords';
  import { CDN_PLACE_LINE, memberPlaceLine } from './memberPlaceWords';
  import { amount, locationFacts, locationPill, type Counts } from './providerWords';

  interface Props {
    account: EdgeProviderAccountAdmin;
    counts?: readonly (Counts & { id: string })[];
    accountNames?: Record<string, string>;
    openId?: string | null;
    /** "Use on a node" for one location: which node gets addresses there. */
    onUse?: (location: { id: string; label: string }) => void;
  }
  let { account, counts = [], accountNames = {}, openId = null, onUse }: Props = $props();

  const qc = useQueryClient();
  const places = $derived(hasLocations(account.provider));
  /** A CDN account's places are its DNS zones. */
  const zones = $derived(EDGE_PROVIDER_META[account.provider].layer === 'l7');
  /** Locations the provider checks itself: every CDN's, and a Spectrum zone. */
  const checked = $derived(zones || EDGE_PROVIDER_META[account.provider].checkedLocations === true);
  const countsOf = (id: string) => counts.find((c) => c.id === id) ?? null;

  let open = $state<string | null>(null);
  $effect(() => {
    if (openId) open = openId;
  });

  // How each checked country sees each location (a CDN's zones share one place).
  const countries = edgeCountriesQuery();
  const layer = $derived(EDGE_PROVIDER_META[account.provider].layer);
  let now = $state(Date.now());
  $effect(() => {
    const t = setInterval(() => (now = Date.now()), 30_000);
    return () => clearInterval(t);
  });
  const keyOf = (l: EdgeLocationAdmin) =>
    locationGroupKey({ provider: account.provider, placeKey: l.placeKey, layer });
  const gradesOf = (l: EdgeLocationAdmin) =>
    locationGrades(countries.data, keyOf(l)).map((c) => ({ ...c, words: gradeWords(c, now) }));
  let marking = $state<{ key: string; label: string } | null>(null);
  let markOpen = $state(false);

  const check = createMutation(() => ({
    mutationFn: (id: string) => checkProviderLocation(account.id, id),
    onSuccess: (r) => {
      invalidateProviders(qc);
      if (r.ok) toast.success('The zone checks out');
      else toast.error(`The zone was refused (${r.code ?? 'error'})`);
    },
    onError: (err: unknown) => toast.error(edgeErrorMessage(err)),
  }));

  // A zone's wildcard FCP ordered that no live front uses any more can be
  // removed at the provider (and must be before the account is deleted).
  const REMOVABLE = ['pending', 'processing', 'issued', 'renewing', 'failed', 'ambiguous'];
  function sharedRemovable(l: EdgeLocationAdmin): boolean {
    const sc = l.sharedCertificate;
    return !!sc && sc.orderedByFcp && sc.edges === 0 && REMOVABLE.includes(sc.state);
  }
  let removeSharedOpen = $state(false);
  let removingShared = $state<EdgeLocationAdmin | null>(null);

  /** What a zone check saw, in words (never typed by the operator). */
  function zoneFacts(l: EdgeLocationAdmin): string {
    const o = l.observed ?? {};
    const parts: string[] = [];
    if (o.zoneSslMode) parts.push(`encryption mode ${o.zoneSslMode}`);
    else if (EDGE_PROVIDER_META[account.provider].providesDns)
      parts.push('encryption mode not read');
    if (o.websockets) parts.push(`WebSockets ${o.websockets}`);
    if (o.zoneStatus && o.zoneStatus !== 'active') parts.push(`zone ${o.zoneStatus}`);
    if (o.edgeCertificate)
      parts.push(
        o.edgeCertificate === 'active'
          ? 'certificate for its hostnames active'
          : o.edgeCertificate === 'pending'
            ? 'certificate for its hostnames on its way'
            : o.edgeCertificate === 'none'
              ? 'no certificate for its hostnames'
              : 'certificate not read',
      );
    if (o.minTlsVersion) parts.push(`lowest TLS version ${o.minTlsVersion}`);
    if (o.pseudoIpv4 && o.pseudoIpv4 !== 'off')
      parts.push("Pseudo IPv4 on (the member's address reaches the node in CF-Connecting-IPv6)");
    if (o.ipGeolocation === 'on')
      parts.push("IP geolocation on (the member's country reaches the node in CF-IPCountry)");
    const s = parts.join(', ');
    return s ? `${s.charAt(0).toUpperCase()}${s.slice(1)}.` : '';
  }
  /** The DNS account a front location writes through, by name. */
  function dnsAccountOf(l: EdgeLocationAdmin): string | null {
    const id = l.placement.dnsAccountId;
    return typeof id === 'string' ? (accountNames[id] ?? id) : null;
  }
  /** What one address here costs a month, short. */
  function eachCost(l: EdgeLocationAdmin): string | null {
    const c = l.pricing?.cost;
    if (!holdsAddresses(account)) return null;
    if (c?.monthly === 0) return '0 per month' + (c.plusTraffic ? ' plus traffic' : '');
    if (!c || c.monthly === null || !c.currency) return 'Price unknown';
    return `${amount(c.monthly)} ${c.currency} per month${c.plusTraffic ? ' plus traffic' : ''}`;
  }
  // The provider's size field (`from: 'flavors'`): what a location's plan is chosen in.
  const providers = providersQuery();
  const sizeKey = $derived(
    providers.data?.optionSchemas[account.provider]?.fields.find((f) => f.from === 'flavors')
      ?.key ?? null,
  );
  let planFor = $state<EdgeLocationAdmin | null>(null);
  let planOpen = $state(false);
  const prices = createMutation(() => ({
    mutationFn: (id: string) => refreshLocationPlans(account.id, id),
    onSuccess: (r) => {
      invalidateProviders(qc);
      if (r.error) toast.error(`The prices could not be read (${r.error})`);
      else toast.success(r.refreshed ? 'Prices read again' : 'Prices were just read');
    },
    onError: (err: unknown) => toast.error(edgeErrorMessage(err)),
  }));

  let adding = $state(false);
  let meantFor = $state<EdgeLocationAdmin | null>(null);
  let meantOpen = $state(false);
  let onlyFor = $state<EdgeLocationAdmin | null>(null);
  let onlyOpen = $state(false);
  let placeFor = $state<EdgeLocationAdmin | null>(null);
  let placeOpen = $state(false);
  let trusting = $state<EdgeLocationAdmin | null>(null);
  let trustOpen = $state(false);
  let removing = $state<EdgeLocationAdmin | null>(null);
  let removeOpen = $state(false);
  let renaming = $state<EdgeLocationAdmin | null>(null);
  let renameOpen = $state(false);

  const patch = createMutation(() => ({
    mutationFn: (a: { id: string; patch: Parameters<typeof updateProviderLocation>[2] }) =>
      updateProviderLocation(account.id, a.id, a.patch),
    onSuccess: () => invalidateProviders(qc),
    onError: (err: unknown) => toast.error(edgeErrorMessage(err)),
  }));

  // The network its addresses come from (docs/edges.md "Networks").
  const networks = networksQuery();
  const netWrite = createMutation(() => ({
    mutationFn: (a: { id: string; network: string | null }) =>
      setLocationNetwork(account.id, a.id, a.network),
    onSuccess: () => {
      invalidateProviders(qc);
      invalidateSni(qc);
    },
    onError: (err: unknown) => toast.error(edgeErrorMessage(err)),
  }));

  async function qualify(id: string, qualified: boolean): Promise<void> {
    await qualifyProviderLocation(account.id, id, qualified);
    invalidateProviders(qc);
    toast.success(qualified ? 'Location trusted' : 'Trust removed');
  }

  const DOT: Record<string, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
  const nameOf = (c: string) => countryName(c, 'en');
</script>

{#snippet linkButton(label: string, onclick: () => void)}
  <button
    type="button"
    class="text-primary min-h-11 text-[13px] underline-offset-2 hover:underline sm:min-h-0"
    {onclick}
  >
    {label}
  </button>
{/snippet}

<Card label={zones ? 'Zones' : 'Locations'} icon={MapPin} count={account.locations.length}>
  {#snippet right()}
    {#if places}
      <Button size="sm" variant="outline" onclick={() => (adding = true)}>
        <Plus aria-hidden="true" />
        {zones ? 'Zone' : 'Location'}
      </Button>
    {/if}
  {/snippet}

  {#if account.locations.length === 0}
    <p class="text-muted-foreground border-t px-4 py-3 text-sm sm:px-[18px]">
      {zones
        ? 'No zone yet. Add one here, or pick one when you front a node.'
        : 'No location yet. Add one before anything can be made here.'}
    </p>
  {/if}
  <ul>
    {#each account.locations as l (l.id)}
      {@const pill = locationPill(l)}
      {@const c = countsOf(l.id)}
      {@const grades = gradesOf(l)}
      {@const blocked = grades.filter((g) => g.grade?.state === 'blocked').length}
      {@const isOpen = open === l.id}
      {@const cost = eachCost(l)}
      <li class="border-border/70 border-t [overflow-wrap:anywhere]" data-testid="location-row">
        <div class="flex flex-wrap items-center gap-2 px-4 py-2.5 sm:gap-3 sm:px-[18px]">
          <button
            type="button"
            class="focus-visible:ring-ring/50 flex min-h-11 min-w-0 flex-1 basis-56 items-center gap-2.5 rounded-sm max-sm:basis-full text-start outline-none focus-visible:ring-3 sm:gap-3"
            aria-expanded={isOpen}
            onclick={() => (open = isOpen ? null : l.id)}
          >
            <ChevronDown
              class={cn(
                'text-muted-foreground size-4 shrink-0 transition-transform',
                !isOpen && '-rotate-90 rtl:rotate-90',
              )}
              aria-hidden="true"
            />
            {#if l.memberPlace.country}
              <Flag code={l.memberPlace.country} />
            {/if}
            <span class="min-w-0 flex-1">
              <span class="flex flex-wrap items-center gap-1.5 font-medium">
                {l.label}
                {#if l.isDefault && account.locations.length > 1}<Chip label="Default" />{/if}
              </span>
              <span class="text-muted-foreground block text-xs tabular-nums">
                {locationFacts(c, l.maxLiveEdges)}
              </span>
              {#if cost}
                <span class="mt-1 block text-[13px]">
                  Per new address · <strong>{cost}</strong>
                </span>
              {/if}
              {#if grades.length > 4}
                <span class="text-muted-foreground mt-1 block text-xs">
                  {grades.length} countries{#if blocked}
                    · {blocked} blocked{/if} · {isOpen ? 'Hide details' : 'Show details'}
                </span>
              {:else if grades.length}
                <span
                  class="mt-1 flex flex-wrap items-center gap-2"
                  aria-label="How countries see it"
                >
                  {#each grades as g (g.country)}
                    <span class="inline-flex items-center gap-1 text-xs" title={nameOf(g.country)}>
                      <Flag code={g.country} />
                      {g.words.label}
                    </span>
                  {/each}
                </span>
              {/if}
            </span>
            {#if l.maxLiveEdges}
              <LoadMeter
                fraction={l.maxLiveEdges > 0 ? l.liveEdges / l.maxLiveEdges : null}
                class="hidden sm:inline-flex"
              />
            {/if}
          </button>
          <StatusPill
            kind={pill.kind}
            label={pill.label}
            class="shrink-0 max-sm:ms-6 max-sm:me-auto"
          />
          <DropdownMenu.Root>
            <DropdownMenu.Trigger>
              {#snippet child({ props })}
                <Button
                  {...props}
                  size="icon"
                  variant="ghost"
                  class="size-11 shrink-0 sm:size-8"
                  aria-label={`More for ${l.label}`}
                >
                  <Ellipsis aria-hidden="true" />
                </Button>
              {/snippet}
            </DropdownMenu.Trigger>
            <DropdownMenu.Content align="end">
              {#if onUse && l.enabled}
                <DropdownMenu.Item onSelect={() => onUse({ id: l.id, label: l.label })}>
                  Use on a node
                </DropdownMenu.Item>
              {/if}
              <DropdownMenu.Item
                onSelect={() => {
                  trusting = l;
                  trustOpen = true;
                }}
              >
                {l.qualified ? 'Remove trust' : 'Trust this location'}
              </DropdownMenu.Item>
              {#if checked}
                <DropdownMenu.Item disabled={check.isPending} onSelect={() => check.mutate(l.id)}>
                  Check again
                </DropdownMenu.Item>
              {/if}
              {#if !zones && sizeKey}
                <DropdownMenu.Item
                  onSelect={() => {
                    planFor = l;
                    planOpen = true;
                  }}
                >
                  Change plan
                </DropdownMenu.Item>
                <DropdownMenu.Item disabled={prices.isPending} onSelect={() => prices.mutate(l.id)}>
                  Read prices again
                </DropdownMenu.Item>
              {/if}
              {#if places}
                <DropdownMenu.Separator />
                <DropdownMenu.Item
                  onSelect={() => {
                    renaming = l;
                    renameOpen = true;
                  }}
                >
                  Rename
                </DropdownMenu.Item>
                {#if !l.isDefault}
                  <DropdownMenu.Item
                    disabled={patch.isPending}
                    onSelect={() => patch.mutate({ id: l.id, patch: { makeDefault: true } })}
                  >
                    Make default
                  </DropdownMenu.Item>
                {/if}
                <DropdownMenu.Item
                  disabled={patch.isPending}
                  onSelect={() => patch.mutate({ id: l.id, patch: { enabled: !l.enabled } })}
                >
                  {l.enabled ? 'Switch off' : 'Switch on'}
                </DropdownMenu.Item>
                <DropdownMenu.Item
                  class="text-destructive"
                  disabled={l.liveEdges > 0}
                  onSelect={() => {
                    removing = l;
                    removeOpen = true;
                  }}
                >
                  {l.liveEdges > 0 ? 'Remove (addresses still live)' : 'Remove'}
                </DropdownMenu.Item>
              {/if}
            </DropdownMenu.Content>
          </DropdownMenu.Root>
        </div>

        {#if isOpen}
          {@const trust = locationTrustWords(l, now)}
          <div class="bg-muted/30 border-border/70 border-t" data-testid="location-details">
            {#if l.checkError}
              <div
                class="bg-destructive/5 flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm"
              >
                <div class="min-w-0 flex-1 basis-48">
                  <p class="text-destructive m-0 font-semibold">{codeLabel(l.checkError)}</p>
                  <p class="mt-1">
                    {codeFix(l.checkError) ?? 'Resolve the problem at the provider.'} New addresses here
                    need a passing check.
                  </p>
                </div>
                {#if checked}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={check.isPending}
                    onclick={() => check.mutate(l.id)}
                  >
                    Check again
                  </Button>
                {/if}
              </div>
            {/if}
            <KvRow label="Trust" keyWidth="min(32%,120px)">
              {trust.detail}
              {#if !l.qualified && l.autoQualifyHold}
                <Button
                  size="sm"
                  class="mt-2"
                  variant="outline"
                  onclick={() => {
                    trusting = l;
                    trustOpen = true;
                  }}
                >
                  Review trust
                </Button>
              {/if}
            </KvRow>
            {#if !zones && l.pricing}
              {@const pr = l.pricing}
              <KvRow label="Plan">
                {pr.plan?.label ?? pr.size ?? 'Not set'}: {costWords(pr.cost)}.
                {#if pr.plan}<span class="text-muted-foreground">
                    {trafficWords(pr.plan.traffic)}. {sourceWords(pr.plan)}.
                  </span>{:else if pr.plans.length === 0}<span class="text-muted-foreground">
                    {pr.plansAt ? 'The provider listed no plans here.' : 'Prices not read yet.'}
                  </span>{/if}
                {#if pr.plansError}<span class="text-muted-foreground block text-xs">
                    The last price read failed: {codeLabel(pr.plansError)}.
                  </span>{/if}
              </KvRow>
            {:else if zones && l.pricing}
              <KvRow label="Cost">{costWords(l.pricing.cost)}.</KvRow>
            {/if}
            {#if l.costNote}<KvRow label="Cost note">{l.costNote}</KvRow>{/if}
            <KvRow label="Meant for">
              <MoreText text={meantForLine(l.meantFor, nameOf)} />
              {@render linkButton('Change', () => {
                meantFor = l;
                meantOpen = true;
              })}
              {#if l.meantFor.length > 0}
                <span class="text-muted-foreground block text-xs">
                  Country preferences:
                  {#each l.meantFor as code, i (code)}{i > 0 ? ', ' : ' '}<Link
                      href={edgesPaths.country(code, { tab: 'preferences' })}
                      class="text-primary font-medium hover:underline"
                    >
                      {nameOf(code)}
                    </Link>{/each}
                </span>
              {/if}
              {#if !zones && l.meantFor.length > 0}
                <span class="block">
                  <MoreText text={onlyForWords(l.meantFor, nameOf).line(l.onlyForMeant)} />
                  {@render linkButton(
                    l.onlyForMeant ? 'Back to everyone' : 'Only for these countries',
                    () => {
                      onlyFor = l;
                      onlyOpen = true;
                    },
                  )}
                </span>
              {/if}
            </KvRow>
            <KvRow label="Name in apps">
              <MoreText text={zones ? CDN_PLACE_LINE : memberPlaceLine(l.memberPlace)} />
              {#if !zones}
                {@render linkButton('Change', () => {
                  placeFor = l;
                  placeOpen = true;
                })}
              {/if}
            </KvRow>
            {#if !zones}
              <KvRow label="Network">
                <label class="flex flex-wrap items-center gap-2">
                  <span class="sr-only">Network of {l.label}</span>
                  <select
                    class="border-input bg-background h-11 min-w-0 max-w-full rounded-md border px-2 text-xs sm:h-8"
                    value={l.network?.slug ?? ''}
                    disabled={netWrite.isPending || !networks.data}
                    onchange={(e) =>
                      netWrite.mutate({ id: l.id, network: e.currentTarget.value || null })}
                  >
                    <option value="">Not set</option>
                    {#each networks.data?.networks ?? [] as n (n.slug)}
                      <option value={n.slug}>{n.label}</option>
                    {/each}
                  </select>
                  <span class="text-muted-foreground text-xs">{networkSourceWords(l.network)}</span>
                </label>
              </KvRow>
            {/if}
            {#if grades.length > 0}
              <KvRow label="Seen from">
                <ul class="flex flex-wrap gap-x-4 gap-y-1">
                  {#each grades as g (g.country)}
                    <li class="flex max-w-full flex-wrap items-center gap-1.5 text-[13px]">
                      <Flag code={g.country} />
                      <i class={cn('size-1.5 rounded-full', DOT[toneOfBadge(g.words.tone)])}></i>
                      {g.country} · {g.words.label}{#if g.words.mark}<span
                          class="text-muted-foreground"
                        >
                          · {g.words.mark}
                        </span>{/if}
                    </li>
                  {/each}
                </ul>
                {#each grades.filter((g) => g.words.conflict) as g (g.country)}
                  <span class="text-warning block text-xs">
                    {nameOf(g.country)}: {g.words.conflict}
                  </span>
                {/each}
                {#if keyOf(l)}
                  {@render linkButton('Mark for a country', () => {
                    marking = { key: keyOf(l)!, label: l.label };
                    markOpen = true;
                  })}
                {/if}
              </KvRow>
            {/if}
            {#if zones}
              <KvRow label="Zone">
                {#if dnsAccountOf(l)}Records in {dnsAccountOf(l)}.{/if}
                {#if typeof l.placement.tlsConfigurationId === 'string'}TLS configuration
                  <span class="font-mono">{l.placement.tlsConfigurationId}</span>.{/if}
                {zoneFacts(l)}
                {#if l.observedAt}<span class="text-muted-foreground">
                    Checked {relativeTime(l.observedAt)}.
                  </span>{/if}
              </KvRow>
              {#if l.sharedCertificate}
                {@const shared = sharedCertificateWords(l.sharedCertificate)}
                <KvRow label="Certificate">
                  <span class="font-mono">{l.sharedCertificate.name}</span>
                  <StatusPill kind={toneOfBadge(shared.tone)} label={shared.label} />
                  <span class="text-muted-foreground block text-xs">{shared.detail}</span>
                  {#if !l.sharedCertificate.orderedByFcp}
                    <span class="text-muted-foreground block text-xs">
                      Found at the provider and reused. FCP removes only certificates its own fronts
                      ordered.
                    </span>
                  {/if}
                  {#if sharedRemovable(l)}
                    {@render linkButton('Remove shared certificate', () => {
                      removingShared = l;
                      removeSharedOpen = true;
                    })}
                  {/if}
                </KvRow>
              {/if}
            {/if}
            {#if Object.keys(l.regionalParams).length > 0}
              <KvRow label="Template values">
                <span class="font-mono text-xs">
                  {Object.entries(l.regionalParams)
                    .map(([k, v]) => `${k}: ${v}`)
                    .join(', ')}
                </span>
              </KvRow>
            {/if}
            {#if l.inventoryAt}
              <KvRow label="Inventory">Read {relativeTime(l.inventoryAt)}</KvRow>
            {/if}
          </div>
        {/if}
      </li>
    {/each}
  </ul>
  {#snippet foot()}
    {zones
      ? 'A new zone is trusted by its first proven front.'
      : 'A new location is trusted by its first tested address.'}
  {/snippet}
</Card>

{#if patch.error}<InlineError message={edgeErrorMessage(patch.error)} />{/if}

<Dialog.Root bind:open={adding}>
  <Dialog.Content class={`${DIALOG_FIT} sm:max-w-2xl`}>
    <Dialog.Header>
      <Dialog.Title>Add a {zones ? 'zone' : 'location'} to {account.name}</Dialog.Title>
      <Dialog.Description>
        {zones
          ? 'A DNS zone this account can front in. The provider is asked about it before it is added.'
          : 'A region or zone this account can make addresses in. The provider lists what these credentials can use.'}
      </Dialog.Description>
    </Dialog.Header>
    {#if adding}
      <LocationPicker
        accountId={account.id}
        provider={account.provider}
        onCreated={() => (adding = false)}
        onCancel={() => (adding = false)}
      />
    {/if}
  </Dialog.Content>
</Dialog.Root>

<PlanDialog bind:open={planOpen} {account} location={planFor} {sizeKey} />
<MeantForDialog bind:open={meantOpen} {account} location={meantFor} />
<OnlyForDialog bind:open={onlyOpen} {account} location={onlyFor} />
<MemberPlaceDialog bind:open={placeOpen} {account} location={placeFor} />

<QualifyDialog
  bind:open={trustOpen}
  location
  account={trusting
    ? { id: trusting.id, name: `${account.name}, ${trusting.label}`, qualified: trusting.qualified }
    : null}
  tested={!!account.lastTestOkAt && !account.lastTestError}
  onQualify={qualify}
/>

{#if marking && countries.data}
  <CountryMarkDialog
    bind:open={markOpen}
    scope="group"
    ref={marking.key}
    name={marking.label}
    countries={countries.data.countries}
    marks={countries.data.marks.filter((m) => m.scope === 'group' && m.groupKey === marking?.key)}
  />
{/if}

{#if renaming}
  {@const r = renaming}
  <NameDialog
    bind:open={renameOpen}
    name={r.label}
    title={`Rename ${r.label}`}
    description={zones
      ? 'Only admins see this name. Nothing changes at the provider or in DNS.'
      : 'Only admins see this name. Members see the one under Name in apps. Nothing changes at the provider.'}
    empty={`Give the ${zones ? 'zone' : 'location'} a name.`}
    saved={zones ? 'Zone renamed' : 'Location renamed'}
    save={(label) =>
      updateProviderLocation(account.id, r.id, { label }).then(() => invalidateProviders(qc))}
    errorWords={edgeErrorMessage}
  />
{/if}

<ConfirmDialog
  bind:open={removeOpen}
  title={`Remove the location ${removing?.label ?? ''}?`}
  body="Nothing at the provider is touched. FCP refuses while an address still lives here or a fronted node uses this location."
  confirmLabel="Remove location"
  danger
  onConfirm={async () => {
    if (!removing) return;
    await deleteProviderLocation(account.id, removing.id);
    invalidateProviders(qc);
    toast.success('Location removed');
  }}
/>

<ConfirmDialog
  bind:open={removeSharedOpen}
  title="Remove the shared certificate?"
  body="Deletes the zone's wildcard certificate at the provider, with its validation record. No live front uses it. The next wildcard front in this zone orders a new one and waits for it."
  confirmLabel="Remove certificate"
  onConfirm={async () => {
    if (!removingShared) return;
    await removeSharedCertificate(account.id, removingShared.id);
    invalidateProviders(qc);
    toast.success('Shared certificate removed');
  }}
/>
