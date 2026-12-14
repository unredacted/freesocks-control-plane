<script lang="ts">
  /**
   * Add a provider account: a StepDialog in three steps (./providerAccountWords.ts).
   *
   *   Provider        the providers as cards, grouped by what an account does
   *                   (load balancers, CDNs, DNS only); one whose layer cannot
   *                   carry the caller's transports is offered disabled, with why.
   *   Connect         a name, the write-only keys and the public identifiers the
   *                   provider needs on every request. Connect asks the provider
   *                   what the keys can see (projects, regions or zones, networks);
   *                   nothing is stored yet, the lists stay in form state. A
   *                   refused connection stays on this step with the reason.
   *   First location  what the provider answered, optionally the account's FIRST
   *                   location (where its addresses are made, picked from those
   *                   lists; an account may be its keys alone), the DNS account for
   *                   a provider that needs one. Under Advanced: the optional
   *                   placement fields, the certificate options and the limits
   *                   (addresses at most, new a day, priority), with how many of
   *                   them differ from their defaults. Locations are otherwise made
   *                   when a node is fronted (the regions the key reaches,
   *                   `RegionPicks`) or on the account page (`LocationPicker`).
   * Adding the account runs the key test right away, so the caller gets a tested
   * account (or the reason the test failed, with Test again and Finish later).
   *
   * Opened again after a close, the form is blank (secrets never outlive it).
   * Opened over Front a node it is a second dialog on top; closing it returns there.
   *
   * Props:
   *   open: boolean (bindable)
   *   onCreated: (accountId: string) => void   tested (or continued anyway); the dialog closes
   *   provider?: EdgeProviderId                 preselect: opens on Connect
   *   layers?: EdgeLayer[]                      the layers the caller's transports can be carried
   *                                             at: providers of another layer are offered disabled
   *                                             (a DNS provider is never judged by layer)
   *   nodeCountry?: string | null               the node's country code, for the region hint
   */
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { router } from '@client/stores/router.svelte';
  import { serverKeys } from '@client/lib/serversApi';
  import type { BackendSetupView } from '@shared/contracts/servers';
  import { serversPaths } from '../../servers/lib/routes';
  import { toast } from 'svelte-sonner';
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import * as Select from '@client/components/ui/select';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import InlineError from '@client/components/InlineError.svelte';
  import { cn } from '@client/lib/utils';
  import {
    EDGE_PROVIDER_IDS,
    type EdgeDiscoverResponse,
    type EdgeLayer,
    type EdgeProviderId,
  } from '@shared/contracts/edges';
  import {
    DAILY_ALLOCATION_CEILING,
    DEFAULT_DAILY_ALLOCATION_BUDGET,
    DEFAULT_MAX_LIVE_EDGES,
    MAX_LIVE_EDGES_CEILING,
  } from '@shared/contracts/edgeLimits';
  import {
    createProvider,
    discoverProviderOptions,
    invalidateProviders,
    providerCatalogQuery,
    providersQuery,
    testProviderCredentials,
  } from '@client/lib/edgesApi';
  import {
    DNS_ACCOUNT_USES,
    DNS_ONLY_ACCOUNT_BLURB,
    EDGE_PROVIDER_META,
    defaultProviderFor,
    providerGroups,
  } from '@client/lib/edgeProviderMeta';
  import AdminListState from '../../AdminListState.svelte';
  import AdvancedFold from '../../servers/ui/AdvancedFold.svelte';
  import Chip from '../../servers/ui/Chip.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import StepDialog from '../../servers/ui/StepDialog.svelte';
  import NumberField from '../components/NumberField.svelte';
  import OptionFields from '../templates/OptionFields.svelte';
  import CodeNote from '../components/CodeNote.svelte';
  import ProviderAnswer from '../components/ProviderAnswer.svelte';
  import { edgeErrorIssue, edgeErrorMessage } from '../lib/edgeErrors';
  import { providerLabel } from '../lib/format';
  import {
    CREDENTIAL_HELP,
    DEFAULT_SETTINGS,
    applyDiscovery,
    credentialLabel,
    OPTIONAL_CREDENTIALS,
    fieldsFor,
    locationFields,
    missingRequired,
    optionsFor,
    regionLabelOf,
    settingsBody,
    type ProviderField,
  } from './providerFields';
  import {
    ACCOUNT_WORDS as W,
    accountSteps,
    setupLayers,
    providerCardHint,
    regionCountry,
    type AccountStep,
  } from './providerAccountWords';
  import { zoneChoices } from './zones';
  import { countryLabel } from '../../servers/lib/words';

  interface Props {
    open: boolean;
    onCreated: (accountId: string) => void;
    provider?: EdgeProviderId | null;
    layers?: EdgeLayer[];
    nodeCountry?: string | null;
    nodeName?: string | null;
  }
  let {
    open = $bindable(false),
    onCreated,
    provider: presetProvider = null,
    layers,
    nodeCountry = null,
    nodeName = null,
  }: Props = $props();

  const uid = $props.id();
  const qc = useQueryClient();
  const providers = providersQuery();
  // A query result notifies only on the fields read so far, and the first step reads
  // none of these: read them now, or a later step keeps the first (pending) answer.
  void [providers.data, providers.isPending];
  const catalog = providerGroups(EDGE_PROVIDER_IDS).filter((g) => g.providers.length > 0);
  const dnsProviders = catalog.find((g) => g.id === 'dns')?.providers ?? [];

  /** A provider whose layer cannot carry the caller's transports (offered disabled). */
  const unfit = (p: EdgeProviderId): boolean =>
    layers !== undefined &&
    EDGE_PROVIDER_META[p].role === 'edge' &&
    !layers.includes(EDGE_PROVIDER_META[p].layer);

  // Read Setup's existing selection once on open. A real plan takes precedence.
  let suggested = $state<EdgeLayer[]>([]);
  function fromSetup() {
    if (layers || router.pathname !== serversPaths.setup()) return [];
    const backend = router.searchParams.get('backend');
    return setupLayers(
      router.searchParams.get('modes'),
      backend ? qc.getQueryData<BackendSetupView>(serverKeys.setup(backend)) : undefined,
    );
  }

  // Keep DNS available as a prerequisite, after the layers that can carry this node.
  const groups = $derived(
    [...catalog].sort((a, b) => {
      const rank = (g: typeof a) => {
        if (g.providers.every(unfit)) return 3;
        if (g.id === 'dns') return 2;
        return suggested.some((l) => l === g.id) ? 0 : 1;
      };
      return rank(a) - rank(b);
    }),
  );

  let step = $state<AccountStep>('provider');
  let provider = $state<EdgeProviderId>(defaultProviderFor(EDGE_PROVIDER_IDS, undefined));
  let name = $state('');
  let credentials = $state<Record<string, string>>({});
  let values = $state<Record<string, string>>({});
  let discovered = $state<EdgeDiscoverResponse | null>(null);
  /** A DNS provider's account: DNS only (the default) or DNS and fronting. */
  let dnsUse = $state<'dns' | 'front'>('dns');
  let maxLiveEdges = $state(DEFAULT_MAX_LIVE_EDGES);
  let dailyAllocationBudget = $state(DEFAULT_DAILY_ALLOCATION_BUDGET);
  let priority = $state(10);
  let limitsInvalid = $state({ max: false, budget: false, priority: false });
  let triedConnect = $state(false);
  let triedAdd = $state(false);
  let optionValues = $state<Record<string, unknown>>({});
  let testOutcome = $state<{ ok: boolean; code: string | null; detail?: string | null } | null>(
    null,
  );
  let createdId = $state<string | null>(null);

  // Opened again after a close: a blank form, on the preset provider's Connect
  // step or on Provider. `session` counts the openings: an answer from an
  // earlier one never writes into this form.
  let wasOpen = false;
  let session = 0;
  $effect(() => {
    if (open && !wasOpen) {
      session += 1;
      suggested = fromSetup();
      const first =
        presetProvider && !unfit(presetProvider)
          ? presetProvider
          : defaultProviderFor(
              EDGE_PROVIDER_IDS,
              layers ?? (suggested.length ? suggested : undefined),
            );
      provider = first;
      name = '';
      credentials = {};
      values = { ...(DEFAULT_SETTINGS[first] ?? {}) };
      discovered = null;
      dnsUse = 'dns';
      maxLiveEdges = DEFAULT_MAX_LIVE_EDGES;
      dailyAllocationBudget = DEFAULT_DAILY_ALLOCATION_BUDGET;
      priority = 10;
      optionValues = {};
      triedConnect = false;
      triedAdd = false;
      testOutcome = null;
      createdId = null;
      step = presetProvider && !unfit(presetProvider) ? 'connect' : 'provider';
      discover.reset();
      create.reset();
      retest.reset();
    }
    wasOpen = open;
  });

  // The provider's certificate options: the new account's defaults for its nodes.
  const optionSchema = $derived(providers.data?.optionSchemas[provider]);
  const certificateFields = $derived(
    (optionSchema?.fields ?? []).filter((f) => f.kind === 'certificate'),
  );
  const certificateBase = $derived({
    ...(optionSchema?.defaults ?? {}),
    ...(optionSchema?.newAccountDefaults ?? {}),
  });

  const meta = $derived(EDGE_PROVIDER_META[provider]);
  /** The account will use another account's token (Cloudflare Spectrum): no secret of its own. */
  const borrowsToken = $derived(!!meta.tokenFrom && (values['tokenAccountId'] ?? '') !== '');
  const secretNames = $derived(
    borrowsToken ? [] : (providers.data?.credentialFields[provider] ?? []),
  );
  /** Secrets the provider takes but does not require (an STS session token). */
  const optionalSecretNames = $derived(borrowsToken ? [] : (OPTIONAL_CREDENTIALS[provider] ?? []));
  /** Where the token comes from, shown above the provider's token help. */
  const tokenFields = $derived(
    fieldsFor(provider, 'credentials').filter((f) => f.from === 'tokenAccounts'),
  );
  const accounts = $derived(providers.data?.accounts ?? []);
  /** A front's DNS account, and the zones it reaches (its catalog plus its own zones). */
  const dnsCatalog = providerCatalogQuery(() =>
    (meta.needsDnsAccount || meta.optionalDnsAccount) && values['dnsAccountId']
      ? values['dnsAccountId']
      : null,
  );
  const dnsZones = $derived(
    zoneChoices(
      dnsCatalog.data,
      accounts.find((a) => a.id === values['dnsAccountId'])?.locations ?? [],
    ).map((z) => ({ id: z.id, label: z.name })),
  );
  const ctx = $derived({ discovered, accounts, values, dnsZones });

  function setProvider(next: EdgeProviderId) {
    if (next === provider) return;
    provider = next;
    credentials = {};
    values = { ...(DEFAULT_SETTINGS[next] ?? {}) };
    optionValues = {};
    dnsUse = 'dns';
    discovered = null;
    discover.reset();
    triedConnect = false;
  }

  const credentialIssues = $derived.by(() => {
    const out: string[] = [];
    if (name.trim() === '') out.push(W.connect.needsName);
    else if (accounts.some((a) => a.name.toLowerCase() === name.trim().toLowerCase()))
      out.push(W.connect.nameTaken);
    for (const c of secretNames)
      if ((credentials[c] ?? '').trim() === '') out.push(W.connect.enter(credentialLabel(c)));
    for (const l of missingRequired(provider, values, 'credentials')) out.push(W.connect.enter(l));
    return out;
  });
  const placementMissing = $derived(
    missingRequired(provider, values, 'placement', { firstLocation: true }),
  );
  /** A CDN's place is a zone, a load balancer's a location. */
  const placeWord = $derived<'zone' | 'location'>(meta.layer === 'l7' ? 'zone' : 'location');
  const dnsAccounts = $derived(accounts.filter((a) => EDGE_PROVIDER_META[a.provider].providesDns));
  const needsDnsFirst = $derived(meta.needsDnsAccount && dnsAccounts.length === 0);
  /** "Add a DNS account first": back to Connect, on the (first) DNS provider. */
  function addDnsAccountFirst() {
    const dns = dnsProviders[0];
    if (!dns) return;
    setProvider(dns);
    step = 'connect';
  }

  // A token typed before another account's token was chosen is not sent:
  // the server refuses both at once.
  const cleanCredentials = () =>
    Object.fromEntries(
      Object.entries(borrowsToken ? {} : credentials)
        .map(([k, v]) => [k, v.trim()] as const)
        .filter(([, v]) => v !== ''),
    );

  /** What a discovery is asked with; an answer counts only while the form still says this. */
  const snapshot = () => ({
    provider,
    credentials: cleanCredentials(),
    settings: settingsBody(provider, values),
  });
  type Snapshot = ReturnType<typeof snapshot>;
  const sameSnapshot = (a: Snapshot, b: Snapshot) => JSON.stringify(a) === JSON.stringify(b);

  // Set by Connect: its successful answer opens the first location (a re-list
  // from a project or region pick does not move the step).
  let connecting = false;
  const discover = createMutation(() => ({
    mutationFn: (v: { s: Snapshot; session: number }) => discoverProviderOptions(v.s),
    onSuccess: (r, asked) => {
      // Another opening, or the provider, a key or a setting changed while it
      // was asked: the answer belongs to another form (ask again).
      if (asked.session !== session || !sameSnapshot(asked.s, snapshot())) {
        connecting = false;
        return;
      }
      discovered = r;
      values = applyDiscovery(
        provider,
        values,
        { discovered: r, accounts },
        { firstLocation: true },
      );
      if (connecting) {
        connecting = false;
        step = 'location';
        triedAdd = false;
      }
    },
    onError: () => {
      connecting = false;
    },
  }));

  const discoveredLists = $derived.by(() => {
    if (!discovered) return [];
    const rows: Array<{ label: string; count: number }> = [];
    const add = (label: string, list: unknown[] | undefined) => {
      if (list) rows.push({ label, count: list.length });
    };
    add('Projects', discovered.projects);
    add(meta.layer === 'l7' ? 'Locations' : 'Regions', discovered.regions);
    add('Private networks', discovered.networks);
    add('DNS zones', discovered.zones);
    add('TLS configurations', discovered.tlsConfigurations);
    return rows;
  });
  const discoverErrors = $derived(Object.entries(discovered?.errors ?? {}));
  // Connected = the provider answered at least one list without an error for it.
  const connected = $derived(
    discovered !== null &&
      (discoveredLists.length > discoverErrors.length || discoverErrors.length === 0),
  );

  function onFieldChange(f: ProviderField, value: string) {
    const next = { ...values, [f.key]: value };
    // The location's zone names it (a DNS account's zone only where that is the front's zone).
    if (f.from === 'zones' || (f.from === 'dnsZones' && meta.needsDnsAccount))
      next['zoneName'] = optionsFor(f, ctx).find((o) => o.id === value)?.label ?? '';
    // Another DNS account has other zones.
    if (f.from === 'dnsAccounts') {
      if (meta.needsDnsAccount) {
        next['zoneId'] = '';
        next['zoneName'] = '';
      } else next['dnsZoneId'] = '';
    }
    if (f.from === 'networks') next['subnetId'] = '';
    // Another token reaches other zones: what the last one listed, and a
    // first location picked from it, no longer hold (Connect lists again).
    if (f.from === 'tokenAccounts') {
      for (const l of locationFields(provider)) delete next[l.key];
      discovered = null;
      discover.reset();
    }
    values = next;
    // Lists below a project or a region depend on it.
    if (f.from === 'projects' || f.from === 'regions') discover.mutate({ s: snapshot(), session });
  }

  const create = createMutation(() => ({
    mutationFn: async (mine: number) => {
      // The settings carry the first location's keys too: the server makes the
      // account (keys, its own settings) and that location from them.
      const { id } = await createProvider({
        provider,
        name: name.trim(),
        settings: settingsBody(provider, values, { firstLocation: true }),
        locationLabel: regionLabelOf(provider, values, discovered),
        credentials: cleanCredentials(),
        maxLiveEdges,
        dailyAllocationBudget,
        priority,
        ...(Object.keys(optionValues).length > 0
          ? { optionDefaults: $state.snapshot(optionValues) }
          : {}),
        ...(meta.role === 'dns' ? { frontsTraffic: !meta.dnsOnly && dnsUse === 'front' } : {}),
      });
      if (mine === session) createdId = id;
      // The account exists from here on: a failed test is reported, never thrown away.
      let outcome: { ok: boolean; code: string | null; detail?: string | null };
      try {
        const t = await testProviderCredentials(id);
        outcome = { ok: t.ok, code: t.code, detail: t.detail };
      } catch (err) {
        outcome = { ok: false, code: null };
        toast.error('The account was saved, but the key test could not run', {
          description: edgeErrorMessage(err),
        });
      }
      if (mine === session) testOutcome = outcome;
      return { id, ok: outcome.ok, mine };
    },
    onSuccess: (r) => {
      invalidateProviders(qc);
      if (r.mine !== session) return;
      credentials = {};
      if (r.ok) {
        toast.success('Account added and tested');
        finish(r.id);
      }
    },
  }));
  // Test again belongs to the opening that started it: an answer that comes
  // back after the dialog was closed and opened again changes nothing there.
  const retest = createMutation(() => ({
    mutationFn: async (v: { id: string; mine: number }) => ({
      ...v,
      t: await testProviderCredentials(v.id),
    }),
    onSuccess: ({ id, mine, t }) => {
      invalidateProviders(qc);
      if (mine !== session) return;
      testOutcome = { ok: t.ok, code: t.code, detail: t.detail };
      if (t.ok) {
        toast.success('The keys work');
        finish(id);
      }
    },
  }));
  const createRefusal = $derived(create.error ? edgeErrorIssue(create.error) : null);
  const limitsBad = $derived(limitsInvalid.max || limitsInvalid.budget || limitsInvalid.priority);
  const failedTest = $derived(createdId !== null && testOutcome !== null && !testOutcome.ok);
  const locked = $derived(create.isPending || createdId !== null);

  function finish(id: string) {
    open = false;
    onCreated(id);
  }

  /** Connect: the provider lists what the keys can see, then the first location opens. */
  function connect() {
    triedConnect = true;
    if (credentialIssues.length > 0 || unfit(provider)) return;
    // Always asks again: the keys may have changed since the last answer.
    connecting = true;
    discover.mutate({ s: snapshot(), session });
  }
  function add() {
    triedAdd = true;
    if (placementMissing.length === 0 && !limitsBad) create.mutate(session);
  }

  // Advanced: what differs from the defaults (limits, options, optional placement).
  const advancedPlacement = $derived(fieldsFor(provider, 'placement').filter((f) => f.advanced));
  const advancedChanged = $derived(
    Number(maxLiveEdges !== DEFAULT_MAX_LIVE_EDGES) +
      Number(dailyAllocationBudget !== DEFAULT_DAILY_ALLOCATION_BUDGET) +
      Number(priority !== 10) +
      Object.keys(optionValues).length +
      advancedPlacement.filter((f) => (values[f.key] ?? '') !== '').length,
  );

  const steps = $derived(
    accountSteps({
      providerLabel: providerLabel(provider),
      name,
      connected: connected && !failedTest && step === 'location',
      placeWord,
    }),
  );
  const stepTitle = $derived(
    failedTest
      ? 'Account saved. Verification failed'
      : step === 'provider'
        ? W.provider.heading
        : step === 'connect'
          ? W.connect.heading(providerLabel(provider))
          : W.location.heading(placeWord),
  );
  const stepLead = $derived(
    failedTest
      ? W.location.savedNotTested
      : step === 'provider'
        ? nodeName
          ? `For ${nodeName}. Compatible providers appear first. Connecting creates no addresses.`
          : W.provider.lead
        : step === 'connect'
          ? W.connect.lead
          : W.location.lead(placeWord),
  );
  const GROUP_TITLE = W.provider.groups;
</script>

{#snippet settingField(f: ProviderField)}
  {@const opts = optionsFor(f, ctx)}
  {@const current = values[f.key] ?? ''}
  <!-- Connect-step settings are part of what Connect asks with: held while it runs. -->
  {@const held = locked || (f.step === 'credentials' && discover.isPending)}
  {@const flagOf = (id: string) => (f.from === 'regions' ? regionCountry(provider, id) : null)}
  <div class="space-y-1.5">
    <Label for={`${uid}-${f.key}`}>{f.label}{f.required ? '' : ' (optional)'}</Label>
    {#if f.kind === 'select' && opts.length > 0}
      <Select.Root
        type="single"
        value={current}
        onValueChange={(v: string) => onFieldChange(f, v === '__none' ? '' : v)}
        disabled={held}
      >
        <Select.Trigger id={`${uid}-${f.key}`} class="w-full">
          <span class="flex min-w-0 items-center gap-2">
            {#if current && flagOf(current)}<Flag code={flagOf(current)} decorative />{/if}
            <span class="truncate">
              {opts.find((o) => o.id === current)?.label ??
                (current || (f.required ? 'Choose one' : (f.noneLabel ?? 'Choose one')))}
            </span>
          </span>
        </Select.Trigger>
        <Select.Content>
          {#if !f.required}
            <Select.Item value="__none" label={f.noneLabel ?? 'None'}>
              {f.noneLabel ?? 'None'}
            </Select.Item>
          {/if}
          {#each opts as o (o.id)}
            <Select.Item value={o.id} label={o.label}>
              {#if flagOf(o.id)}<Flag code={flagOf(o.id)} decorative />{/if}
              {o.label}
            </Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
    {:else if f.from === 'dnsAccounts'}
      <p class="text-muted-foreground text-sm">
        No DNS account yet. Add one first (a DNS provider) to pick a zone.
      </p>
    {:else if f.from === 'tokenAccounts'}
      <p class="text-muted-foreground text-sm">
        No Cloudflare CDN account yet, so this account needs its own token.
      </p>
    {:else if f.from === 'dnsZones'}
      <p class="text-muted-foreground text-sm">
        {values['dnsAccountId']
          ? dnsCatalog.isPending
            ? 'Reading the zones this DNS account reaches.'
            : 'No zones listed yet. Test the DNS account from its page.'
          : 'Choose the DNS account first.'}
      </p>
    {:else}
      <Input
        id={`${uid}-${f.key}`}
        class="font-mono"
        value={current}
        placeholder={f.placeholder}
        readonly={f.readOnly === true &&
          ((discovered?.zones?.length ?? 0) > 0 || dnsZones.length > 0)}
        disabled={held}
        oninput={(e) => onFieldChange(f, e.currentTarget.value)}
      />
      {#if f.kind === 'select' && f.from !== 'subnets'}
        <p class="text-muted-foreground text-xs">The provider returned no list. Type the id.</p>
      {/if}
    {/if}
    {#if f.help}<p class="text-muted-foreground text-xs">{f.help}</p>{/if}
    {#if f.from === 'regions' && meta.layer === 'l4'}
      <p class="text-muted-foreground flex items-center gap-1.5 text-xs">
        {#if nodeCountry}<Flag code={nodeCountry} decorative />{/if}
        {W.location.regionNear(countryLabel(nodeCountry))}
      </p>
    {/if}
  </div>
{/snippet}

{#snippet secret(c: string, optional: boolean)}
  <div class="space-y-1.5">
    <Label for={`${uid}-cred-${c}`}>{credentialLabel(c)}{optional ? ' (optional)' : ''}</Label>
    <Input
      id={`${uid}-cred-${c}`}
      type="password"
      autocomplete="off"
      class="font-mono"
      value={credentials[c] ?? ''}
      disabled={discover.isPending}
      oninput={(e) => (credentials = { ...credentials, [c]: e.currentTarget.value })}
    />
  </div>
{/snippet}

{#snippet footerNote()}
  {#if step === 'connect' && discover.isPending}
    {W.connect.asking(providerLabel(provider))}
  {/if}
{/snippet}

{#snippet footerActions()}
  {#if step === 'location' && failedTest && createdId}
    <Button variant="outline" onclick={() => finish(createdId!)}>
      {W.location.continueAnyway}
    </Button>
  {/if}
{/snippet}

<StepDialog
  bind:open
  title={W.title}
  {steps}
  current={step}
  onStep={locked || discover.isPending ? undefined : (id) => (step = id as AccountStep)}
  heading={stepTitle}
  description={stepLead}
  railNote={W.railNote}
  onBack={step === 'provider' || locked
    ? undefined
    : () => (step = step === 'location' ? 'connect' : 'provider')}
  onContinue={step === 'provider'
    ? () => (step = 'connect')
    : step === 'connect'
      ? connect
      : failedTest
        ? () => createdId && retest.mutate({ id: createdId, mine: session })
        : add}
  continueLabel={step === 'provider'
    ? 'Continue'
    : step === 'connect'
      ? discover.isPending
        ? W.connect.connecting
        : W.connect.connect
      : failedTest
        ? retest.isPending
          ? W.location.testing
          : W.location.testAgain
        : create.isPending
          ? W.location.adding
          : W.location.add}
  continueDisabled={(step === 'provider' && unfit(provider)) ||
    (step === 'connect' && providers.isPending) ||
    (step === 'location' && !failedTest && limitsBad)}
  continueBusy={discover.isPending || create.isPending || retest.isPending}
  {footerNote}
  {footerActions}
>
  {#if providers.isError}
    <AdminListState error={providers.error} onRetry={() => void providers.refetch()} />
  {/if}

  {#if step === 'provider'}
    <fieldset class="min-w-0 space-y-5" aria-label={W.provider.heading}>
      {#each groups as g (g.id)}
        <section class="space-y-2" aria-labelledby={`${uid}-g-${g.id}`}>
          <h3
            id={`${uid}-g-${g.id}`}
            class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm font-bold"
          >
            {GROUP_TITLE[g.id as keyof typeof GROUP_TITLE] ?? g.title}
            <Chip
              label={g.id === 'l4'
                ? 'Load balancers · L4'
                : g.id === 'l7'
                  ? 'CDNs · L7'
                  : 'DNS providers'}
            />
          </h3>
          {#if g.providers.every(unfit) || g.id !== 'l4'}
            <p class="text-muted-foreground text-[13px]">
              {providerCardHint(EDGE_PROVIDER_META[g.providers[0]!], g.providers.every(unfit))}
            </p>
          {/if}
          <div class="grid gap-2 sm:grid-cols-2">
            {#each g.providers as p (p)}
              {@const m = EDGE_PROVIDER_META[p]}
              {@const off = unfit(p)}
              <label
                class={cn(
                  'bg-card focus-within:ring-ring/50 flex min-h-11 items-center gap-2.5 rounded-lg border px-3 py-2 focus-within:ring-3',
                  provider === p ? 'border-primary bg-primary/5' : 'hover:border-foreground/30',
                  off ? 'cursor-not-allowed opacity-55' : 'cursor-pointer',
                )}
              >
                <input
                  type="radio"
                  name={`${uid}-provider`}
                  value={p}
                  checked={provider === p}
                  disabled={off}
                  onchange={() => setProvider(p)}
                  class="accent-primary size-4 shrink-0"
                />
                <span class="flex flex-wrap items-center gap-1.5 text-[13.5px] font-semibold">
                  {providerLabel(p)}
                  {#if m.needsDnsAccount && !off}<Chip label={W.provider.needsDns} />{/if}
                </span>
              </label>
            {/each}
          </div>
        </section>
      {/each}
    </fieldset>
  {:else if step === 'connect'}
    <div class="space-y-4">
      <div class="space-y-1.5 sm:max-w-sm">
        <Label for={`${uid}-name`}>{W.connect.name}</Label>
        <Input
          id={`${uid}-name`}
          bind:value={name}
          placeholder={W.connect.namePlaceholder}
          disabled={discover.isPending}
        />
        <p class="text-muted-foreground text-xs">{W.connect.nameHelp}</p>
      </div>
      {#if meta.role === 'dns' && meta.dnsOnly}
        <p class="text-muted-foreground max-w-md text-xs">{DNS_ONLY_ACCOUNT_BLURB}</p>
      {:else if meta.role === 'dns'}
        <div class="max-w-md space-y-1.5">
          <Label for={`${uid}-dns-use`}>What this account does</Label>
          <Select.Root
            type="single"
            value={dnsUse}
            onValueChange={(v) => (dnsUse = v === 'front' ? 'front' : 'dns')}
          >
            <Select.Trigger id={`${uid}-dns-use`} class="w-full">
              {DNS_ACCOUNT_USES[dnsUse].label}
            </Select.Trigger>
            <Select.Content>
              <Select.Item value="dns" label={DNS_ACCOUNT_USES.dns.label}>
                {DNS_ACCOUNT_USES.dns.label}
              </Select.Item>
              <Select.Item value="front" label={DNS_ACCOUNT_USES.front.label}>
                {DNS_ACCOUNT_USES.front.label}
              </Select.Item>
            </Select.Content>
          </Select.Root>
          <p class="text-muted-foreground text-xs">{DNS_ACCOUNT_USES[dnsUse].detail}</p>
        </div>
      {/if}
      {#if meta.needsDnsAccount}
        <div class="bg-warning-soft space-y-2 rounded-lg px-3 py-2 text-sm">
          <p>
            Its addresses need a DNS account for their names.
            {needsDnsFirst
              ? 'You have none yet: add this account now and use it once one exists.'
              : `You have ${dnsAccounts.length === 1 ? 'one' : dnsAccounts.length} to choose from.`}
          </p>
          {#if needsDnsFirst && dnsProviders.length > 0}
            <Button
              size="sm"
              variant="outline"
              disabled={discover.isPending}
              onclick={addDnsAccountFirst}
            >
              {W.connect.dnsFirst}
            </Button>
          {/if}
        </div>
      {/if}
      {#each tokenFields as f (f.key)}
        <div class="max-w-md">{@render settingField(f)}</div>
      {/each}
      {#if CREDENTIAL_HELP[provider]}
        <p class="bg-info-soft rounded-lg px-3 py-2 text-[13px]">{CREDENTIAL_HELP[provider]}</p>
      {/if}
      <div class="grid gap-4 sm:grid-cols-2">
        {#each secretNames as c (c)}{@render secret(c, false)}{/each}
        {#each optionalSecretNames as c (c)}{@render secret(c, true)}{/each}
        {#each fieldsFor(provider, 'credentials').filter((f) => f.from !== 'tokenAccounts') as f (f.key)}
          {@render settingField(f)}
        {/each}
      </div>
      {#if triedConnect && credentialIssues.length > 0}
        <ul class="text-destructive list-disc space-y-0.5 ps-5 text-sm" role="alert">
          {#each credentialIssues as i (i)}<li>{i}</li>{/each}
        </ul>
      {/if}
      <div aria-live="polite">
        {#if discover.isError}
          {@const issue = edgeErrorIssue(discover.error)}
          {#if issue?.code.replace(/^edge\./, '') === 'credentials_failed'}
            <InlineError message={W.connect.refused} />
          {:else if issue}<CodeNote {issue} />{:else}<InlineError
              message={edgeErrorMessage(discover.error)}
            />{/if}
          <p class="text-muted-foreground mt-1 text-sm">{W.connect.nothingSaved}</p>
        {/if}
      </div>
    </div>
  {:else if failedTest}
    <div class="space-y-3" role="alert">
      <CodeNote compact issue={{ code: testOutcome?.code ?? 'credentials_failed' }} />
      <ProviderAnswer detail={testOutcome?.detail} />
      {#if CREDENTIAL_HELP[provider]}<p class="text-muted-foreground text-xs">
          {CREDENTIAL_HELP[provider]}
        </p>{/if}
      {#if retest.error}<InlineError message={edgeErrorMessage(retest.error)} />{/if}
    </div>
  {:else}
    <div class="space-y-4">
      <div class="bg-card rounded-lg border px-3 py-2" aria-live="polite">
        {#if connected}
          <p
            class="flex flex-wrap items-center gap-2 py-1 text-sm font-medium [overflow-wrap:anywhere]"
          >
            <CircleCheck class="text-success size-4" aria-hidden="true" />
            {W.location.connected} · {name.trim()}
          </p>
        {/if}
        {#each discoveredLists as l (l.label)}
          <KvRow label={l.label}>{W.location.seen(l.count)}</KvRow>
        {/each}
        {#if !locked}
          <Button
            variant="ghost"
            size="sm"
            class="-ms-2 mt-1"
            disabled={discover.isPending}
            onclick={() => discover.mutate({ s: snapshot(), session })}
          >
            {discover.isPending ? W.connect.connecting : W.location.connectAgain}
          </Button>
        {/if}
      </div>
      {#each discoverErrors as [list, code] (list)}
        <CodeNote
          tone="warning"
          issue={{
            code,
            subject: list,
            detail: 'This list could not be read. Type the id below instead.',
          }}
        />
        <ProviderAnswer detail={discovered?.errorDetails?.[list]} />
      {/each}
      {#if discover.isError}
        {@const issue = edgeErrorIssue(discover.error)}
        {#if issue}<CodeNote {issue} />{:else}<InlineError
            message={edgeErrorMessage(discover.error)}
          />{/if}
      {/if}
      {#if needsDnsFirst}
        <CodeNote
          tone="warning"
          issue={{
            code: 'dns_account_missing',
            detail:
              'This provider needs a DNS account zone for its names. Its addresses can be used once one exists.',
          }}
        >
          {#snippet actions()}
            {#if dnsProviders.length > 0 && !locked}
              <Button size="sm" variant="outline" onclick={addDnsAccountFirst}>
                {W.connect.dnsFirst}
              </Button>
            {/if}
          {/snippet}
        </CodeNote>
      {/if}
      <div class="grid gap-4 sm:grid-cols-2">
        {#each fieldsFor(provider, 'placement').filter((f) => !f.advanced) as f (f.key)}
          {@render settingField(f)}
        {/each}
      </div>
      <AdvancedFold
        label={W.location.advanced}
        hint={W.location.advancedHint}
        changed={advancedChanged}
      >
        <div class="space-y-4">
          {#if advancedPlacement.length > 0}
            <div class="grid gap-4 sm:grid-cols-2">
              {#each advancedPlacement as f (f.key)}
                {@render settingField(f)}
              {/each}
            </div>
          {/if}
          {#if certificateFields.length > 0}
            <OptionFields
              fields={certificateFields}
              values={optionValues}
              base={certificateBase}
              disabled={locked}
              onchange={(next) => (optionValues = next)}
            />
          {/if}
          <div class="grid gap-4 sm:grid-cols-3">
            <NumberField
              bind:value={maxLiveEdges}
              bind:invalid={limitsInvalid.max}
              label={W.location.maxLive}
              min={1}
              max={MAX_LIVE_EDGES_CEILING}
              helper={W.location.maxLiveHelp}
              defaultValue={DEFAULT_MAX_LIVE_EDGES}
              rangeInHelp={false}
              disabled={locked}
            />
            <NumberField
              bind:value={dailyAllocationBudget}
              bind:invalid={limitsInvalid.budget}
              label={W.location.perDay}
              min={1}
              max={DAILY_ALLOCATION_CEILING}
              helper={W.location.perDayHelp}
              defaultValue={DEFAULT_DAILY_ALLOCATION_BUDGET}
              rangeInHelp={false}
              disabled={locked}
            />
            <NumberField
              bind:value={priority}
              bind:invalid={limitsInvalid.priority}
              label={W.location.priority}
              min={0}
              max={1000}
              helper={W.location.priorityHelp}
              defaultValue={10}
              rangeInHelp={false}
              disabled={locked}
            />
          </div>
        </div>
      </AdvancedFold>
      {#if triedAdd && placementMissing.length > 0}
        <p class="text-destructive text-sm" role="alert">
          {W.location.stillNeeded(placementMissing.join(', '))}
        </p>
      {/if}
      {#if createRefusal}
        <CodeNote issue={createRefusal} />
      {:else if create.error}
        <InlineError message={edgeErrorMessage(create.error)} />
      {/if}
      <p class="text-muted-foreground text-[13px]">
        {meta.role === 'dns' && (meta.dnsOnly || dnsUse === 'dns')
          ? 'Saving verifies the keys for DNS access.'
          : W.location.untrustedNote}
      </p>
    </div>
  {/if}
</StepDialog>
