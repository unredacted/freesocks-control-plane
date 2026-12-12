<script lang="ts">
  /**
   * An account page's Settings tab. The basics first: its credentials (stored
   * or missing, never shown; Test and Replace), what it costs and its monthly
   * limit (CostCard), and whether it is on (Turn off, Delete). Everything else
   * folds under Advanced: limits and selection, what a DNS account does, how a
   * front's hostname is attached, certificate defaults, what the credentials
   * reach, the settings it was made with and what the provider showed,
   * templates, inventory and the record. `?part=templates|inventory` opens
   * Advanced at that part (an old Templates or Inventory tab link lands here).
   *
   * Props:
   *   account: EdgeProviderAccountAdmin
   *   part?: AccountPart | null
   *   onTest, onReplace, onToggle, onDelete: () => void     the header's actions, again here
   *   testing?: boolean
   */
  import { tick } from 'svelte';
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Power from '@lucide/svelte/icons/power';
  import { Button } from '@client/components/ui/button';
  import { Label } from '@client/components/ui/label';
  import * as Select from '@client/components/ui/select';
  import Link from '@client/components/Link.svelte';
  import { DNS_ACCOUNT_USES, EDGE_PROVIDER_META } from '../../../../lib/edgeProviderMeta';
  import {
    invalidateProviders,
    providersQuery,
    templatesQuery,
    updateProvider,
  } from '../../../../lib/edgesApi';
  import type { EdgeProviderAccountAdmin } from '../../../../../shared/contracts/edges';
  import AdvancedFold from '../../servers/ui/AdvancedFold.svelte';
  import Card from '../../servers/ui/Card.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { toneOfBadge } from '../../servers/ui/parts';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import KeyValue from '../components/KeyValue.svelte';
  import ProviderAnswer from '../components/ProviderAnswer.svelte';
  import { credentialLabel } from '../forms/providerFields';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
  import type { KeyValueRow } from '../lib/types';
  import TemplatesPanel from '../templates/TemplatesPanel.svelte';
  import { effectiveTemplate } from '../templates/params';
  import CostCard from './CostCard.svelte';
  import HostnamePoolCard from './HostnamePoolCard.svelte';
  import InventoryTab from './InventoryTab.svelte';
  import LimitsCard from './LimitsCard.svelte';
  import OptionDefaultsCard from './OptionDefaultsCard.svelte';
  import ReachCard from './ReachCard.svelte';
  import type { AccountPart } from './accountList';
  import { observedRows as observedRowsOf, settingRows, testWords } from './accountWords';
  import { useAccountActions } from './useAccountActions.svelte';

  interface Props {
    account: EdgeProviderAccountAdmin;
    part?: AccountPart | null;
    onTest: () => void;
    onReplace: () => void;
    onToggle: () => void;
    onDelete: () => void;
    testing?: boolean;
  }
  let {
    account: a,
    part = null,
    onTest,
    onReplace,
    onToggle,
    onDelete,
    testing = false,
  }: Props = $props();

  const qc = useQueryClient();
  const providers = providersQuery();
  const templates = templatesQuery();
  const acct = useAccountActions();
  const tplList = $derived(templates.data?.templates ?? []);
  const tpl = $derived(effectiveTemplate(tplList, a));
  const others = $derived((providers.data?.accounts ?? []).filter((x) => x.id !== a.id));
  const tested = $derived(testWords(a));

  // Advanced opens itself for a part a link names, and scrolls to it.
  let advancedOpen = $state(false);
  function reveal(part: AccountPart) {
    if (part !== 'pool' && part !== 'cost') advancedOpen = true;
    void tick().then(() =>
      document.getElementById(`part-${part}`)?.scrollIntoView({ block: 'start' }),
    );
  }
  $effect(() => {
    if (part) reveal(part);
  });

  const sections = [
    { id: 'cost', label: 'Monthly limit' },
    { id: 'limits', label: 'Limits and template' },
    { id: 'templates', label: 'Templates' },
    { id: 'inventory', label: 'Inventory' },
  ] as const;

  const accountNames = $derived(
    Object.fromEntries((providers.data?.accounts ?? []).map((x) => [x.id, x.name])),
  );
  const settingsRows = $derived<KeyValueRow[]>(settingRows(a.settings, accountNames));
  const observedRows = $derived<KeyValueRow[]>(
    a.observedSettings ? observedRowsOf(a.observedSettings) : [],
  );

  // A front writes its records through a DNS account.
  const needsDns = $derived(EDGE_PROVIDER_META[a.provider].needsDnsAccount);
  const dnsAccountsExist = $derived(others.some((x) => EDGE_PROVIDER_META[x.provider].providesDns));

  // Certificates (a provider whose fronts can share one wildcard).
  const sharesCertificates = $derived(EDGE_PROVIDER_META[a.provider].sharedCertificates);
  const certificateFields = $derived(
    (providers.data?.optionSchemas[a.provider]?.fields ?? []).filter(
      (f) => f.kind === 'certificate',
    ),
  );
  // How a new front's name is attached to its service (absent = its own domain).
  const domainsNow = $derived(a.settings.domainModel === 'classic' ? 'classic' : 'versionless');
  const DOMAIN_WORDS: Record<string, string> = {
    versionless: 'Its own domain, linked to the service',
    classic: 'A domain on the service version (classic)',
  };
  let domainsChoice = $state<string | null>(null);
  let domainsOpen = $state(false);
  async function saveDomains() {
    if (!domainsChoice) return;
    await updateProvider(a.id, { settings: { ...a.settings, domainModel: domainsChoice } });
    invalidateProviders(qc);
    toast.success('Domains changed');
    domainsChoice = null;
  }

  // What a DNS account does (DNS only, or DNS and fronting). A DNS-only provider has no choice.
  const isDnsAccount = $derived(
    EDGE_PROVIDER_META[a.provider].role === 'dns' && !EDGE_PROVIDER_META[a.provider].dnsOnly,
  );
  const useNow = $derived<'dns' | 'front'>(a.frontsTraffic ? 'front' : 'dns');
  let useChoice = $state<'dns' | 'front' | null>(null);
  let useOpen = $state(false);
  async function saveUse() {
    if (!useChoice) return;
    const fronts = useChoice === 'front';
    await updateProvider(a.id, { frontsTraffic: fronts });
    invalidateProviders(qc);
    toast.success(fronts ? 'This account now fronts traffic too' : 'This account is DNS only now');
    useChoice = null;
    // The fronting checks of its zones (certificate, CAA, encryption mode) run with a test.
    if (fronts) acct.test.mutate(a.id);
  }
</script>

<div class="space-y-4">
  <nav
    class="text-primary flex flex-wrap gap-x-5 text-sm font-medium"
    aria-label="Account settings"
  >
    {#each sections as item}
      <Link
        href={edgesPaths.provider(a.id, { tab: 'settings', part: item.id })}
        onclick={(event) => {
          if (
            part === item.id &&
            !(event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)
          ) {
            event.preventDefault();
            reveal(item.id);
          }
        }}
        class="inline-flex min-h-11 items-center hover:underline"
      >
        {item.label}
      </Link>
    {/each}
  </nav>
  <Card label="Credentials" icon={KeyRound}>
    {#snippet right()}
      <StatusPill kind={toneOfBadge(tested.tone)} label={tested.label} />
    {/snippet}
    {#each Object.entries(a.credentialsSet) as [k, set] (k)}
      <KvRow label={credentialLabel(k)} keyWidth="min(35%,160px)">
        <span class={set ? '' : 'text-destructive'}>{set ? 'Stored, never shown' : 'Missing'}</span>
      </KvRow>
    {/each}
    <KvRow label="Last test" keyWidth="min(35%,160px)">
      {tested.detail}
      <ProviderAnswer detail={a.lastTestErrorDetail} />
    </KvRow>
    {#snippet foot()}
      <span class="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={testing} onclick={onTest}>
          {testing ? 'Testing' : 'Test credentials'}
        </Button>
        <Button size="sm" variant="outline" onclick={onReplace}>Replace credentials</Button>
      </span>
    {/snippet}
  </Card>

  {#if a.hostnamePool !== null}
    {#key a.id}
      <div id="part-pool" class="scroll-mt-24"><HostnamePoolCard account={a} /></div>
    {/key}
  {/if}

  {#key a.id}
    <div id="part-cost" class="scroll-mt-24"><CostCard account={a} /></div>
  {/key}

  <Card label="On or off" icon={Power}>
    <KvRow label={a.enabled ? 'On' : 'Off'} keyWidth="min(35%,160px)">
      {a.enabled
        ? 'This account is enabled. Checks and limits still apply.'
        : 'No new address is made here. The ones in use keep working.'}
    </KvRow>
    {#snippet foot()}
      <span class="flex flex-wrap items-center justify-between gap-2">
        <Button size="sm" variant="outline" onclick={onToggle}>
          {a.enabled ? 'Turn off' : 'Turn on'}
        </Button>
        <Button size="sm" variant="ghost" class="text-destructive" onclick={onDelete}>
          Delete account
        </Button>
      </span>
    {/snippet}
  </Card>

  <AdvancedFold
    bind:open={advancedOpen}
    hint="limits, DNS, certificates, templates, inventory"
    class="pt-2"
  >
    <div class="space-y-6 pt-3">
      {#key a.id}
        <div id="part-limits" class="scroll-mt-24">
          <LimitsCard account={a} templates={tplList} />
        </div>
      {/key}

      {#if isDnsAccount}
        <section class="space-y-3 rounded-xl border p-4" aria-labelledby="acct-dns-h">
          <h3 id="acct-dns-h" class="text-base font-semibold">What this account does</h3>
          <div class="flex flex-wrap items-end gap-3">
            <div class="max-w-md flex-1 space-y-1.5">
              <Label for="acct-dns-use">This account is</Label>
              <Select.Root
                type="single"
                value={useChoice ?? useNow}
                onValueChange={(v) => {
                  const next = v === 'front' ? 'front' : 'dns';
                  useChoice = next === useNow ? null : next;
                }}
              >
                <Select.Trigger id="acct-dns-use" class="w-full">
                  {DNS_ACCOUNT_USES[useChoice ?? useNow].label}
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
            </div>
            <Button disabled={useChoice === null} onclick={() => (useOpen = true)}>Change</Button>
          </div>
          <p class="text-muted-foreground text-xs">
            {DNS_ACCOUNT_USES[useChoice ?? useNow].detail}
          </p>
          {#if useNow === 'front' || useChoice === 'front'}
            <p class="text-muted-foreground text-xs">
              The CDN still sends the member's address in X-Forwarded-For, and no CDN rule removes
              it. The node strips it before the proxy sees the request.
            </p>
          {/if}
        </section>
      {/if}

      {#if sharesCertificates}
        <section class="space-y-3 rounded-xl border p-4" aria-labelledby="acct-domains-h">
          <h3 id="acct-domains-h" class="text-base font-semibold">Domains</h3>
          <div class="flex flex-wrap items-end gap-3">
            <div class="max-w-md flex-1 space-y-1.5">
              <Label for="acct-domains">A new front's hostname is</Label>
              <Select.Root
                type="single"
                value={domainsChoice ?? domainsNow}
                onValueChange={(v) => (domainsChoice = v === domainsNow ? null : v)}
              >
                <Select.Trigger id="acct-domains" class="w-full">
                  {DOMAIN_WORDS[domainsChoice ?? domainsNow]}
                </Select.Trigger>
                <Select.Content>
                  <Select.Item value="versionless">
                    {DOMAIN_WORDS.versionless} (recommended)
                  </Select.Item>
                  <Select.Item value="classic">{DOMAIN_WORDS.classic}</Select.Item>
                </Select.Content>
              </Select.Root>
            </div>
            <Button disabled={domainsChoice === null} onclick={() => (domainsOpen = true)}>
              Change domains
            </Button>
          </div>
          <p class="text-muted-foreground text-xs">
            Classic domains exist only on accounts made before September 2025. Pick them if the
            provider refuses to link a front's own domain to its service.
          </p>
        </section>
      {/if}

      {#if certificateFields.length > 0}
        <OptionDefaultsCard account={a} fields={certificateFields}>
          {#if sharesCertificates}
            <p class="text-muted-foreground text-xs">
              Each zone has its own shared certificate, shown under Locations. A credential test
              reads it, and the first new front in the zone orders it.
            </p>
          {/if}
        </OptionDefaultsCard>
      {/if}

      <ReachCard account={a} dnsAccountsExist={!needsDns || dnsAccountsExist} />

      {#if settingsRows.length > 0 || observedRows.length > 0}
        <section class="space-y-6 rounded-xl border p-4">
          {#if settingsRows.length > 0}
            <KeyValue title="Made with" rows={settingsRows} columns={1} />
          {/if}
          {#if observedRows.length > 0}
            <KeyValue
              title="Seen at the provider"
              description={a.observedAt
                ? `What the last credential test saw, ${relativeTime(a.observedAt)}.`
                : 'What the last credential test saw.'}
              rows={observedRows}
              columns={1}
            />
          {/if}
        </section>
      {/if}

      <section id="part-templates" class="scroll-mt-24 space-y-3">
        <TemplatesPanel account={a} />
        <p class="text-sm">
          <Link href={edgesPaths.templates()} class="underline">Open all templates</Link>
        </p>
      </section>

      <section id="part-inventory" class="scroll-mt-24 space-y-3">
        <h3 class="text-base font-semibold">Inventory at the provider</h3>
        <InventoryTab accountId={a.id} locations={a.locations} />
      </section>

      <section class="rounded-xl border p-4">
        <KeyValue
          title="Record"
          rows={[
            { label: 'Account ID', value: a.id, mono: true, copy: true },
            { label: 'Added', value: relativeTime(a.createdAt) },
            { label: 'Last changed', value: relativeTime(a.updatedAt) },
            {
              label: 'Template in use',
              value: tpl ? tpl.name : 'None yet',
              hint: tpl && a.defaultTemplateId === null ? 'Inherited default' : undefined,
            },
          ]}
          columns={1}
        />
      </section>
    </div>
  </AdvancedFold>
</div>

<ConfirmDialog
  bind:open={useOpen}
  title={useChoice === 'front' ? 'Let this account front traffic?' : 'Make this account DNS only?'}
  body={useChoice === 'front'
    ? 'Nodes can be fronted through its zones. A credential test checks the zones now, and each location is trusted again by its first proven front. Existing fronts are kept.'
    : 'It gets no new fronts and its spares do not go live. Fronts in use stay until replaced or deleted. Its records for other fronts are kept.'}
  confirmLabel={useChoice === 'front' ? 'Front traffic too' : 'DNS only'}
  onConfirm={saveUse}
/>
<ConfirmDialog
  bind:open={domainsOpen}
  title="Change how fronts get their hostnames?"
  body="New fronts get their hostname the new way. Existing fronts keep theirs. The account loses its trust until you test it again and its next front is proven."
  confirmLabel="Change domains"
  onConfirm={saveDomains}
/>
