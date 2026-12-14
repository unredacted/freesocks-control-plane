<script lang="ts">
  /**
   * The DNS account, and the one of its zones, WebSocket nodes get their origin
   * hostnames in (`<label>.<zone>`, which FCP manages there). Shared by the
   * backend setup form (./SetupForm.svelte) and Set up FCP's step 2
   * (../setup/MembersStep.svelte), so the two never drift.
   *
   * The zones are the picked account's catalog plus its own locations' zones; a
   * stale catalog (or one never listed) is listed again once per account while
   * shown, and an account that reaches a single active zone has it picked, once
   * (a zone cleared again stays cleared). The current account and zone stay
   * pickable even when the lists no longer show them.
   *
   * Props:
   *   accounts: OriginAccount[]       the DNS accounts, switched-on first
   *   current: { accountId, zoneId, zoneName } | null   what the setup has now
   *   active: boolean                 shown: listings run only then
   *   accountId, zoneId               (bindable) the pick; '' = none
   *   zones                           (bindable, read-only) the zones listed for the account
   *   required?: boolean              no "no managed zone" choice (Set up FCP)
   */
  import { useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { Button } from '@client/components/ui/button';
  import { Label } from '@client/components/ui/label';
  import { edgeKeys, providerCatalogQuery, refreshProviderCatalog } from '@client/lib/edgesApi';
  import { catalogStale, zoneChoices, type ZoneChoice } from '../../edges/forms/zones';
  import { codeOf } from '../lib/run';
  import type { OriginAccount } from '../lib/setupChange';

  interface Props {
    accounts: OriginAccount[];
    current: { accountId: string; zoneId: string; zoneName: string } | null;
    active: boolean;
    accountId: string;
    zoneId: string;
    zones?: ZoneChoice[];
    required?: boolean;
    autoRefresh?: boolean;
  }
  let {
    accounts,
    current,
    active,
    accountId = $bindable(''),
    zoneId = $bindable(''),
    zones = $bindable([]),
    required = false,
    autoRefresh = true,
  }: Props = $props();
  const qc = useQueryClient();
  const uid = $props.id();

  // The accounts whose zones were listed again (once each) and whose lone zone
  // was picked (once each) since the fields were shown.
  const refreshedOnce = new Set<string>();
  let autoPickedFor = '';
  $effect(() => {
    if (active) return;
    refreshedOnce.clear();
    autoPickedFor = '';
  });

  // The current account stays pickable even when it is not listed any more.
  const choices = $derived<OriginAccount[]>(
    current && !accounts.some((a) => a.id === current.accountId)
      ? [
          ...accounts,
          { id: current.accountId, name: 'The current account', enabled: true, locations: [] },
        ]
      : accounts,
  );
  const account = $derived(choices.find((a) => a.id === accountId) ?? null);
  function pickAccount(id: string) {
    accountId = id;
    // The zone the setup already has with this account, else one to pick.
    zoneId = current?.accountId === id ? current.zoneId : '';
  }

  const zoneCatalog = providerCatalogQuery(() => (active && accountId) || null);
  const listed = $derived.by((): ZoneChoice[] => {
    const found = zoneChoices(zoneCatalog.data, account?.locations ?? []);
    // The current zone stays pickable even when the lists no longer show it.
    return current && current.accountId === accountId && !found.some((z) => z.id === current.zoneId)
      ? [...found, { id: current.zoneId, name: current.zoneName, status: null, located: false }]
      : found;
  });
  $effect(() => {
    zones = listed;
  });
  const zoneActive = (z: ZoneChoice) => z.status === null || z.status === 'active';
  // The zone the setup has with this account is kept whatever its status (the server keeps it too).
  const isCurrentZone = (z: ZoneChoice) =>
    current?.accountId === accountId && current.zoneId === z.id;
  const zonesError = $derived.by(() => {
    if (!accountId) return null;
    const code = zoneCatalog.error
      ? (codeOf(zoneCatalog.error) ?? 'no answer')
      : (zoneCatalog.data?.kinds.zones?.error ?? null);
    return code ? `Could not list the zones: ${code}` : null;
  });
  let refreshing = $state(false);
  async function refreshZones(id: string, quiet = false) {
    refreshing = true;
    try {
      await refreshProviderCatalog(id);
    } catch (e) {
      if (!quiet) toast.error(`Could not list the zones: ${codeOf(e) ?? 'no answer'}`);
    } finally {
      refreshing = false;
      void qc.invalidateQueries({ queryKey: edgeKeys.providerCatalog(id) });
    }
  }
  $effect(() => {
    const id = accountId;
    const data = zoneCatalog.data;
    if (!autoRefresh || !active || !id || !data || refreshedOnce.has(id) || !catalogStale(data))
      return;
    refreshedOnce.add(id);
    void refreshZones(id, true);
  });
  $effect(() => {
    const id = accountId;
    if (!id || zoneId || autoPickedFor === id) return;
    const only = listed.length === 1 ? listed[0]! : null;
    if (!only || !zoneActive(only)) return;
    autoPickedFor = id;
    zoneId = only.id;
  });
</script>

<div class="space-y-1.5">
  <Label for={`${uid}-dns`}>Node hostnames for WebSocket nodes</Label>
  <select
    id={`${uid}-dns`}
    class="bg-background w-full rounded-md border px-3 py-2 text-sm"
    value={accountId}
    onchange={(e) => pickAccount((e.currentTarget as HTMLSelectElement).value)}
  >
    <option value="">
      {required ? 'Pick a DNS account' : 'Set hostnames manually'}
    </option>
    {#each choices as a (a.id)}
      <option value={a.id}>{a.name}{a.enabled ? '' : ' (off)'}</option>
    {/each}
  </select>
  {#if account && !account.enabled}
    <p class="text-xs text-amber-700 dark:text-amber-300">
      This account is off. Turn it on under Providers, or pick another.
    </p>
  {/if}
  {#if accountId}
    <div class="space-y-1 pt-1">
      <div class="flex items-center justify-between gap-2">
        <Label for={`${uid}-zone`} class="text-xs">Zone</Label>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          class="h-7 px-2 text-xs"
          disabled={refreshing}
          onclick={() => void refreshZones(accountId)}
        >
          <RefreshCw class={refreshing ? 'size-3.5 animate-spin' : 'size-3.5'} aria-hidden="true" />
          Refresh zones
        </Button>
      </div>
      <select
        id={`${uid}-zone`}
        class="bg-background w-full rounded-md border px-3 py-2 text-sm"
        bind:value={zoneId}
      >
        <option value="">Pick a zone</option>
        {#each listed as z (z.id)}
          <option value={z.id} disabled={!zoneActive(z) && !isCurrentZone(z)}>
            {z.name}{zoneActive(z) ? '' : ' (not active)'}
          </option>
        {/each}
      </select>
      {#if zonesError}
        <p class="text-xs text-amber-700 dark:text-amber-300">{zonesError}</p>
      {:else if listed.length === 0 && !zoneCatalog.isPending && !refreshing}
        <p class="text-xs text-amber-700 dark:text-amber-300">
          No zone is listed for this account. Add it at the provider, then refresh zones.
        </p>
      {:else if !zoneId}
        <p class="text-muted-foreground text-xs">Pick the zone for node hostnames.</p>
      {/if}
      {#if zoneCatalog.data?.kinds.zones?.truncated}
        <p class="text-muted-foreground text-xs">More zones exist than are listed.</p>
      {/if}
    </div>
  {/if}
  <p class="text-muted-foreground text-xs">
    {#if !required && !accountId}
      Set the hostname in each node’s settings, or pick a DNS account for FCP to manage hostnames.
    {:else}
      FCP manages &lt;label&gt;.&lt;zone&gt; for each WebSocket node behind a CDN front.
    {/if}
  </p>
</div>
