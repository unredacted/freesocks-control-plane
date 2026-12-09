<script lang="ts">
  /**
   * The fields that connect a backend, shared by Add a backend
   * (./AddBackendDialog.svelte) and Set up FCP's first step
   * (../setup/ConnectStep.svelte): the name, the address and its secret, and
   * under Advanced the slug, the place members see, the map, priority, the key
   * cap, tiers, Prometheus and Active (../lib/backendForm.ts holds the logic).
   *
   * Props:
   *   values: BackendFormValues        (bindable) the form
   *   slug: string                     the slug as it will be sent
   *   onSlug: (slug: string) => void   the slug was typed
   *   nameIn?: 'basics' | 'advanced'   where the name goes (default basics)
   *   advancedOpen?: boolean           (bindable)
   *   advancedHint?: string            what Advanced holds, for its closed line
   */
  import { Checkbox } from '@client/components/ui/checkbox';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { adminTiersQuery } from '@client/lib/queries';
  import AdvancedFold from '../ui/AdvancedFold.svelte';
  import { advancedChanged, type BackendFormValues } from '../lib/backendForm';

  interface Props {
    values: BackendFormValues;
    slug: string;
    onSlug: (slug: string) => void;
    nameIn?: 'basics' | 'advanced';
    advancedOpen?: boolean;
    advancedHint?: string;
  }
  let {
    values: v = $bindable(),
    slug,
    onSlug,
    nameIn = 'basics',
    advancedOpen = $bindable(false),
    advancedHint,
  }: Props = $props();
  const uid = $props.id();
  const tiers = adminTiersQuery();
  const accessTiers = $derived((tiers.data ?? []).filter((t) => t.backend === v.backend));
  const changed = $derived(advancedChanged({ ...v, slug }));
</script>

{#snippet nameField()}
  <div class="space-y-1.5">
    <Label for={`${uid}-name`}>Name</Label>
    <Input id={`${uid}-name`} bind:value={v.name} placeholder="eu-1" autocomplete="off" />
    <p class="text-muted-foreground text-xs">What this page calls it. Members never see it.</p>
  </div>
{/snippet}

{#if nameIn === 'basics'}{@render nameField()}{/if}
{#if v.backend === 'remnawave'}
  <div class="space-y-1.5">
    <Label for={`${uid}-url`}>Panel address</Label>
    <Input
      id={`${uid}-url`}
      bind:value={v.baseUrl}
      placeholder="https://panel.example.org"
      autocomplete="off"
      class="font-mono"
    />
  </div>
  <div class="space-y-1.5">
    <Label for={`${uid}-token`}>API token</Label>
    <Input
      id={`${uid}-token`}
      type="password"
      bind:value={v.apiToken}
      autocomplete="off"
      class="font-mono"
    />
    <p class="text-muted-foreground text-xs">
      In the panel under Settings, API tokens. Kept by FCP, never shown again.
    </p>
  </div>
{:else}
  <div class="space-y-1.5">
    <Label for={`${uid}-api`}>API URL</Label>
    <Input
      id={`${uid}-api`}
      type="password"
      bind:value={v.apiUrl}
      placeholder="https://host:port/secret"
      autocomplete="off"
      class="font-mono"
    />
    <p class="text-muted-foreground text-xs">
      The Outline Manager URL, secret part included. Its certificate must be valid.
    </p>
  </div>
  <label class="flex items-center gap-3 text-sm">
    <Checkbox
      checked={v.websocketEnabled}
      onCheckedChange={(c) => (v.websocketEnabled = c === true)}
    />
    WebSocket-wrapped Shadowsocks
  </label>
  {#if v.websocketEnabled}
    <div class="space-y-1.5">
      <Label for={`${uid}-ws`}>WebSocket hostname</Label>
      <Input id={`${uid}-ws`} bind:value={v.websocketDomain} placeholder="ws.example.org" />
    </div>
  {/if}
{/if}

<AdvancedFold bind:open={advancedOpen} {changed} hint={advancedHint}>
  <div class="space-y-4 pt-2">
    {#if nameIn === 'advanced'}{@render nameField()}{/if}
    <div class="space-y-1.5">
      <Label for={`${uid}-slug`}>Slug</Label>
      <Input
        id={`${uid}-slug`}
        value={slug}
        oninput={(e) => onSlug((e.currentTarget as HTMLInputElement).value)}
        autocomplete="off"
        class="font-mono"
      />
      <p class="text-muted-foreground text-xs">
        Lowercase letters, digits and hyphens; used in links and the audit log.
      </p>
    </div>
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
      <div class="space-y-1.5">
        <Label for={`${uid}-place`}>Place members see</Label>
        <Input id={`${uid}-place`} bind:value={v.locationLabel} placeholder="Kansas City, MO" />
      </div>
      <div class="space-y-1.5">
        <Label for={`${uid}-code`}>Location code</Label>
        <Input id={`${uid}-code`} bind:value={v.location} placeholder="MCI" autocomplete="off" />
      </div>
      <div class="space-y-1.5">
        <Label for={`${uid}-lat`}>Map latitude</Label>
        <Input
          id={`${uid}-lat`}
          bind:value={v.locationLat}
          placeholder="39.10"
          inputmode="decimal"
        />
      </div>
      <div class="space-y-1.5">
        <Label for={`${uid}-lng`}>Map longitude</Label>
        <Input
          id={`${uid}-lng`}
          bind:value={v.locationLng}
          placeholder="-94.58"
          inputmode="decimal"
        />
      </div>
      <div class="space-y-1.5">
        <Label for={`${uid}-prio`}>Priority</Label>
        <Input
          id={`${uid}-prio`}
          type="number"
          min={0}
          value={v.priority}
          oninput={(e) =>
            (v.priority = Math.max(
              0,
              parseInt((e.currentTarget as HTMLInputElement).value, 10) || 0,
            ))}
        />
      </div>
      <div class="space-y-1.5">
        <Label for={`${uid}-max`}>Most keys</Label>
        <Input
          id={`${uid}-max`}
          type="number"
          min={1}
          placeholder="No limit"
          bind:value={v.maxKeys}
        />
      </div>
    </div>
    <p class="text-muted-foreground text-xs">
      No place: members cannot pick it by location. No map position: no dot on the member map.
    </p>
    <fieldset class="space-y-2">
      <legend class="text-sm font-medium">Who can use it</legend>
      <label class="flex items-center gap-3 text-sm">
        <Checkbox
          checked={v.allowedTierIds.length === 0}
          onCheckedChange={(c) => {
            if (c === true) v.allowedTierIds = [];
          }}
        />
        Every tier
      </label>
      {#each accessTiers as tier (tier.id)}
        <label class="flex items-center gap-3 text-sm">
          <Checkbox
            checked={v.allowedTierIds.includes(tier.id)}
            onCheckedChange={(c) =>
              (v.allowedTierIds =
                c === true
                  ? [...v.allowedTierIds, tier.id]
                  : v.allowedTierIds.filter((x) => x !== tier.id))}
          />
          Only {tier.name}
        </label>
      {/each}
    </fieldset>
    {#if v.backend === 'outline'}
      <div class="space-y-1.5">
        <Label for={`${uid}-prom`}>Prometheus URL</Label>
        <Input
          id={`${uid}-prom`}
          bind:value={v.prometheusUrl}
          placeholder="https://prom.example.org"
        />
      </div>
    {/if}
    <label class="flex items-center gap-3 text-sm">
      <Checkbox checked={v.isActive} onCheckedChange={(c) => (v.isActive = c === true)} />
      Give out new keys from it
    </label>
  </div>
</AdvancedFold>
