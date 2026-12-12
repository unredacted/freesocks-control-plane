<script lang="ts">
  import { untrack } from 'svelte';
  import type { z } from 'zod';
  import * as Dialog from '@client/components/ui/dialog';
  import * as Select from '@client/components/ui/select';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Checkbox } from '@client/components/ui/checkbox';
  import { apiClient } from '../../lib/api';
  import { apiErrorMessage } from '../../lib/errors';
  import { ADMIN_BACKEND_LABELS } from '../../lib/backendLabels';
  import { BackendServerAdmin } from '../../../shared/contracts/admin';
  import { BACKEND_IDS, type BackendId } from '../../../shared/contracts/backends';
  import { MAX_PLACE_NAME, cleanNamePart } from '../../../shared/entryNames';
  import { createMutation } from '@tanstack/svelte-query';
  import { adminTiersQuery } from '../../lib/queries';
  import { toast } from 'svelte-sonner';
  import {
    TestResponse,
    backendPayload,
    testBody,
    type BackendFormValues,
  } from './servers/lib/backendForm';

  /**
   * Modal editor for a single backend instance (any type). On create the admin
   * picks the backend type, then the form shows that type's connection fields.
   * On edit the type is fixed; secret-bearing fields (Remnawave apiToken,
   * Outline apiUrl) are blanked and only re-submitted if the admin retypes them.
   */
  interface Props {
    server?: z.infer<typeof BackendServerAdmin>;
    onClose: () => void;
    onSaved: () => void;
  }
  let { server, onClose, onSaved }: Props = $props();

  let open = $state(true);
  const isEdit = untrack(() => !!server);

  // One-time snapshot of the prop into plain locals (an editor keeps its own
  // editable copy; later prop changes shouldn't blow it away mid-edit). The IIFE
  // breaks the compiler's "captures initial value of prop" analysis, mirroring
  // TierEditor.svelte.
  const init = ((s: Props['server']) => {
    const rw = s?.config.type === 'remnawave' ? s.config : null;
    const ol = s?.config.type === 'outline' ? s.config : null;
    return {
      backend: s?.backend ?? ('remnawave' as BackendId),
      name: s?.name ?? '',
      slug: s?.slug ?? '',
      location: s?.location ?? '',
      locationLabel: s?.locationLabel ?? '',
      locationLat: s?.locationLat != null ? String(s.locationLat) : '',
      locationLng: s?.locationLng != null ? String(s.locationLng) : '',
      isActive: s?.isActive ?? true,
      priority: s?.priority ?? 0,
      maxKeys: s?.maxKeys ?? null,
      allowedTierIds: [...(s?.allowedTierIds ?? [])],
      baseUrl: rw?.baseUrl ?? '',
      apiTokenSet: rw?.apiTokenSet ?? false,
      apiUrlMasked: ol?.apiUrlMasked ?? '',
      websocketEnabled: ol?.websocketEnabled ?? false,
      websocketDomain: ol?.websocketDomain ?? '',
      prometheusUrl: ol?.prometheusUrl ?? '',
    };
  })(untrack(() => server));

  let backend = $state<BackendId>(init.backend);
  let name = $state(init.name);
  let slug = $state(init.slug);
  let location = $state(init.location);
  let locationLabel = $state(init.locationLabel);
  // The place members' apps lead this server's connection names with
  // (lib/memberEntryNames.ts `memberPlace`: the first comma segment, capped).
  const exitExample = $derived(cleanNamePart(locationLabel.split(',')[0], MAX_PLACE_NAME));
  // Free-text so the fields can be blank (= no map dot); parsed on save.
  let locationLatText = $state(init.locationLat);
  let locationLngText = $state(init.locationLng);
  let isActive = $state(init.isActive);
  let priority = $state(init.priority);
  // Free-text so the field can be blank (= no cap); parsed on save.
  let maxKeysText = $state(init.maxKeys != null ? String(init.maxKeys) : '');
  // Tier access (lib/locationAccess.ts): empty = every tier. The list shows the
  // tiers of this instance's backend; ids of other tiers are kept as they are.
  const tiersQuery = adminTiersQuery();
  let allowedTierIds = $state<string[]>(init.allowedTierIds);
  let accessTiers = $derived((tiersQuery.data ?? []).filter((t) => t.backend === backend));
  function toggleTier(id: string, on: boolean) {
    allowedTierIds = on ? [...allowedTierIds, id] : allowedTierIds.filter((x) => x !== id);
  }
  // Remnawave (apiToken) + Outline (apiUrl) secrets stay blank until retyped.
  let baseUrl = $state(init.baseUrl);
  let apiToken = $state('');
  let apiUrl = $state('');
  let websocketEnabled = $state(init.websocketEnabled);
  let websocketDomain = $state(init.websocketDomain);
  let prometheusUrl = $state(init.prometheusUrl);

  let testing = $state(false);
  let testResult = $state<{ ok: boolean; message: string } | null>(null);

  // A green "Reachable" badge must describe the CURRENT config: editing any
  // connection-relevant field invalidates the last test verdict.
  let connectionRevision = 0;
  $effect(() => {
    connectionRevision++;
    void backend;
    void baseUrl;
    void apiToken;
    void apiUrl;
    void websocketEnabled;
    void websocketDomain;
    testResult = null;
  });

  // The form's values, for the shared logic (servers/lib/backendForm.ts).
  function values(): BackendFormValues {
    return {
      backend,
      name,
      slug,
      location,
      locationLabel,
      locationLat: locationLatText,
      locationLng: locationLngText,
      isActive,
      priority,
      maxKeys: maxKeysText,
      allowedTierIds,
      baseUrl,
      apiToken,
      apiUrl,
      websocketEnabled,
      websocketDomain,
      prometheusUrl,
    };
  }

  async function runTest() {
    // On edit, blank fields fall back SERVER-SIDE to the stored config (the
    // secrets never round-trip to the client).
    const revision = connectionRevision;
    const body = testBody(values(), isEdit ? server!.id : null);
    if ('error' in body) {
      testResult = { ok: false, message: body.error as string };
      return;
    }
    testing = true;
    testResult = null;
    try {
      const result = await apiClient.post(
        '/api/v1/admin/backend-servers/test-connection',
        body,
        TestResponse,
      );
      if (revision !== connectionRevision) return;
      testResult = result.ok
        ? { ok: true, message: `Reachable. Current key count: ${result.keyCount}` }
        : { ok: false, message: result.error };
    } catch (err) {
      if (revision === connectionRevision)
        testResult = { ok: false, message: apiErrorMessage(err) };
    } finally {
      testing = false;
    }
  }

  const coordinateError = $derived.by(() => {
    const lat = locationLatText.trim(),
      lng = locationLngText.trim();
    if (!lat && !lng) return null;
    if (!lat || !lng) return 'Enter both map coordinates or clear both.';
    if (!Number.isFinite(Number(lat)) || Math.abs(Number(lat)) > 90)
      return 'Enter a latitude between -90 and 90.';
    if (!Number.isFinite(Number(lng)) || Math.abs(Number(lng)) > 180)
      return 'Enter a longitude between -180 and 180.';
    return null;
  });

  const save = createMutation(() => ({
    mutationFn: async () => {
      const payload = backendPayload(values());
      if (isEdit) {
        // The backend type is immutable, so it is NOT sent on edit.
        return apiClient.patch(
          `/api/v1/admin/backend-servers/${server!.id}`,
          payload,
          BackendServerAdmin,
        );
      }
      if (backend === 'remnawave' && (!baseUrl || !apiToken)) {
        throw new Error('A Remnawave instance needs a base URL and an API token');
      }
      if (backend === 'outline' && !apiUrl) {
        throw new Error('An Outline instance needs an apiUrl');
      }
      return apiClient.post(
        '/api/v1/admin/backend-servers',
        { backend, ...payload },
        BackendServerAdmin,
      );
    },
    onSuccess: () => {
      open = false;
      onSaved();
      toast.success(isEdit ? 'Instance updated' : 'Instance registered');
    },
  }));

  function onOpenChange(next: boolean) {
    open = next;
    if (!next) onClose();
  }
</script>

<Dialog.Root bind:open {onOpenChange}>
  <Dialog.Content
    class="sm:max-w-2xl max-h-[90dvh] overflow-y-auto [overflow-wrap:anywhere] [&_input]:max-sm:min-h-11 scroll-pb-28 [&_button:not([role=checkbox])]:max-sm:min-h-11"
  >
    <Dialog.Header>
      <Dialog.Title>
        {isEdit ? `Edit ${server?.name}` : 'Register a backend instance'}
      </Dialog.Title>
      <Dialog.Description>
        {isEdit ? ADMIN_BACKEND_LABELS[backend] + ' · ' : ''}Save applies all sections to this
        backend only.
      </Dialog.Description>
    </Dialog.Header>

    <div class="space-y-4 min-w-0" inert={save.isPending}>
      {#if !isEdit}
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-backend">
            Backend type
          </label>
          <Select.Root
            type="single"
            value={backend}
            onValueChange={(v) => (backend = v as BackendId)}
          >
            <Select.Trigger id="srv-backend" class="w-56">
              {ADMIN_BACKEND_LABELS[backend]}
            </Select.Trigger>
            <Select.Content>
              {#each BACKEND_IDS as id (id)}
                <Select.Item value={id}>{ADMIN_BACKEND_LABELS[id]}</Select.Item>
              {/each}
            </Select.Content>
          </Select.Root>
        </div>
      {/if}
      <div class="grid gap-3 sm:grid-cols-2">
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-name">
            Display name
          </label>
          <Input id="srv-name" bind:value={name} placeholder="e.g. EU North" />
        </div>
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-slug">Slug</label>
          <Input id="srv-slug" bind:value={slug} placeholder="eu-north" autocomplete="off" />
          <p class="text-xs text-muted-foreground/80 mt-1">
            Use lowercase letters, numbers and hyphens for the audit log.
          </p>
        </div>
      </div>
      <h3 class="border-t pt-3 font-semibold">New keys</h3>
      <label class="flex items-center gap-3 text-sm max-sm:min-h-11">
        <Checkbox checked={isActive} onCheckedChange={(v) => (isActive = v === true)} />
        <span>Use this backend for new keys</span>
      </label>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-priority">
            Priority
          </label>
          <Input
            id="srv-priority"
            type="number"
            min={0}
            value={priority}
            oninput={(e) =>
              (priority = Math.max(0, parseInt((e.target as HTMLInputElement).value, 10) || 0))}
          />
          <p class="mt-1 text-xs text-muted-foreground">Lower numbers win ties.</p>
        </div>
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-max-keys">
            Maximum keys
          </label>
          <Input
            id="srv-max-keys"
            type="number"
            min={1}
            placeholder="No cap"
            value={maxKeysText}
            oninput={(e) => (maxKeysText = (e.target as HTMLInputElement).value)}
          />
          <p class="mt-1 text-xs text-muted-foreground">
            {server ? `${server.keyCount} in use. ` : ''}Leave blank for no limit. Full backends
            skip new keys.
          </p>
        </div>
      </div>
      <fieldset class="space-y-2 rounded-md border border-border p-3">
        <legend class="px-1 text-xs text-muted-foreground">Who can use this location</legend>
        <label class="flex items-center gap-3 text-sm max-sm:min-h-11">
          <Checkbox
            checked={allowedTierIds.length === 0}
            onCheckedChange={(v) => {
              if (v === true) allowedTierIds = [];
            }}
          />
          <span>Every tier</span>
        </label>
        {#if tiersQuery.isError}
          <p role="alert">
            Could not load tiers. <button class="underline" onclick={() => tiersQuery.refetch()}>
              Retry
            </button>
          </p>
        {/if}
        {#each accessTiers as tier (tier.id)}
          <label class="flex items-center gap-3 text-sm max-sm:min-h-11">
            <Checkbox
              checked={allowedTierIds.includes(tier.id)}
              onCheckedChange={(v) => toggleTier(tier.id, v === true)}
            />
            <span>
              {tier.name}
              <span class="text-xs text-muted-foreground">({tier.slug})</span>
            </span>
          </label>
        {/each}
        <p class="text-xs text-muted-foreground">
          Choose specific tiers to restrict access. Other tiers still see the location. When
          membership ends, an ineligible key moves and keeps its link.
        </p>
      </fieldset>
      <h3 class="border-t pt-3 font-semibold">Member location</h3>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-location">
            Location code
          </label>
          <Input id="srv-location" bind:value={location} placeholder="MCI" autocomplete="off" />
          <p class="mt-1 text-xs text-muted-foreground">
            Leave blank to hide this location from the picker.
          </p>
        </div>
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-location-label">
            Location label
          </label>
          <Input id="srv-location-label" bind:value={locationLabel} placeholder="Kansas City, MO" />
          <p class="mt-1 text-xs text-muted-foreground">
            The picker uses the code if blank.
            {#if exitExample}
              Apps use up to {MAX_PLACE_NAME} characters before the first comma, as in “{exitExample}
              · Direct”.
            {:else}
              Apps omit the place from connection names.
            {/if}
          </p>
        </div>
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-location-lat">
            Map latitude
          </label>
          <Input
            id="srv-location-lat"
            bind:value={locationLatText}
            placeholder="39.10"
            autocomplete="off"
            inputmode="decimal"
          />
          <p class="mt-1 text-xs text-muted-foreground">
            Clear both coordinates to hide the map pin.
          </p>
        </div>
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-location-lng">
            Map longitude
          </label>
          <Input
            id="srv-location-lng"
            bind:value={locationLngText}
            placeholder="-94.58"
            autocomplete="off"
            inputmode="decimal"
          />
          <p class="mt-1 text-xs text-muted-foreground">
            Use city-level coordinates in decimal degrees.
          </p>
        </div>
      </div>

      {#if coordinateError}<p role="alert" class="text-destructive">{coordinateError}</p>{/if}
      <h3 class="border-t pt-3 font-semibold">Connection</h3>
      {#if backend === 'remnawave'}
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-baseurl">
            Backend base URL
          </label>
          <Input
            id="srv-baseurl"
            bind:value={baseUrl}
            placeholder="https://panel.example.org"
            autocomplete="off"
          />
        </div>
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-token">API token</label>
          <Input
            id="srv-token"
            bind:value={apiToken}
            type="password"
            placeholder={isEdit && init.apiTokenSet ? 'Token already set' : 'Bearer token'}
            autocomplete="off"
          />
          <p class="text-xs text-muted-foreground/80 mt-1">
            Stored on the server and never shown again.{isEdit
              ? ' Enter the token for the new base URL when changing it. Otherwise, leave blank to keep the existing token.'
              : ''}
          </p>
        </div>
      {:else}
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-url">
            Outline Manager API URL
          </label>
          <Input
            id="srv-url"
            bind:value={apiUrl}
            type="password"
            placeholder={isEdit ? init.apiUrlMasked : 'https://host:port/<secret>'}
            autocomplete="off"
          />
          <p class="text-xs text-muted-foreground/80 mt-1">
            Includes the secret path segment. The server's TLS cert must be valid (self-signed is
            rejected).{isEdit ? ' Leave blank to keep the existing URL.' : ''}
          </p>
        </div>
        <div class="space-y-3 border-t border-border pt-4">
          <label class="flex items-center gap-3 text-sm max-sm:min-h-11">
            <Checkbox
              checked={websocketEnabled}
              onCheckedChange={(v) => (websocketEnabled = v === true)}
            />
            <span>WSS-wrapped Shadowsocks (non-stock Outline fork only)</span>
          </label>
          {#if websocketEnabled}
            <div>
              <label class="text-xs text-muted-foreground mb-1 block" for="srv-wsdomain">
                WSS domain
              </label>
              <Input id="srv-wsdomain" bind:value={websocketDomain} placeholder="ws.example.org" />
            </div>
          {/if}
        </div>
        <div>
          <label class="text-xs text-muted-foreground mb-1 block" for="srv-prom">
            Prometheus URL (optional)
          </label>
          <Input id="srv-prom" bind:value={prometheusUrl} placeholder="https://prom.example.org" />
        </div>
      {/if}

      <div>
        <button
          type="button"
          class="text-primary text-sm underline underline-offset-4 max-sm:min-h-11"
          onclick={runTest}
          disabled={testing}
        >
          {testing ? 'Testing…' : 'Test connection'}
        </button>
        {#if testResult}
          <div
            role="status"
            class="mt-2 rounded-md px-3 py-2 text-xs {testResult.ok
              ? 'bg-emerald-500/10 border border-emerald-500/40 text-emerald-600'
              : 'bg-destructive/10 border border-destructive/40 text-destructive'}"
          >
            {testResult.message}
            {#if !testResult.ok}Check the address and credentials, then test again.{/if}
          </div>
        {/if}
      </div>
    </div>

    <Dialog.Footer
      class="sticky -bottom-4 bg-popover flex-row justify-end flex-wrap [&_button]:max-sm:min-h-11"
    >
      {#if save.isError}
        <p class="text-destructive w-full text-sm" role="alert">
          Save failed. {apiErrorMessage(save.error)}
        </p>
      {/if}
      <Button variant="ghost" onclick={() => onOpenChange(false)} disabled={save.isPending}>
        Cancel
      </Button>
      <Button
        onclick={() => save.mutate()}
        disabled={save.isPending || !!coordinateError || !name.trim() || !slug.trim()}
      >
        {save.isPending ? 'Saving…' : isEdit ? 'Save changes' : 'Register instance'}
      </Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>
