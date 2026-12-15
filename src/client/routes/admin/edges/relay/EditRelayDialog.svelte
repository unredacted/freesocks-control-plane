<script lang="ts">
  /**
   * Edit one origin: label, location, pool size, standbys, its own rotation
   * limits and (backend origins) the connection mode whose placement the front
   * qualification user is created on. Number knobs use the server bounds (`edgeConfigQuery().bounds`); only
   * changed fields are sent. Standbys, cooldown, daily cap and drain follow the
   * fleet setting unless this origin sets its own: a value changed to the fleet's
   * is sent as null, so the origin follows the fleet again.
   *
   * Props: open (bindable); origin
   */
  import { DIALOG_FIT, STICKY_FOOTER } from '../lib/dialogLayout';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import type { OriginAdmin } from '@shared/contracts/edges';
  import { MAX_DESIRED_PUBLISHED } from '@shared/contracts/edgeLimits';
  import * as Dialog from '@client/components/ui/dialog';
  import { Button } from '@client/components/ui/button';
  import { Input } from '@client/components/ui/input';
  import { Label } from '@client/components/ui/label';
  import { Switch } from '@client/components/ui/switch';
  import * as Select from '@client/components/ui/select';
  import InlineError from '@client/components/InlineError.svelte';
  import {
    edgeConfigQuery,
    invalidateRelay,
    updateRelay,
    type RelayPatch,
  } from '@client/lib/edgesApi';
  import { adminConnectionModesQuery } from '@client/lib/queries';
  import NumberField from '../components/NumberField.svelte';
  import { assertEdgeOk, edgeErrorMessage } from '../lib/edgeErrors';
  import { drainWarningCodes } from '@shared/contracts/edgeCodes';
  import { codeExplain, codeFix, codeLabel } from '@client/lib/edgeCodes';
  import CodeNote from '../components/CodeNote.svelte';

  interface Props {
    open: boolean;
    relay: OriginAdmin;
  }
  let { open = $bindable(false), relay }: Props = $props();

  const qc = useQueryClient();
  const config = edgeConfigQuery();
  const bounds = $derived(config.data?.bounds ?? {});
  const defaults = $derived(config.data?.defaults ?? {});
  const num = (v: unknown): number | undefined => (typeof v === 'number' ? v : undefined);
  // The fleet's current values: what an origin without its own value uses.
  const fleet = $derived({
    standbyPerRelay: num(config.data?.config.standbyPerRelay),
    cooldownMinutes: num(config.data?.config.cooldownMinutes),
    maxRotationsPerDay: num(config.data?.config.maxRotationsPerRelayPerDay),
    drainMinutes: num(config.data?.config.drainMinutes),
  });
  const own = (field: keyof typeof fleet): boolean => relay.overrides.includes(field);
  // The refresh hint members' apps get: a drain under two of its intervals ends
  // before they have moved (the save answers with the same rule).
  const refreshHours = $derived(num(config.data?.config.updateIntervalHours));
  /** Unchanged: nothing. Changed to the fleet's value: null (follow the fleet). Else this origin's own. */
  const knob = (value: number, current: number, fleetValue: number | undefined) =>
    value === current ? undefined : value === fleetValue ? null : value;
  const knobHelper = (field: keyof typeof fleet, text: string): string =>
    own(field)
      ? `${text} Set for this node. The fleet setting is ${fleet[field] ?? 'not loaded'}.`
      : `${text} Follows the fleet setting.`;

  let label = $state('');
  let locationCode = $state('');
  let desiredPublished = $state(1);
  let standbyPerRelay = $state(0);
  let cooldownMinutes = $state(60);
  let maxRotationsPerDay = $state(4);
  let drainMinutes = $state(60);
  let probeNode = $state(false);
  // '' = the backend's default placement.
  let qualificationMode = $state('');
  const DEFAULT_MODE = '__default__';
  // Only a backend origin mints a qualification user; the mode list is fetched only then.
  const hasPanel = $derived(relay.origin.kind === 'panel-node');
  const modes = adminConnectionModesQuery();
  const modeOptions = $derived(
    (modes.data?.modes ?? []).filter(
      (m) => m.backends.length === 0 || m.backends.includes('remnawave'),
    ),
  );
  const modeLabel = $derived.by(() => {
    if (qualificationMode === '') return 'Backend default';
    const m = modeOptions.find((x) => x.id === qualificationMode);
    return m ? (m.label ?? m.id) : qualificationMode;
  });
  let invalid = $state({
    desired: false,
    standby: false,
    cooldown: false,
    cap: false,
    drain: false,
  });

  // A fresh form every time the dialog opens (not while it is open: a background
  // refetch must not wipe what the operator is typing).
  let seeded = false;
  $effect(() => {
    if (open && !seeded) {
      seeded = true;
      label = relay.label ?? '';
      locationCode = relay.locationCode ?? '';
      desiredPublished = relay.desiredPublished;
      standbyPerRelay = relay.standbyPerRelay;
      cooldownMinutes = relay.cooldownMinutes;
      maxRotationsPerDay = relay.maxRotationsPerDay;
      drainMinutes = relay.drainMinutes;
      probeNode = relay.probeNode;
      qualificationMode = relay.qualificationModeSlug ?? '';
      save.reset();
    } else if (!open) {
      seeded = false;
    }
  });

  const patch = $derived.by((): RelayPatch => {
    const p: RelayPatch = {};
    const l = label.trim();
    if (l !== (relay.label ?? '')) p.label = l === '' ? null : l;
    const loc = locationCode.trim().toUpperCase();
    if (loc !== (relay.locationCode ?? '')) p.locationCode = loc === '' ? null : loc;
    // A node whose pool follows its locations has no count of its own to send.
    if (!relay.poolFollowsLocations && desiredPublished !== relay.desiredPublished)
      p.desiredPublished = desiredPublished;
    const standby = knob(standbyPerRelay, relay.standbyPerRelay, fleet.standbyPerRelay);
    if (standby !== undefined) p.standbyPerRelay = standby;
    const cooldown = knob(cooldownMinutes, relay.cooldownMinutes, fleet.cooldownMinutes);
    if (cooldown !== undefined) p.cooldownMinutes = cooldown;
    const cap = knob(maxRotationsPerDay, relay.maxRotationsPerDay, fleet.maxRotationsPerDay);
    if (cap !== undefined) p.maxRotationsPerDay = cap;
    const drain = knob(drainMinutes, relay.drainMinutes, fleet.drainMinutes);
    if (drain !== undefined) p.drainMinutes = drain;
    if (probeNode !== relay.probeNode) p.probeNode = probeNode;
    if (qualificationMode !== (relay.qualificationModeSlug ?? ''))
      p.qualificationModeSlug = qualificationMode === '' ? null : qualificationMode;
    return p;
  });
  const dirty = $derived(Object.keys(patch).length > 0);
  const drainShort = $derived(
    refreshHours !== undefined &&
      Number.isFinite(drainMinutes) &&
      drainWarningCodes(
        {
          drainMinutes,
          burnedDrainMinutes: Number.POSITIVE_INFINITY,
          updateIntervalHours: refreshHours,
        },
        drainMinutes,
      ).includes('drain_below_refresh'),
  );
  const anyInvalid = $derived(Object.values(invalid).some(Boolean));

  const save = createMutation(() => ({
    mutationFn: async (p: RelayPatch) => assertEdgeOk(await updateRelay(relay.id, p)),
    onSuccess: (res) => {
      toast.success('Saved.');
      for (const w of res.warnings ?? []) {
        const code = w.replace(/^edge\./, '');
        toast.warning(codeLabel(code), {
          description: [codeExplain(code), codeFix(code)].filter(Boolean).join(' '),
        });
      }
      invalidateRelay(qc, relay.slug);
      open = false;
    },
  }));
</script>

<Dialog.Root bind:open>
  <Dialog.Content class={`${DIALOG_FIT} sm:max-w-xl`}>
    <Dialog.Header>
      <Dialog.Title>Edit {relay.slug}</Dialog.Title>
      <Dialog.Description>
        These apply to this node only and override the fleet settings. Set a value back to the fleet
        value to follow the fleet again. The slug and node address are fixed once addresses use
        them.
      </Dialog.Description>
    </Dialog.Header>
    <form
      class="space-y-4"
      onsubmit={(e) => {
        e.preventDefault();
        if (dirty && !anyInvalid) save.mutate(patch);
      }}
    >
      <div class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-1.5">
          <Label for="relay-label">Label</Label>
          <Input id="relay-label" bind:value={label} maxlength={80} placeholder="Node one" />
          <p class="text-xs text-muted-foreground">
            Shown in the admin only. Leave empty for none.
          </p>
        </div>
        <div class="space-y-1.5">
          <Label for="relay-location">Location code</Label>
          <Input
            id="relay-location"
            bind:value={locationCode}
            maxlength={12}
            class="font-mono uppercase"
            placeholder="ABC"
          />
          <p class="text-xs text-muted-foreground">
            The location members see for this node. Leave empty for none.
          </p>
        </div>
      </div>
      <div class="grid gap-4 sm:grid-cols-2">
        {#if relay.poolFollowsLocations}
          <div class="space-y-1">
            <p class="text-sm font-medium">Addresses in use wanted</p>
            <p class="text-sm tabular-nums">{relay.wantedPublished}, set by its locations</p>
            <p class="text-xs text-muted-foreground">
              At least one address in each location for each transport it carries, more where a
              location has its own count. To keep more somewhere, raise that location's count on the
              node page. To keep fewer, take the extra addresses out of use there.
            </p>
          </div>
        {:else}
          <NumberField
            bind:value={desiredPublished}
            bind:invalid={invalid.desired}
            label="Addresses in use wanted"
            unit="addresses"
            bounds={{ min: 1, max: MAX_DESIRED_PUBLISHED }}
            min={1}
            max={MAX_DESIRED_PUBLISHED}
            defaultValue={num(defaults['desiredPublishedDefault'])}
            helper="Members are spread over this many addresses. More cost more but survive a block better."
          />
        {/if}
        <NumberField
          bind:value={standbyPerRelay}
          bind:invalid={invalid.standby}
          label="Spares to keep"
          unit="edges"
          bounds={bounds['standbyPerRelay']}
          min={0}
          max={2}
          defaultValue={fleet.standbyPerRelay}
          helper={knobHelper(
            'standbyPerRelay',
            'Unpublished addresses kept ready. A replacement that uses one skips provisioning.',
          )}
        />
        <NumberField
          bind:value={cooldownMinutes}
          bind:invalid={invalid.cooldown}
          label="Cooldown between replacements"
          unit="min"
          bounds={bounds['cooldownMinutes']}
          min={10}
          max={1440}
          defaultValue={fleet.cooldownMinutes}
          helper={knobHelper(
            'cooldownMinutes',
            'After a replacement, automatic ones wait this long.',
          )}
        />
        <NumberField
          bind:value={maxRotationsPerDay}
          bind:invalid={invalid.cap}
          label="Replacements per day, at most"
          bounds={bounds['maxRotationsPerRelayPerDay']}
          min={1}
          max={12}
          defaultValue={fleet.maxRotationsPerDay}
          helper={knobHelper(
            'maxRotationsPerDay',
            'Stops a misfiring detector from using up the budget.',
          )}
        />
        <NumberField
          bind:value={drainMinutes}
          bind:invalid={invalid.drain}
          label="Retiring time of a replaced address"
          unit="min"
          bounds={bounds['drainMinutes']}
          min={1}
          max={10080}
          defaultValue={fleet.drainMinutes}
          helper={knobHelper(
            'drainMinutes',
            'How long a replaced address keeps forwarding before it is destroyed. Members who have not refreshed stay connected.',
          )}
        />
        {#if drainShort}
          <CodeNote issue={{ code: 'drain_below_refresh' }} tone="warning" class="sm:col-span-2" />
        {/if}
      </div>
      {#if hasPanel}
        <div class="space-y-1.5">
          <Label for="relay-qualification-mode">Connection mode for the front test</Label>
          <Select.Root
            type="single"
            value={qualificationMode === '' ? DEFAULT_MODE : qualificationMode}
            onValueChange={(v) => (qualificationMode = v === DEFAULT_MODE ? '' : v)}
          >
            <Select.Trigger id="relay-qualification-mode" class="w-full">
              {modeLabel}
            </Select.Trigger>
            <Select.Content>
              <Select.Item value={DEFAULT_MODE}>Backend default</Select.Item>
              {#each modeOptions as m (m.id)}
                <Select.Item value={m.id}>
                  {m.label ?? m.id}{m.enabled ? '' : ' (disabled)'}
                </Select.Item>
              {/each}
            </Select.Content>
          </Select.Root>
          <p class="text-xs text-muted-foreground">
            The test user that proves CDN fronts is created on this mode's placement. It must
            include this node, or the proof fails even when the front works. Backend default is fine
            with one placement. Applies the next time the front test credential is created.
          </p>
          {#if modes.isError}
            <p class="text-xs text-destructive">
              The connection modes could not be loaded. The current choice is kept.
            </p>
          {/if}
        </div>
      {/if}
      {#if relay.origin.kind !== 'manual' || relay.probeNode}
        <div class="flex items-start justify-between gap-4 rounded-md border p-3">
          <div>
            <Label for="relay-probe-node">Probe the node itself</Label>
            <p class="text-xs text-muted-foreground">
              Also probes the node address from outside, for your information only. It costs probe
              budget and reveals the node address to probe networks. The detector ignores it.
            </p>
          </div>
          <Switch id="relay-probe-node" bind:checked={probeNode} />
        </div>
      {/if}
      {#if save.error}
        <InlineError message={edgeErrorMessage(save.error)} />
      {/if}
      <Dialog.Footer class={STICKY_FOOTER}>
        <Button type="button" variant="outline" onclick={() => (open = false)}>Cancel</Button>
        <Button type="submit" disabled={!dirty || anyInvalid || save.isPending}>
          {save.isPending ? 'Saving…' : dirty ? 'Save changes' : 'Nothing changed'}
        </Button>
      </Dialog.Footer>
    </form>
  </Dialog.Content>
</Dialog.Root>
